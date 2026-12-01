//! Read-only S3-compatible decoy endpoint (MinIO persona), ported from `common/s3mini.py`.
//!
//! Supports:
//! - Virtual-hosted (`<bucket>.s3.*`) and path-style (`/<bucket>/<key>`) addressing
//! - Access key extraction from `AWS4-HMAC-SHA256`, `AWS <key>:`, or `?X-Amz-Credential=`
//! - `ListBuckets`, `ListObjects` V1/V2 (`prefix`, `delimiter`), `GetBucketLocation`, `HEAD`/`GET`
//! - Canonical path-traversal protection and per-credential source attribution (`cred_src`)

use artexpot_proto::state::append_jsonl_default;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::Response;
use chrono::{DateTime, Utc};
use md5::{Digest, Md5};
use percent_encoding::percent_decode_str;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

static ACCESS_LOG_LOCK: Mutex<()> = Mutex::new(());

/// Default decoy mtime (2026-11-26T02:10:00Z, matching upstream `s3mini.py`).
pub const DEFAULT_MTIME_SECS: i64 = 1_795_659_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3Credential {
    pub buckets: Vec<String>,
    #[serde(default)]
    pub src: Option<String>,
}

#[derive(Debug, Clone)]
pub struct S3Config {
    pub root: PathBuf,
    pub creds: HashMap<String, S3Credential>,
    pub mtime_secs: i64,
    pub log_path: Option<PathBuf>,
    /// Optional shared HMAC-SHA256 canary key for stateless verification of
    /// `artexpot-shield`-minted synthetic S3 access keys.
    pub shield_canary_key: Option<[u8; 32]>,
    /// Optional internal `artexpot-shield` escalation URL
    /// (e.g. `http://artexpot-shield:18071/internal/shield/s3-canary-hit`).
    /// Notified asynchronously with a bounded 250ms timeout and fail-open semantics.
    pub shield_notify_url: Option<String>,
}

fn discover_decoy_buckets(root: &Path) -> Vec<String> {
    let mut buckets = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return buckets;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        // Never follow symlinks when discovering decoy buckets.
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str()
            && !name.starts_with('.')
        {
            buckets.push(name.to_string());
        }
    }
    buckets.sort();
    buckets
}

#[derive(Debug)]
pub struct S3Reply {
    pub status: StatusCode,
    pub body: Vec<u8>,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub cred_src: Option<String>,
}

/// Detect whether an HTTP request looks like an S3 request (matching upstream `is_s3`).
pub fn is_s3_request(headers: &HeaderMap, raw_query: &str) -> bool {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    extract_vhost_bucket(&host).is_some()
        || host.starts_with("s3.")
        || auth.starts_with("AWS4-HMAC-SHA256")
        || auth.starts_with("AWS ")
        || raw_query.contains("X-Amz-Credential")
}

/// Parse `<bucket>.s3.<rest>` returning `Some(bucket)` if virtual-hosted style.
fn extract_vhost_bucket(host_no_port: &str) -> Option<&str> {
    let idx = host_no_port.find(".s3.")?;
    let bucket = &host_no_port[..idx];
    if (2..=62).contains(&bucket.len())
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && bucket
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        Some(bucket)
    } else {
        None
    }
}

fn extract_access_key(headers: &HeaderMap, query: &BTreeMap<String, String>) -> Option<String> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(pos) = auth.find("Credential=") {
            let rest = &auth[pos + "Credential=".len()..];
            let end = rest
                .find(|c: char| c == '/' || c == ',' || c.is_whitespace())
                .unwrap_or(rest.len());
            if end > 0 {
                return Some(rest[..end].to_string());
            }
        }
        if let Some(rest) = auth.strip_prefix("AWS ")
            && let Some((ak, _)) = rest.split_once(':')
            && !ak.is_empty()
        {
            return Some(ak.to_string());
        }
    }
    if let Some(cred) = query.get("X-Amz-Credential") {
        let ak = cred.split('/').next().unwrap_or("");
        if !ak.is_empty() {
            return Some(ak.to_string());
        }
    }
    None
}

fn parse_query(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let dk = percent_decode_str(k).decode_utf8_lossy().into_owned();
        let dv = percent_decode_str(v).decode_utf8_lossy().into_owned();
        map.entry(dk).or_insert(dv);
    }
    map
}

fn rid() -> String {
    let n: u64 = rand::thread_rng().r#gen();
    format!("{n:016X}")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn iso_time(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .unwrap_or_else(Utc::now)
        .format("%Y-%m-%dT%H:%M:%S.000Z")
        .to_string()
}

fn rfc2822_time(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .unwrap_or_else(Utc::now)
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

fn base_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Server", "MinIO".to_string()),
        ("x-amz-request-id", rid()),
        ("Vary", "Origin, Accept-Encoding".to_string()),
        ("X-Content-Type-Options", "nosniff".to_string()),
    ]
}

fn s3_error(
    code: &str,
    status: StatusCode,
    msg: &str,
    resource: &str,
    cred_src: Option<String>,
) -> S3Reply {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <Error><Code>{}</Code><Message>{}</Message><Resource>{}</Resource>\
         <RequestId>{}</RequestId>\
         <HostId>dd9025bab4ad464b049177c95eb6ebf374d3b3fd1af9251148b658df7ac2e3e8</HostId></Error>",
        code,
        xml_escape(msg),
        xml_escape(resource),
        rid()
    );
    S3Reply {
        status,
        body: body.into_bytes(),
        content_type: "application/xml",
        headers: base_headers(),
        cred_src,
    }
}

fn walk_bucket_files(base: &Path) -> Vec<(String, PathBuf)> {
    let Ok(canon_base) = fs::canonicalize(base) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            // Inspect entry file_type without following symlinks (prevents symlink escape and cycles)
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let p = entry.path();
            let Ok(canon_p) = fs::canonicalize(&p) else {
                continue;
            };
            if !canon_p.starts_with(&canon_base) {
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file()
                && let Ok(rel) = p.strip_prefix(base)
            {
                let rel_str = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((rel_str, p));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// Handle a read-only S3 request against `cfg`.
pub fn handle_s3(
    cfg: &S3Config,
    method: &Method,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
) -> S3Reply {
    let query = parse_query(raw_query);
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let path = percent_decode_str(raw_path)
        .decode_utf8_lossy()
        .into_owned();
    let trimmed = path.trim_start_matches('/');

    let (bucket, key) = if let Some(b) = extract_vhost_bucket(&host) {
        (b.to_string(), trimmed.to_string())
    } else if let Some((b, k)) = trimmed.split_once('/') {
        (b.to_string(), k.to_string())
    } else {
        (trimmed.to_string(), String::new())
    };

    let Some(ak) = extract_access_key(headers, &query) else {
        return s3_error(
            "AccessDenied",
            StatusCode::FORBIDDEN,
            "Access Denied.",
            &path,
            None,
        );
    };
    let cred_owned: S3Credential;
    let cred: &S3Credential = if let Some(static_cred) = cfg.creds.get(&ak) {
        static_cred
    } else if let Some(ref canary_key) = cfg.shield_canary_key
        && let Some(shield_src) = artexpot_shield::canary::verify_s3_canary_key(canary_key, &ak)
    {
        cred_owned = S3Credential {
            buckets: discover_decoy_buckets(&cfg.root),
            src: Some(shield_src),
        };
        &cred_owned
    } else {
        return s3_error(
            "InvalidAccessKeyId",
            StatusCode::FORBIDDEN,
            "The Access Key Id you provided does not exist in our records.",
            &path,
            None,
        );
    };
    let src = cred.src.clone();

    if method != Method::GET && method != Method::HEAD {
        return s3_error(
            "AccessDenied",
            StatusCode::FORBIDDEN,
            "Access Denied.",
            &path,
            src,
        );
    }

    if bucket.is_empty() {
        let buckets_xml: String = cred
            .buckets
            .iter()
            .map(|b| {
                format!(
                    "<Bucket><Name>{}</Name><CreationDate>2024-02-11T09:12:40.000Z</CreationDate></Bucket>",
                    xml_escape(b)
                )
            })
            .collect();
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <ListAllMyBucketsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Owner><ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID>\
             <DisplayName>minio</DisplayName></Owner><Buckets>{buckets_xml}</Buckets></ListAllMyBucketsResult>"
        );
        return S3Reply {
            status: StatusCode::OK,
            body: body.into_bytes(),
            content_type: "application/xml",
            headers: base_headers(),
            cred_src: src,
        };
    }

    // Validate bucket name has no path separators / traversal
    if bucket.contains('/') || bucket.contains('\\') || bucket == "." || bucket == ".." {
        return s3_error(
            "NoSuchBucket",
            StatusCode::NOT_FOUND,
            "The specified bucket does not exist",
            &bucket,
            src,
        );
    }

    let bucket_dir = cfg.root.join(&bucket);
    if !bucket_dir.is_dir() {
        return s3_error(
            "NoSuchBucket",
            StatusCode::NOT_FOUND,
            "The specified bucket does not exist",
            &bucket,
            src,
        );
    }
    if !cred.buckets.iter().any(|b| b == &bucket) {
        return s3_error(
            "AccessDenied",
            StatusCode::FORBIDDEN,
            "Access Denied.",
            &format!("/{bucket}"),
            src,
        );
    }

    if key.is_empty() {
        if query.contains_key("location") {
            let body = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">us-east-1</LocationConstraint>".to_vec();
            return S3Reply {
                status: StatusCode::OK,
                body,
                content_type: "application/xml",
                headers: base_headers(),
                cred_src: src,
            };
        }
        let prefix = query.get("prefix").map(String::as_str).unwrap_or("");
        let delim = query.get("delimiter").map(String::as_str).unwrap_or("");
        let is_v2 = query.get("list-type").map(String::as_str) == Some("2");

        let mut contents_xml = Vec::new();
        let mut prefixes = Vec::new();
        for (rel, fp) in walk_bucket_files(&bucket_dir) {
            if !rel.starts_with(prefix) {
                continue;
            }
            let rest = &rel[prefix.len()..];
            if !delim.is_empty()
                && let Some((head, _)) = rest.split_once(delim)
            {
                let cp = format!("{prefix}{head}{delim}");
                if !prefixes.contains(&cp) {
                    prefixes.push(cp);
                }
                continue;
            }
            let Ok(data) = fs::read(&fp) else {
                continue;
            };
            let etag = hex::encode(Md5::digest(&data));
            contents_xml.push(format!(
                "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>&#34;{}&#34;</ETag><Size>{}</Size>\
                 <Owner><ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID><DisplayName>minio</DisplayName></Owner>\
                 <StorageClass>STANDARD</StorageClass></Contents>",
                xml_escape(&rel),
                iso_time(cfg.mtime_secs),
                etag,
                data.len()
            ));
        }

        let cps: String = prefixes
            .iter()
            .map(|p| {
                format!(
                    "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                    xml_escape(p)
                )
            })
            .collect();
        let head = if is_v2 {
            format!(
                "<KeyCount>{}</KeyCount>",
                contents_xml.len() + prefixes.len()
            )
        } else {
            "<Marker></Marker>".to_string()
        };
        let delim_xml = if delim.is_empty() {
            String::new()
        } else {
            format!("<Delimiter>{}</Delimiter>", xml_escape(delim))
        };
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Name>{}</Name><Prefix>{}</Prefix>{}<MaxKeys>1000</MaxKeys>{}\
             <IsTruncated>false</IsTruncated>{}{}</ListBucketResult>",
            xml_escape(&bucket),
            xml_escape(prefix),
            head,
            delim_xml,
            contents_xml.join(""),
            cps
        );
        return S3Reply {
            status: StatusCode::OK,
            body: body.into_bytes(),
            content_type: "application/xml",
            headers: base_headers(),
            cred_src: src,
        };
    }

    // Canonical path-traversal check
    let Ok(canon_bucket) = fs::canonicalize(&bucket_dir) else {
        return s3_error(
            "NoSuchKey",
            StatusCode::NOT_FOUND,
            "The specified key does not exist.",
            &format!("/{bucket}/{key}"),
            src,
        );
    };
    let candidate = bucket_dir.join(&key);
    if fs::symlink_metadata(&candidate)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return s3_error(
            "NoSuchKey",
            StatusCode::NOT_FOUND,
            "The specified key does not exist.",
            &format!("/{bucket}/{key}"),
            src,
        );
    }
    let Ok(canon_file) = fs::canonicalize(&candidate) else {
        return s3_error(
            "NoSuchKey",
            StatusCode::NOT_FOUND,
            "The specified key does not exist.",
            &format!("/{bucket}/{key}"),
            src,
        );
    };
    if !canon_file.starts_with(&canon_bucket) || !canon_file.is_file() {
        return s3_error(
            "NoSuchKey",
            StatusCode::NOT_FOUND,
            "The specified key does not exist.",
            &format!("/{bucket}/{key}"),
            src,
        );
    }

    let Ok(data) = fs::read(&canon_file) else {
        return s3_error(
            "NoSuchKey",
            StatusCode::NOT_FOUND,
            "The specified key does not exist.",
            &format!("/{bucket}/{key}"),
            src,
        );
    };
    let content_len = data.len();
    let etag = format!("\"{}\"", hex::encode(Md5::digest(&data)));
    let mut hdrs = base_headers();
    hdrs.push(("ETag", etag));
    hdrs.push(("Last-Modified", rfc2822_time(cfg.mtime_secs)));
    hdrs.push(("Accept-Ranges", "bytes".to_string()));
    hdrs.push(("Content-Length", content_len.to_string()));
    let body = if method == Method::HEAD {
        Vec::new()
    } else {
        data
    };
    S3Reply {
        status: StatusCode::OK,
        body,
        content_type: "application/octet-stream",
        headers: hdrs,
        cred_src: src,
    }
}

fn append_access_log(path: &Path, rec: &serde_json::Value) {
    let Ok(_guard) = ACCESS_LOG_LOCK.lock() else {
        return;
    };
    if let Ok(line) = serde_json::to_string(rec) {
        let _ = append_jsonl_default(path, &line);
    }
}

pub fn router(cfg: Arc<S3Config>) -> Router {
    Router::new().fallback(handle_axum).with_state(cfg)
}

async fn handle_axum(State(cfg): State<Arc<S3Config>>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let peer_src = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let ua = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let full_path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| uri.path().to_string());

    let reply = handle_s3(
        &cfg,
        &method,
        uri.path(),
        uri.query().unwrap_or(""),
        &headers,
    );

    if let Some(ref cred_src) = reply.cred_src
        && cred_src.starts_with("shield_hmac:")
        && let (Some(url), Some(canary_key)) = (&cfg.shield_notify_url, cfg.shield_canary_key)
    {
        let notify_url = url.clone();
        let notify_source = peer_src.clone();
        let notify_cred = cred_src.clone();
        tokio::spawn(async move {
            let _ = notify_shield_canary_hit(
                &notify_url,
                &canary_key,
                &notify_source,
                &notify_cred,
            )
            .await;
        });
    }

    if let Some(ref log_path) = cfg.log_path {
        let rec = json!({
            "ts": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "src": peer_src,
            "method": method.as_str(),
            "path": full_path,
            "status": reply.status.as_u16(),
            "cred_src": reply.cred_src,
            "ua": ua,
        });
        append_access_log(log_path, &rec);
    }

    let mut builder = Response::builder()
        .status(reply.status)
        .header("Content-Type", reply.content_type);
    for (k, v) in reply.headers {
        if let Ok(hv) = HeaderValue::from_str(&v) {
            builder = builder.header(k, hv);
        }
    }
    builder
        .body(Body::from(reply.body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Fire-and-forget, bounded-timeout (250ms), fail-open signed HTTP POST to
/// `artexpot-shield`'s `/internal/shield/s3-canary-hit` endpoint.
pub async fn notify_shield_canary_hit(
    url: &str,
    canary_key: &[u8; 32],
    source: &str,
    cred_src: &str,
) -> Result<(), std::io::Error> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let Some(rest) = url.strip_prefix("http://") else {
        return Ok(());
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/internal/shield/s3-canary-hit"),
    };
    if authority.is_empty() {
        return Ok(());
    }
    let host_port = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };

    let body = serde_json::to_vec(&json!({
        "source": source,
        "cred_src": cred_src,
    }))
    .unwrap_or_default();
    let ts = Utc::now().timestamp();
    let sig = artexpot_shield::canary::sign_s3_bridge_request(canary_key, ts, &body);

    let req = format!(
        concat!(
            "POST {path} HTTP/1.1\r\n",
            "Host: {host}\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: {len}\r\n",
            "X-Shield-S3-Timestamp: {ts}\r\n",
            "X-Shield-S3-Signature: {sig}\r\n",
            "Connection: close\r\n\r\n"
        ),
        path = path,
        host = authority,
        len = body.len(),
        ts = ts,
        sig = sig,
    );

    let fut = async {
        let mut stream = TcpStream::connect(&host_port).await?;
        stream.write_all(req.as_bytes()).await?;
        stream.write_all(&body).await?;
        stream.flush().await?;
        let mut buf = Vec::with_capacity(256);
        let _ = stream.take(1024).read_to_end(&mut buf).await;
        Ok::<(), std::io::Error>(())
    };
    let _ = tokio::time::timeout(std::time::Duration::from_millis(250), fut).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    async fn http_roundtrip(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        s.flush().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn s3_list_get_and_traversal_defense() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        fs::create_dir_all(root.join("backups/2026")).unwrap();
        fs::write(root.join("backups/2026/manifest.txt"), b"decoy-manifest").unwrap();
        fs::write(tmp.path().join("secret.txt"), b"outside-root").unwrap();
        // Symlink escape and symlink directory cycle inside bucket
        symlink(
            tmp.path().join("secret.txt"),
            root.join("backups/escape.txt"),
        )
        .unwrap();
        symlink(root.join("backups"), root.join("backups/loop")).unwrap();

        let mut creds = HashMap::new();
        creds.insert(
            "AKIAEXAMPLE123".to_string(),
            S3Credential {
                buckets: vec!["backups".to_string()],
                src: Some("decoy-backup-key".to_string()),
            },
        );
        let cfg = S3Config {
            root,
            creds,
            mtime_secs: DEFAULT_MTIME_SECS,
            log_path: None,
            shield_canary_key: None,
            shield_notify_url: None,
        };

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            "authorization",
            HeaderValue::from_static(
                "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request",
            ),
        );

        // ListBuckets
        let r = handle_s3(&cfg, &Method::GET, "/", "", &hdrs);
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.cred_src.as_deref(), Some("decoy-backup-key"));
        assert!(String::from_utf8_lossy(&r.body).contains("<Name>backups</Name>"));

        // ListObjectsV2 with delimiter — symlinks and symlink loops must be skipped
        let r = handle_s3(
            &cfg,
            &Method::GET,
            "/backups",
            "list-type=2&delimiter=/",
            &hdrs,
        );
        assert_eq!(r.status, StatusCode::OK);
        let xml = String::from_utf8_lossy(&r.body);
        assert!(xml.contains("<Prefix>2026/</Prefix>"));
        assert!(xml.contains("<KeyCount>1</KeyCount>"));
        assert!(!xml.contains("escape.txt"));
        assert!(!xml.contains("loop"));

        // GET object
        let r = handle_s3(&cfg, &Method::GET, "/backups/2026/manifest.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, b"decoy-manifest");

        // HEAD object must report real non-zero Content-Length and empty body
        let r = handle_s3(&cfg, &Method::HEAD, "/backups/2026/manifest.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.is_empty());
        assert!(
            r.headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-length") && v == "14")
        );

        // Path traversal and symlink escape attempts must return 404 NoSuchKey
        let r = handle_s3(&cfg, &Method::GET, "/backups/../../secret.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert!(String::from_utf8_lossy(&r.body).contains("NoSuchKey"));

        let r = handle_s3(&cfg, &Method::GET, "/backups/escape.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert!(String::from_utf8_lossy(&r.body).contains("NoSuchKey"));

        // Write method must be denied
        let r = handle_s3(&cfg, &Method::PUT, "/backups/new.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn live_s3_loopback_http_and_access_log() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        let log_path = tmp.path().join("state/s3_access.jsonl");
        fs::create_dir_all(root.join("backups/2026")).unwrap();
        fs::write(root.join("backups/2026/manifest.txt"), b"decoy-manifest").unwrap();
        fs::write(tmp.path().join("secret.txt"), b"outside-root").unwrap();
        symlink(
            tmp.path().join("secret.txt"),
            root.join("backups/escape.txt"),
        )
        .unwrap();
        symlink(root.join("backups"), root.join("backups/loop")).unwrap();

        let mut creds = HashMap::new();
        creds.insert(
            "AKIAEXAMPLE123".to_string(),
            S3Credential {
                buckets: vec!["backups".to_string()],
                src: Some("decoy-backup-key".to_string()),
            },
        );
        let cfg = Arc::new(S3Config {
            root,
            creds,
            mtime_secs: DEFAULT_MTIME_SECS,
            log_path: Some(log_path.clone()),
            shield_canary_key: None,
            shield_notify_url: None,
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(cfg);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let auth = "Authorization: AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE123/20261201/us-east-1/s3/aws4_request\r\nUser-Agent: s3-probe-test\r\nConnection: close\r\n\r\n";

        // 1. ListBuckets
        let resp = http_roundtrip(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("<Name>backups</Name>"));

        // 2. ListObjectsV2 (excludes symlinks & loops)
        let resp = http_roundtrip(
            addr,
            &format!("GET /backups?list-type=2 HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("<Key>2026/manifest.txt</Key>"));
        assert!(!resp.contains("escape.txt"));
        assert!(!resp.contains("loop"));

        // 3. GET object
        let resp = http_roundtrip(
            addr,
            &format!("GET /backups/2026/manifest.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("\r\n\r\ndecoy-manifest"));

        // 4. HEAD object — real non-zero Content-Length on wire and empty body
        let resp = http_roundtrip(
            addr,
            &format!("HEAD /backups/2026/manifest.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        let (head_part, body_part) = resp.split_once("\r\n\r\n").unwrap();
        assert!(body_part.is_empty(), "HEAD response body must be empty");
        assert!(
            head_part
                .to_ascii_lowercase()
                .contains("content-length: 14"),
            "HEAD must send real Content-Length: 14, got:\n{head_part}"
        );

        // 5. Path traversal 404
        let resp = http_roundtrip(
            addr,
            &format!("GET /backups/../../secret.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"));

        // 6. Symlink escape 404
        let resp = http_roundtrip(
            addr,
            &format!("GET /backups/escape.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404 Not Found"));

        srv.abort();

        // Verify JSONL access log recorded all 6 requests with peer src, cred_src, ua, status
        let entries: Vec<serde_json::Value> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(entries.len(), 6);
        for e in &entries {
            assert_eq!(e["src"].as_str(), Some("127.0.0.1"));
            assert_eq!(e["cred_src"].as_str(), Some("decoy-backup-key"));
            assert_eq!(e["ua"].as_str(), Some("s3-probe-test"));
            assert!(e["ts"].as_str().unwrap().ends_with('Z'));
        }
        assert_eq!(entries[3]["method"].as_str(), Some("HEAD"));
        assert_eq!(entries[3]["status"].as_u64(), Some(200));
        assert_eq!(entries[4]["status"].as_u64(), Some(404));
        assert_eq!(entries[5]["status"].as_u64(), Some(404));
    }

    #[tokio::test]
    async fn live_s3_verifies_shield_hmac_canary_keys_and_logs_attribution() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        let log_path = tmp.path().join("state/s3_access.jsonl");
        fs::create_dir_all(root.join("backups/2026")).unwrap();
        fs::write(root.join("backups/2026/manifest.txt"), b"decoy-manifest").unwrap();

        let canary_key = [0x5Au8; 32];
        let (access_key_id, _secret_key, visitor_tag) =
            artexpot_shield::canary::mint_s3_canary_credentials(
                &canary_key,
                "203.0.113.42",
                "test-site",
            );
        let expected_cred_src = format!("shield_hmac:{visitor_tag}");

        // Point notify_url to a closed local port to prove S3 responses NEVER stall or fail when Shield is unreachable!
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let cfg = Arc::new(S3Config {
            root,
            creds: HashMap::new(),
            mtime_secs: DEFAULT_MTIME_SECS,
            log_path: Some(log_path.clone()),
            shield_canary_key: Some(canary_key),
            shield_notify_url: Some(format!("http://{closed_addr}/internal/shield/s3-canary-hit")),
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = router(cfg);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // 1. Valid Shield-minted HMAC canary key lists buckets and reads objects
        let auth = format!(
            "Authorization: AWS4-HMAC-SHA256 Credential={access_key_id}/20261201/us-east-1/s3/aws4_request\r\nUser-Agent: aws-cli/2.15\r\nConnection: close\r\n\r\n"
        );
        let resp = http_roundtrip(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        assert!(resp.contains("<Name>backups</Name>"));

        let resp = http_roundtrip(
            addr,
            &format!("GET /backups/2026/manifest.txt HTTP/1.1\r\nHost: localhost\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.ends_with("decoy-manifest"));

        // 2. Write attempt with canary key must still be 403 AccessDenied
        let resp = http_roundtrip(
            addr,
            &format!("PUT /backups/evil.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n{auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        // 3. Tampered canary key must be rejected as InvalidAccessKeyId
        let mut tampered = access_key_id.clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        let bad_auth = format!(
            "Authorization: AWS4-HMAC-SHA256 Credential={tampered}/20261201/us-east-1/s3/aws4_request\r\nUser-Agent: aws-cli/2.15\r\nConnection: close\r\n\r\n"
        );
        let resp = http_roundtrip(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: localhost\r\n{bad_auth}"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(resp.contains("InvalidAccessKeyId"));

        srv.abort();

        let entries: Vec<serde_json::Value> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries[0]["cred_src"].as_str(),
            Some(expected_cred_src.as_str())
        );
        assert_eq!(
            entries[1]["cred_src"].as_str(),
            Some(expected_cred_src.as_str())
        );
        assert_eq!(
            entries[2]["cred_src"].as_str(),
            Some(expected_cred_src.as_str())
        );
        assert!(entries[3]["cred_src"].is_null());
    }
}
