//! Read-only S3-compatible decoy endpoint (MinIO persona), ported from `common/s3mini.py`.
//!
//! Supports:
//! - Virtual-hosted (`<bucket>.s3.*`) and path-style (`/<bucket>/<key>`) addressing
//! - Access key extraction from `AWS4-HMAC-SHA256`, `AWS <key>:`, or `?X-Amz-Credential=`
//! - `ListBuckets`, `ListObjects` V1/V2 (`prefix`, `delimiter`), `GetBucketLocation`, `HEAD`/`GET`
//! - Canonical path-traversal protection and per-credential source attribution (`cred_src`)

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::Response;
use chrono::{DateTime, Utc};
use md5::{Digest, Md5};
use percent_encoding::percent_decode_str;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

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
    let mut out = Vec::new();
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.is_file()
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
    let Some(cred) = cfg.creds.get(&ak) else {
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
    let etag = format!("\"{}\"", hex::encode(Md5::digest(&data)));
    let mut hdrs = base_headers();
    hdrs.push(("ETag", etag));
    hdrs.push(("Last-Modified", rfc2822_time(cfg.mtime_secs)));
    hdrs.push(("Accept-Ranges", "bytes".to_string()));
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

pub fn router(cfg: Arc<S3Config>) -> Router {
    Router::new().fallback(handle_axum).with_state(cfg)
}

async fn handle_axum(State(cfg): State<Arc<S3Config>>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let reply = handle_s3(
        &cfg,
        &method,
        uri.path(),
        uri.query().unwrap_or(""),
        &headers,
    );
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn s3_list_get_and_traversal_defense() {
        let tmp = tempdir().unwrap();
        let root = tmp.path().join("buckets");
        fs::create_dir_all(root.join("backups/2026")).unwrap();
        fs::write(root.join("backups/2026/manifest.txt"), b"decoy-manifest").unwrap();
        fs::write(tmp.path().join("secret.txt"), b"outside-root").unwrap();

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

        // ListObjectsV2 with delimiter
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

        // GET object
        let r = handle_s3(&cfg, &Method::GET, "/backups/2026/manifest.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body, b"decoy-manifest");

        // Path traversal attempt must return 404 NoSuchKey
        let r = handle_s3(&cfg, &Method::GET, "/backups/../../secret.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::NOT_FOUND);
        assert!(String::from_utf8_lossy(&r.body).contains("NoSuchKey"));

        // Write method must be denied
        let r = handle_s3(&cfg, &Method::PUT, "/backups/new.txt", "", &hdrs);
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
}
