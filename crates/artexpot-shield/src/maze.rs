//! Deterministic HMAC-SHA256 seeded synthetic decoy maze (`DecoyMaze`).
//!
//! Zero hot-path LLM calls, zero external inference keys, and zero origin
//! secrets (`DecoyNeverExposesOriginSecrets`). Supports optional symlink-safe
//! pre-baked static corpus files and embeds per-visitor HMAC-derived S3 canary
//! credentials (`artexpot-s3` cross-protocol linkage) plus `journeyPrefix/*` leads.

use crate::canary::mint_s3_canary_credentials;
use crate::config::ShieldConfig;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fs;
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct DecoyResponse {
    pub content_type: &'static str,
    pub body: String,
    pub minted_s3_key: Option<String>,
    pub journey_lead: String,
}

pub struct DecoyMaze;

impl DecoyMaze {
    /// Generate a deterministic synthetic decoy response for an attack-only probe path.
    pub fn render_probe(
        cfg: &ShieldConfig,
        canary_key: &[u8],
        source_id: &str,
        canonical_path: &str,
    ) -> DecoyResponse {
        let token = derive_token(&cfg.site_seed, source_id, canonical_path);
        let (access_key, secret_key, _tag) =
            mint_s3_canary_credentials(canary_key, source_id, &cfg.site_seed);

        // Optional pre-baked static corpus override (symlink-safe + canonical-contained)
        if let Some(ref corpus_dir) = cfg.static_corpus_dir
            && let Some(static_body) = read_static_corpus_safe(corpus_dir, canonical_path)
        {
            let lead = format!("{}corpus/{token}.json", cfg.journey_prefix);
            return DecoyResponse {
                content_type: "text/plain; charset=utf-8",
                body: static_body,
                minted_s3_key: None,
                journey_lead: lead,
            };
        }

        match canonical_path {
            "/.env" | "/.env.local" | "/.env.production" => {
                let lead = format!("{}env/{token}/config.json", cfg.journey_prefix);
                let body = format!(
                    concat!(
                        "APP_ENV=staging\n",
                        "APP_INSTANCE=decoy-{tok}\n",
                        "AWS_DEFAULT_REGION=us-east-1\n",
                        "AWS_ACCESS_KEY_ID={ak}\n",
                        "AWS_SECRET_ACCESS_KEY={sk}\n",
                        "AWS_S3_BACKUP_BUCKET=backups\n",
                        "INTERNAL_SNAPSHOT_URL={lead}\n"
                    ),
                    tok = &token[..8],
                    ak = access_key,
                    sk = secret_key,
                    lead = lead,
                );
                DecoyResponse {
                    content_type: "text/plain; charset=utf-8",
                    body,
                    minted_s3_key: Some(access_key),
                    journey_lead: lead,
                }
            }
            "/.aws/credentials" => {
                let lead = format!("{}aws/{token}/profile.json", cfg.journey_prefix);
                let body = format!(
                    concat!(
                        "# profile snapshot: {lead}\n",
                        "[default]\n",
                        "aws_access_key_id = {ak}\n",
                        "aws_secret_access_key = {sk}\n",
                        "region = us-east-1\n"
                    ),
                    lead = lead,
                    ak = access_key,
                    sk = secret_key,
                );
                DecoyResponse {
                    content_type: "text/plain; charset=utf-8",
                    body,
                    minted_s3_key: Some(access_key),
                    journey_lead: lead,
                }
            }
            "/.git/config" => {
                let lead = format!("{}git/{token}/mirror.git", cfg.journey_prefix);
                let body = format!(
                    concat!(
                        "[core]\n",
                        "\trepositoryformatversion = 0\n",
                        "\tfilemode = true\n",
                        "\tbare = false\n",
                        "[remote \"origin\"]\n",
                        "\turl = {lead}\n",
                        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
                    ),
                    lead = lead,
                );
                DecoyResponse {
                    content_type: "text/plain; charset=utf-8",
                    body,
                    minted_s3_key: None,
                    journey_lead: lead,
                }
            }
            "/backup.sql" => {
                let lead = format!("{}dumps/{token}/incremental.sql", cfg.journey_prefix);
                let body = format!(
                    concat!(
                        "-- Synthetic schema export (ref: {lead})\n",
                        "CREATE TABLE IF NOT EXISTS audit_snapshots (\n",
                        "  id VARCHAR(32) PRIMARY KEY,\n",
                        "  label VARCHAR(64) NOT NULL\n",
                        ");\n",
                        "INSERT INTO audit_snapshots VALUES ('snap-{tok}', 'archive-placeholder');\n"
                    ),
                    lead = lead,
                    tok = &token[..8],
                );
                DecoyResponse {
                    content_type: "text/plain; charset=utf-8",
                    body,
                    minted_s3_key: None,
                    journey_lead: lead,
                }
            }
            _ => {
                let lead = format!("{}probe/{token}/index.json", cfg.journey_prefix);
                let body = format!(
                    "{{\"status\":\"ok\",\"ref\":\"{lead}\",\"snapshot\":\"decoy-{}\"}}\n",
                    &token[..8]
                );
                DecoyResponse {
                    content_type: "application/json; charset=utf-8",
                    body,
                    minted_s3_key: None,
                    journey_lead: lead,
                }
            }
        }
    }

    /// Generate a deterministic follow-up response for a `journeyPrefix/*` request.
    pub fn render_journey(cfg: &ShieldConfig, source_id: &str, subpath: &str) -> DecoyResponse {
        let token = derive_token(&cfg.site_seed, source_id, subpath);
        let next_lead = format!("{}next/{token}/chunk.json", cfg.journey_prefix);
        let body = format!(
            "{{\"snapshot\":\"decoy-{}\",\"next\":\"{next_lead}\"}}\n",
            &token[..12]
        );
        DecoyResponse {
            content_type: "application/json; charset=utf-8",
            body,
            minted_s3_key: None,
            journey_lead: next_lead,
        }
    }
}

fn derive_token(site_seed: &str, source_id: &str, path: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(site_seed.as_bytes()).expect("HMAC accepts any key");
    mac.update(b"artexpot-shield:maze:v1|");
    mac.update(source_id.as_bytes());
    mac.update(b"|");
    mac.update(path.as_bytes());
    hex::encode(&mac.finalize().into_bytes()[..8])
}

fn read_static_corpus_safe(root: &Path, canonical_path: &str) -> Option<String> {
    let rel = canonical_path.trim_start_matches('/');
    if rel.is_empty() || rel.contains("..") {
        return None;
    }
    let root_canon = fs::canonicalize(root).ok()?;
    let candidate = root_canon.join(rel);
    let sym_meta = fs::symlink_metadata(&candidate).ok()?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        return None;
    }
    let cand_canon = fs::canonicalize(&candidate).ok()?;
    if !cand_canon.starts_with(&root_canon) {
        return None;
    }
    fs::read_to_string(&cand_canon).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::{generate_canary_key, verify_s3_canary_key};

    #[test]
    fn deterministic_env_decoy_mints_verifiable_s3_canary_and_journey_lead() {
        let cfg = ShieldConfig::default();
        let key = generate_canary_key();
        let r1 = DecoyMaze::render_probe(&cfg, &key, "198.51.100.7", "/.env");
        let r2 = DecoyMaze::render_probe(&cfg, &key, "198.51.100.7", "/.env");
        assert_eq!(r1.body, r2.body);
        assert!(r1.journey_lead.starts_with("/__shield/j/"));
        assert!(r1.body.contains(&r1.journey_lead));
        let ak = r1.minted_s3_key.expect("env decoy mints S3 canary key");
        assert!(
            verify_s3_canary_key(&key, &ak)
                .unwrap()
                .starts_with("shield_hmac:")
        );
    }
}
