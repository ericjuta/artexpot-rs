//! Operator CLI for the defensive ArtexPot Rust rewrite (`artexpot-ctl`).
//!
//! Subcommands:
//!   keygen      Generate an RSA-3072 signing keypair (keys/c2_priv.pem, pub.json)
//!   init        Initialize v2 state directory, server DH key, and conf.json
//!   register    Register a lab canary under cross-process flock
//!   unregister  Unregister a canary under cross-process flock
//!   list        Show registrations, recorded sessions, and recent alerts
//!   timeline    Print recent timeline events as JSON
//!   selftest    Run an end-to-end local loopback handshake + poll + write-once check
//!   shield      Operate the self-hosted HTTP deception shield (init, mode, status, preview-route, snippet, unblock, activity, selftest)

use artexpot_proto::crypto::{generate_rsa_keypair, rsa_sign, rsa_verify};
use artexpot_proto::session::{LoopbackClient, SessionEngine};
use artexpot_proto::state::StateStore;
use artexpot_shield::canary::{
    generate_canary_key, load_or_create_canary_key, verify_s3_canary_key, write_canary_key_file,
};
use artexpot_shield::classifier::RouteClassifier;
use artexpot_shield::config::{ConfigManager, ShieldConfig, ShieldMode};
use artexpot_shield::engine::ShieldEngine;
use artexpot_shield::sensor::SensorAssets;
use artexpot_shield::sink::{BlockCoordinator, LocalBlockSink, NoopSink};
use artexpot_shield::store::{DecoySessionStore, now_secs};
use clap::{Parser, Subcommand, ValueEnum};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-ctl",
    about = "Defensive operator CLI for artexpot-rs"
)]
struct Cli {
    /// Root state directory (contains keys/, pub.json, c2/v2/)
    #[arg(long, env = "ARTEXPOT_STATE", default_value = "/state")]
    state_dir: PathBuf,

    /// Shield state directory (strictly isolated from artexpot-server keys)
    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_STATE",
        default_value = "/var/lib/artexpot-shield"
    )]
    shield_state_dir: PathBuf,

    /// Shared 32-byte S3 canary HMAC key path
    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_CANARY_KEY",
        default_value = "/run/artexpot-canary/s3_canary.key"
    )]
    shield_canary_key: PathBuf,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ModeArg {
    Observe,
    Enforce,
    Off,
}

#[derive(Subcommand, Debug)]
enum ShieldCommand {
    /// Initialize shield.json (Observe mode), policy.json, and dedicated 0600 s3_canary.key
    Init {
        #[arg(long, default_value = "artexpot-shield-default-seed")]
        site_seed: String,
        #[arg(long, default_value = "/__shield/j/")]
        journey_prefix: String,
        #[arg(long)]
        force: bool,
    },
    /// Switch Shield mode between observe (safe default), enforce, or off (emergency pause)
    Mode {
        #[arg(value_enum)]
        mode: ModeArg,
    },
    /// Print current Shield mode, generation, active blocks, and route summary
    Status,
    /// Dry-run route classification against current shield.json without mutating state
    PreviewRoute {
        path: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        verified_bot: bool,
    },
    /// Emit Mode 1 async Watch sensor script tag with exact SHA-384 SRI integrity hash
    Snippet {
        #[arg(long, default_value = "https://shield.example.invalid")]
        origin: String,
    },
    /// Immediately unblock a source IP from local Shield blocks
    Unblock { source: String },
    /// Print recent Shield activity events as JSON
    Activity {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run an isolated local end-to-end Shield self-test
    Selftest,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate an RSA-3072 PKCS#1 v1.5 signing keypair
    Keygen {
        #[arg(long)]
        force: bool,
        #[arg(long, default_value_t = 3072)]
        bits: usize,
    },
    /// Initialize v2 state directory and server MODP-2048 DH key
    Init {
        #[arg(long, default_value = "/v2/telemetry")]
        path: String,
        #[arg(long, default_value_t = 3600)]
        life: u64,
    },
    /// Register a lab canary (serialized with server via POSIX flock)
    Register {
        canary: String,
        #[arg(long, default_value_t = 43200)]
        ttl: u64,
        #[arg(long, default_value_t = 1)]
        max: u32,
        #[arg(long)]
        force: bool,
    },
    /// Remove a canary registration (serialized with server via POSIX flock)
    Unregister { canary: String },
    /// List registrations, sessions, and recent alerts
    List,
    /// Print recent timeline events
    Timeline {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Run a local loopback protocol self-test against the initialized state store
    Selftest {
        #[arg(long, default_value = "selftest-loopback-1")]
        canary: String,
    },
    /// Manage the self-hosted HTTP deception shield (`artexpot-shield`)
    Shield {
        #[command(subcommand)]
        cmd: ShieldCommand,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let v2_dir = cli.state_dir.join("c2").join("v2");
    let store = StateStore::new(&v2_dir);

    match cli.cmd {
        Command::Keygen { force, bits } => {
            let keys_dir = cli.state_dir.join("keys");
            let priv_path = keys_dir.join("c2_priv.pem");
            let pub_path = cli.state_dir.join("pub.json");
            if priv_path.exists() && !force {
                return Err(format!(
                    "private key already exists at {}; pass --force to replace",
                    priv_path.display()
                )
                .into());
            }
            fs::create_dir_all(&keys_dir)?;
            fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700))?;
            let (pem, pub_json) = generate_rsa_keypair(bits)?;
            fs::write(&priv_path, &pem)?;
            fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600))?;
            fs::write(&pub_path, serde_json::to_vec_pretty(&pub_json)?)?;
            let sig = rsa_sign(&pem, b"self-check")?;
            let ok = rsa_verify(&pub_json, b"self-check", &sig)?;
            if !ok {
                return Err("fresh RSA key failed self-verification".into());
            }
            println!(
                "RSA-{} keypair written (fp={}, self-check=ok)",
                bits, pub_json.fp
            );
        }
        Command::Init { path, life } => {
            let s_pub = store.init(&path, life)?;
            let dh_pub_path = cli.state_dir.join("dh_pub.hex");
            fs::write(&dh_pub_path, format!("{s_pub}\n"))?;
            println!(
                "initialized {} (path={}, dh_pub_fp={})",
                v2_dir.display(),
                path,
                &s_pub[..16]
            );
        }
        Command::Register {
            canary,
            ttl,
            max,
            force,
        } => {
            let reg = store.register(&canary, ttl, max, force)?;
            println!(
                "registered {} (max={}, generation={}, na={:.0})",
                reg.canary, reg.max, reg.generation, reg.na
            );
        }
        Command::Unregister { canary } => {
            let removed = store.unregister(&canary)?;
            if removed {
                println!("unregistered {canary}");
            } else {
                println!("was not registered: {canary}");
            }
        }
        Command::List => {
            let regs = store.list_registrations()?;
            let sessions = store.list_sessions()?;
            let alerts = store.read_jsonl_tail("alerts.jsonl", 50)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "registrations": regs,
                    "sessions": sessions,
                    "alerts": alerts,
                }))?
            );
        }
        Command::Timeline { limit } => {
            let events = store.read_jsonl_tail("timeline.jsonl", limit)?;
            println!("{}", serde_json::to_string_pretty(&events)?);
        }
        Command::Selftest { canary } => {
            let dh_pub_hex = fs::read_to_string(cli.state_dir.join("dh_pub.hex"))?
                .trim()
                .to_string();
            store.register(&canary, 600, 1, true)?;
            let engine = SessionEngine::load(
                store.clone(),
                b"{\"mode\":\"defensive-telemetry\",\"v\":2}".to_vec(),
            )?;
            let (hs, x, a, z) = LoopbackClient::build_handshake(&canary, &dh_pub_hex)?;
            let reply = engine
                .handle_frame("POST", &hs, "127.0.0.1", "artexpot-ctl-selftest")
                .ok_or("handshake rejected")?;
            let mut client = LoopbackClient::complete_handshake(&canary, &x, &a, &z, &reply)?;
            let (q, poll) = client.build_message(json!({ "m": "p" }))?;
            let poll_reply = engine
                .handle_frame("POST", &poll, "127.0.0.1", "artexpot-ctl-selftest")
                .ok_or("poll rejected")?;
            let dec = client.open_reply(q, &poll_reply)?;
            let sid_hex = hex::encode(client.keys.sid);
            // Replay must be rejected
            if engine
                .handle_frame("POST", &poll, "127.0.0.1", "artexpot-ctl-selftest")
                .is_some()
            {
                return Err("SECURITY FAILURE: replayed session message was accepted".into());
            }
            println!(
                "SELFTEST OK: canary={} sid={} echoed_q={} replay_rejected=true",
                canary, sid_hex, dec["q"]
            );
        }
        Command::Shield { cmd } => {
            handle_shield_command(&cli.shield_state_dir, &cli.shield_canary_key, cmd)?;
        }
    }
    Ok(())
}

fn load_shield_config(state_dir: &Path) -> Result<ShieldConfig, Box<dyn std::error::Error>> {
    let cfg_path = state_dir.join("shield.json");
    if cfg_path.exists() {
        Ok(ShieldConfig::from_file(&cfg_path)?)
    } else {
        Ok(ShieldConfig::default())
    }
}

fn handle_shield_command(
    state_dir: &Path,
    canary_key_path: &Path,
    cmd: ShieldCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        ShieldCommand::Init {
            site_seed,
            journey_prefix,
            force,
        } => {
            fs::create_dir_all(state_dir)?;
            let cfg_path = state_dir.join("shield.json");
            let mut cfg = ShieldConfig {
                site_seed,
                journey_prefix,
                ..ShieldConfig::default()
            };
            cfg.mode = ShieldMode::Observe;
            cfg.validate()?;
            if !cfg_path.exists() || force {
                let bytes = serde_json::to_vec_pretty(&cfg)?;
                let tmp = state_dir.join(format!("shield.json.tmp.{}", std::process::id()));
                fs::write(&tmp, &bytes)?;
                fs::rename(&tmp, &cfg_path)?;
            }
            if force {
                let key = generate_canary_key();
                write_canary_key_file(canary_key_path, &key)?;
            } else {
                let _ = load_or_create_canary_key(canary_key_path)?;
            }
            let store = DecoySessionStore::load(state_dir, cfg.max_sessions, cfg.rpm_budget)?;
            let policy = store.policy_state();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "initialized": true,
                    "state_dir": state_dir.display().to_string(),
                    "config_path": cfg_path.display().to_string(),
                    "canary_key_path": canary_key_path.display().to_string(),
                    "mode": policy.mode.as_str(),
                    "policy_gen": policy.policy_gen,
                }))?
            );
        }
        ShieldCommand::Mode { mode } => {
            let cfg = load_shield_config(state_dir)?;
            let store = DecoySessionStore::load(state_dir, cfg.max_sessions, cfg.rpm_budget)?;
            let (policy, cleared_blocks) = match mode {
                ModeArg::Off => {
                    let policy = store.set_mode_off()?;
                    let local = LocalBlockSink::load(state_dir, 0)?;
                    let cleared = local.clear_all_local()?.len();
                    (policy, cleared)
                }
                ModeArg::Observe => {
                    let policy = store.set_mode(ShieldMode::Observe)?;
                    let local = LocalBlockSink::load(state_dir, 0)?;
                    let cleared = local.clear_all_local()?.len();
                    (policy, cleared)
                }
                ModeArg::Enforce => {
                    let policy = store.set_mode(ShieldMode::Enforce)?;
                    (policy, 0)
                }
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "mode": policy.mode.as_str(),
                    "paused": policy.paused,
                    "policy_gen": policy.policy_gen,
                    "cleared_local_blocks": cleared_blocks,
                }))?
            );
        }
        ShieldCommand::Status => {
            let cfg = load_shield_config(state_dir)?;
            let store = DecoySessionStore::load(state_dir, cfg.max_sessions, cfg.rpm_budget)?;
            let policy = store.policy_state();
            let local = LocalBlockSink::load(state_dir, 0)?;
            let blocks = local.active_blocks(now_secs());
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "state_dir": state_dir.display().to_string(),
                    "mode": policy.mode.as_str(),
                    "paused": policy.paused,
                    "policy_gen": policy.policy_gen,
                    "probe_mode": cfg.probe_mode,
                    "journey_prefix": cfg.journey_prefix,
                    "sensor_path": cfg.sensor_path,
                    "sensor_map_path": cfg.sensor_map_path,
                    "beacon_path": cfg.beacon_path,
                    "active_block_count": blocks.len(),
                    "active_blocks": blocks,
                    "canary_key_present": canary_key_path.exists(),
                    "probe_path_count": cfg.probe_paths.len(),
                }))?
            );
        }
        ShieldCommand::PreviewRoute {
            path,
            method,
            verified_bot,
        } => {
            let cfg = load_shield_config(state_dir)?;
            let parsed_method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())?;
            let mut headers = HeaderMap::new();
            if verified_bot && let Some(ref hdr) = cfg.verified_bot_header {
                let name = HeaderName::from_bytes(hdr.as_bytes())?;
                let val = HeaderValue::from_str(&cfg.verified_bot_value)?;
                headers.insert(name, val);
            }
            let decision = RouteClassifier::classify(&cfg, &parsed_method, &path, &headers);
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "method": parsed_method.as_str(),
                    "path": path,
                    "verified_bot": verified_bot,
                    "probe_mode": cfg.probe_mode,
                    "decision": format!("{decision:?}"),
                }))?
            );
        }
        ShieldCommand::Snippet { origin } => {
            let cfg = load_shield_config(state_dir)?;
            let sensor = SensorAssets::build(&cfg);
            let tag = sensor.script_tag(Some(&origin));
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "script_tag": tag,
                    "sri_integrity": sensor.js_sri,
                    "script_path": sensor.sensor_path,
                    "map_path": sensor.sensor_map_path,
                }))?
            );
        }
        ShieldCommand::Unblock { source } => {
            let local = LocalBlockSink::load(state_dir, 0)?;
            let removed = local.unblock_local(std::slice::from_ref(&source))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "source": source,
                    "unblocked": removed > 0,
                }))?
            );
        }
        ShieldCommand::Activity { limit } => {
            let cfg = load_shield_config(state_dir)?;
            let store = DecoySessionStore::load(state_dir, cfg.max_sessions, cfg.rpm_budget)?;
            let events = store.read_recent_events(limit)?;
            println!("{}", serde_json::to_string_pretty(&events)?);
        }
        ShieldCommand::Selftest => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(run_shield_selftest())?;
        }
    }
    Ok(())
}

async fn run_shield_selftest() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!(
        "artexpot-shield-selftest-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;
    let canary_key = generate_canary_key();
    let cfg = ShieldConfig::default();
    let cfg_mgr = Arc::new(ConfigManager::new(cfg.clone())?);
    let store = Arc::new(DecoySessionStore::load(
        &base,
        cfg.max_sessions,
        cfg.rpm_budget,
    )?);
    let local = Arc::new(LocalBlockSink::load(&base, 0)?);
    let blocks = Arc::new(BlockCoordinator::new(
        &base,
        local,
        Some(Arc::new(NoopSink)),
        64,
    ));
    let engine = ShieldEngine::new(cfg_mgr, store, blocks, canary_key);
    let hdrs = HeaderMap::new();

    // 1. Observe mode: /.env returns 404 and never traps or blocks
    let obs = engine
        .handle_request(&Method::GET, "/.env", &hdrs, "198.51.100.77", &[])
        .await;
    if obs.status != StatusCode::NOT_FOUND {
        let _ = fs::remove_dir_all(&base);
        return Err(format!("expected 404 in observe mode, got {}", obs.status).into());
    }

    // 2. Enforce mode: /.env returns synthetic decoy with verifiable HMAC S3 canary
    engine.set_mode(ShieldMode::Enforce)?;
    let env_resp = engine
        .handle_request(&Method::GET, "/.env", &hdrs, "198.51.100.77", &[])
        .await;
    if env_resp.status != StatusCode::OK {
        let _ = fs::remove_dir_all(&base);
        return Err(format!("expected 200 synthetic decoy, got {}", env_resp.status).into());
    }
    let minted_ak = env_resp
        .body
        .lines()
        .find_map(|l| l.strip_prefix("AWS_ACCESS_KEY_ID="))
        .ok_or("missing AWS_ACCESS_KEY_ID in synthetic /.env")?
        .trim();
    let verified = verify_s3_canary_key(&canary_key, minted_ak)
        .ok_or("minted S3 canary key failed HMAC verification")?;

    // 3. Follow-through into journeyPrefix triggers bounded 403 block with x-request-id
    let journey_path = format!("{}backup-index", cfg.journey_prefix);
    let _ = engine
        .handle_request(&Method::GET, &journey_path, &hdrs, "198.51.100.77", &[])
        .await;
    let blocked = engine
        .handle_request(&Method::GET, "/.env", &hdrs, "198.51.100.77", &[])
        .await;
    if blocked.status != StatusCode::FORBIDDEN || blocked.request_id.is_empty() {
        let _ = fs::remove_dir_all(&base);
        return Err(format!(
            "expected 403 with x-request-id after journey follow-through, got {}",
            blocked.status
        )
        .into());
    }

    // 4. Unblock clears the source cleanly
    let unblocked = engine.blocks().unblock_source("198.51.100.77").await?;
    let _ = fs::remove_dir_all(&base);
    if !unblocked {
        return Err("expected unblock_source to remove active block".into());
    }

    println!(
        "SHIELD SELFTEST OK: observe=404 enforce_decoy=200 canary_src={} block=403 x_request_id={} unblock=true",
        verified, blocked.request_id
    );
    Ok(())
}
