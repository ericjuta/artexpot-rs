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

use artexpot_proto::crypto::{generate_rsa_keypair, rsa_sign, rsa_verify};
use artexpot_proto::session::{LoopbackClient, SessionEngine};
use artexpot_proto::state::StateStore;
use clap::{Parser, Subcommand};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-ctl",
    about = "Defensive operator CLI for artexpot-rs"
)]
struct Cli {
    /// Root state directory (contains keys/, pub.json, c2/v2/)
    #[arg(long, env = "ARTEXPOT_STATE", default_value = "/state")]
    state_dir: PathBuf,

    #[command(subcommand)]
    cmd: Command,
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
    }
    Ok(())
}
