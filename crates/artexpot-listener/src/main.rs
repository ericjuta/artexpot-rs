use artexpot_listener::{
    DEFAULT_PROBE_HOLD_SECS, HELLO_WINDOW_SECS, ListenerConfig, ReplayCache, build_tls_acceptor,
    generate_self_signed_tls, parse_allowlist, serve, write_secret_file,
};
use clap::Parser;
use rand::RngCore;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-listener",
    about = "Passive TLS 1.2+ probe-capture tarpit and authenticated beacon listener"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:62311")]
    listen: SocketAddr,
    #[arg(long, default_value = "/etc/artexpot-listener")]
    conf_dir: PathBuf,
    #[arg(long, default_value = "/var/log/artexpot-listener")]
    log_dir: PathBuf,
    #[arg(long, default_value_t = DEFAULT_PROBE_HOLD_SECS)]
    probe_hold_secs: u64,
    #[arg(long, default_value_t = 30)]
    passive_linger_secs: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    fs::create_dir_all(&args.conf_dir)?;
    fs::set_permissions(&args.conf_dir, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(&args.log_dir)?;

    let tls_dir = args.conf_dir.join("tls");
    let cert_path = tls_dir.join("fullchain.pem");
    let key_path = tls_dir.join("privkey.pem");
    if !cert_path.exists() || !key_path.exists() {
        let (_, _, pin) = generate_self_signed_tls(&tls_dir)?;
        println!("generated self-signed P-256 cert, pin={pin}");
    }

    let token_path = args.conf_dir.join("link.token");
    let link_key = if token_path.exists() {
        hex::decode(fs::read_to_string(&token_path)?.trim())?
    } else {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        write_secret_file(&token_path, format!("{}\n", hex::encode(key)).as_bytes())?;
        key.to_vec()
    };

    let auto_path = args.conf_dir.join("auto.list");
    let allowlist = if auto_path.exists() {
        parse_allowlist(&fs::read_to_string(&auto_path)?)
    } else {
        parse_allowlist("127.0.0.0/8\n::1/128\n")
    };

    let replay_cache = Arc::new(ReplayCache::load(
        args.log_dir.join("seen_hellos.log"),
        HELLO_WINDOW_SECS,
    )?);
    let acceptor = build_tls_acceptor(&cert_path, &key_path)?;
    let cfg = Arc::new(ListenerConfig {
        link_key,
        log_dir: args.log_dir,
        allowlist,
        probe_hold: Duration::from_secs(args.probe_hold_secs),
        passive_linger: Duration::from_secs(args.passive_linger_secs),
        replay_cache,
    });
    let listener = TcpListener::bind(args.listen).await?;
    println!(
        "artexpot-listener (passive) listening on {}",
        listener.local_addr()?
    );
    serve(listener, acceptor, cfg).await?;
    Ok(())
}
