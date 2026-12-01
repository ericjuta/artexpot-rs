//! `artexpot-shield` daemon binary: self-hostable, observe-by-default defensive
//! web deception engine and `ext_authz`-style reverse-proxy check service.

use artexpot_shield::canary::load_or_create_canary_key;
use artexpot_shield::config::{ConfigManager, ShieldConfig, SinkKind};
use artexpot_shield::engine::ShieldEngine;
use artexpot_shield::http::router;
use artexpot_shield::sink::{
    BlockCoordinator, LocalBlockSink, NoopSink, WafBlockSink, WebhookBlockSink,
};
use artexpot_shield::store::{DecoySessionStore, now_secs};
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "artexpot-shield",
    about = "Self-hostable observe-by-default defensive web deception & active-defense engine"
)]
struct Args {
    #[arg(long, env = "ARTEXPOT_SHIELD_LISTEN", default_value = "127.0.0.1:18070")]
    listen: SocketAddr,

    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_STATE",
        default_value = "/var/lib/artexpot-shield"
    )]
    state_dir: PathBuf,

    #[arg(long, env = "ARTEXPOT_SHIELD_CONFIG")]
    config: Option<PathBuf>,

    #[arg(
        long,
        env = "ARTEXPOT_SHIELD_CANARY_KEY",
        default_value = "/run/artexpot-canary/s3_canary.key"
    )]
    canary_key_file: PathBuf,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    std::fs::create_dir_all(&args.state_dir)?;

    let config_path = args
        .config
        .unwrap_or_else(|| args.state_dir.join("config.json"));
    let initial_cfg = if config_path.exists() {
        ShieldConfig::from_file(&config_path)?
    } else {
        ShieldConfig::default()
    };

    let canary_key = load_or_create_canary_key(&args.canary_key_file)?;
    let store = Arc::new(DecoySessionStore::load(
        &args.state_dir,
        initial_cfg.max_sessions,
        initial_cfg.rpm_budget,
    )?);
    let persisted_pol = store.policy_state();

    let mut effective_cfg = initial_cfg.clone();
    effective_cfg.mode = persisted_pol.mode;
    let config_mgr = Arc::new(ConfigManager::new(effective_cfg.clone())?);

    let local_sink = Arc::new(LocalBlockSink::load(
        &args.state_dir,
        effective_cfg.tarpit_delay_ms,
    )?);

    let remote_sink: Option<Arc<dyn WafBlockSink>> = match effective_cfg.sink_kind {
        SinkKind::Noop => Some(Arc::new(NoopSink)),
        SinkKind::Local => None,
        SinkKind::Webhook => {
            let url = effective_cfg
                .webhook_url
                .as_deref()
                .ok_or("webhook_url required for sink_kind=webhook")?;
            let secret = effective_cfg
                .webhook_secret
                .clone()
                .ok_or("webhook_secret required for sink_kind=webhook")?;
            Some(Arc::new(WebhookBlockSink::new(
                url,
                secret,
                effective_cfg.webhook_timeout_ms,
                effective_cfg.webhook_max_writes_per_min,
            )?))
        }
    };

    let coord = Arc::new(BlockCoordinator::new(
        &args.state_dir,
        local_sink,
        remote_sink,
        effective_cfg.webhook_max_writes_per_min,
    ));

    // Background durable TTL reconciliation loop
    let bg_coord = Arc::clone(&coord);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            interval.tick().await;
            let _ = bg_coord.reconcile_tick(now_secs()).await;
            if !bg_coord.waf_healthy() && !bg_coord.pending_deletes().is_empty() {
                let _ = bg_coord.recover_and_reconcile().await;
            }
        }
    });

    let engine = Arc::new(ShieldEngine::new(config_mgr, store, coord, canary_key));
    let app = router(engine);

    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    println!(
        "artexpot-shield listening on {} (mode={}, sink={:?})",
        listener.local_addr()?,
        persisted_pol.mode.as_str(),
        effective_cfg.sink_kind
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
