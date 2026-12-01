//! `artexpot-shield` daemon binary: self-hostable, observe-by-default defensive
//! web deception engine and `ext_authz`-style reverse-proxy check service.

use artexpot_proto::state::read_secret_file;
use artexpot_shield::canary::load_or_create_canary_key;
use artexpot_shield::config::{ConfigManager, ShieldConfig, SinkKind};
use artexpot_shield::engine::{ShieldEngine, spawn_config_watcher};
#[cfg(unix)]
use artexpot_shield::engine::spawn_sighup_reloader;
use artexpot_shield::http::{edge_router, internal_router, router};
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

    /// Optional dedicated internal/admin listener for `/internal/shield/status`,
    /// `/internal/shield/s3-canary-hit`, and `/metrics` (e.g. `127.0.0.1:18071`).
    /// When set, `--listen` exposes only `/internal/shield/check` and decoy/sensor/beacon routes.
    #[arg(long, env = "ARTEXPOT_SHIELD_INTERNAL_LISTEN")]
    internal_listen: Option<SocketAddr>,

    /// Optional path to a `0o600` file containing the internal admin bearer token.
    #[arg(long, env = "ARTEXPOT_SHIELD_INTERNAL_TOKEN_FILE")]
    internal_token_file: Option<PathBuf>,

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

fn load_internal_token(
    token_file: Option<&PathBuf>,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(path) = token_file {
        return Ok(Some(read_secret_file(path)?));
    }
    if let Ok(tok) = std::env::var("ARTEXPOT_SHIELD_INTERNAL_TOKEN")
        && !tok.trim().is_empty()
    {
        return Ok(Some(tok.trim().to_string()));
    }
    Ok(None)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    std::fs::create_dir_all(&args.state_dir)?;

    let config_path = args
        .config
        .unwrap_or_else(|| args.state_dir.join("shield.json"));
    let initial_cfg = if config_path.exists() {
        ShieldConfig::from_file(&config_path)?
    } else {
        ShieldConfig::default()
    };

    let internal_token = load_internal_token(args.internal_token_file.as_ref())?;
    let canary_key = load_or_create_canary_key(&args.canary_key_file)?;
    let store = Arc::new(DecoySessionStore::load(
        &args.state_dir,
        initial_cfg.max_sessions,
        initial_cfg.rpm_budget,
    )?);
    let persisted_pol = store.policy_state();

    let mut effective_cfg = initial_cfg.clone();
    effective_cfg.apply_env_overrides()?;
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
                .resolve_webhook_secret()?
                .ok_or("webhook_secret or webhook_secret_file required for sink_kind=webhook")?;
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

    let engine = Arc::new(
        ShieldEngine::new(config_mgr, store, coord, canary_key).with_internal_token(internal_token),
    );

    // Live shield.json hot-reload: background mtime/size watcher (2s) + Unix SIGHUP
    let _watcher = spawn_config_watcher(
        Arc::clone(&engine),
        config_path.clone(),
        Duration::from_secs(2),
    );
    #[cfg(unix)]
    let _sighup = spawn_sighup_reloader(Arc::clone(&engine), config_path);

    if let Some(internal_addr) = args.internal_listen {
        let edge_listener = tokio::net::TcpListener::bind(args.listen).await?;
        let internal_listener = tokio::net::TcpListener::bind(internal_addr).await?;
        println!(
            "artexpot-shield listening on edge={} internal={} (mode={}, sink={:?}, require_edge_auth={})",
            edge_listener.local_addr()?,
            internal_listener.local_addr()?,
            persisted_pol.mode.as_str(),
            effective_cfg.sink_kind,
            effective_cfg.require_edge_auth
        );
        let edge_app = edge_router(Arc::clone(&engine));
        let internal_app = internal_router(engine);
        tokio::try_join!(
            axum::serve(
                edge_listener,
                edge_app.into_make_service_with_connect_info::<SocketAddr>(),
            ),
            axum::serve(
                internal_listener,
                internal_app.into_make_service_with_connect_info::<SocketAddr>(),
            ),
        )?;
    } else {
        let app = router(engine);
        let listener = tokio::net::TcpListener::bind(args.listen).await?;
        println!(
            "artexpot-shield listening on {} (mode={}, sink={:?}, require_edge_auth={})",
            listener.local_addr()?,
            persisted_pol.mode.as_str(),
            effective_cfg.sink_kind,
            effective_cfg.require_edge_auth
        );
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }
    Ok(())
}
