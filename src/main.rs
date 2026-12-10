//! rustdesk-keyexchange-proxy
//!
//! A TCP proxy in front of the OSS `hbbs` rendezvous port (TCP 21116) that performs the
//! `secure_tcp` key exchange RustDesk clients (1.4.1+) run when they are logged in to an API
//! server, and optionally enforces `MUST_LOGIN`.


use anyhow::{Context, Result};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{error, info, warn};

use rustdesk_keyexchange_proxy::auth::{AuthConfig, Authenticator};
use rustdesk_keyexchange_proxy::crypto::ServerKey;
use rustdesk_keyexchange_proxy::proxy::{self, Ctx};

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn env_bool(name: &str, default: bool) -> bool {
    match env_opt(name).map(|v| v.to_ascii_lowercase()) {
        Some(v) => matches!(v.as_str(), "1" | "true" | "yes" | "y" | "on"),
        None => default,
    }
}

fn env_secs(name: &str, default: u64) -> Result<Duration> {
    let v = env_or(name, &default.to_string());
    Ok(Duration::from_secs(v.parse().with_context(|| format!("{name}={v} is not a number of seconds"))?))
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    if let Err(e) = run().await {
        error!("fatal: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let listen_addr = env_or("LISTEN_ADDR", "0.0.0.0:21116");
    let hbbs_addr = env_or("HBBS_ADDR", "127.0.0.1:21116");
    let key_path = PathBuf::from(env_or("KEY_FILE_PATH", "/data/id_ed25519"));
    let connect_timeout = env_secs("CONNECT_TIMEOUT_SECS", 10)?;
    let first_frame_timeout = env_secs("FIRST_FRAME_TIMEOUT_SECS", 30)?;
    let grace = env_secs("SHUTDOWN_GRACE_SECS", 5)?;
    let max_conns: usize = env_or("MAX_CONNECTIONS", "10000").parse().context("MAX_CONNECTIONS")?;

    let auth_cfg = AuthConfig {
        must_login: env_bool("MUST_LOGIN", false),
        jwt_secret: env_opt("JWT_SECRET").or_else(|| env_opt("RUSTDESK_API_JWT_KEY")),
        api_server_url: env_opt("API_SERVER_URL"),
        cache_ttl: env_secs("AUTH_CACHE_TTL_SECS", 60)?,
        negative_ttl: env_secs("AUTH_NEGATIVE_TTL_SECS", 10)?,
        request_timeout: env_secs("AUTH_TIMEOUT_SECS", 3)?,
        fail_open: env_bool("AUTH_FAIL_OPEN", false),
    };

    let key = ServerKey::load(&key_path)?;
    info!(key_file = %key_path.display(), public_key = %key.public_base64(), "loaded server key (clients must be configured with this public key)");

    if auth_cfg.must_login {
        match (&auth_cfg.jwt_secret, &auth_cfg.api_server_url) {
            (None, None) => warn!("MUST_LOGIN=true but neither JWT_SECRET nor API_SERVER_URL is set: any non-empty token is accepted"),
            (jwt, api) => info!(
                jwt = jwt.is_some(),
                api_server = api.as_deref().unwrap_or("-"),
                fail_open = auth_cfg.fail_open,
                "MUST_LOGIN enabled"
            ),
        }
    } else {
        info!("MUST_LOGIN disabled");
    }

    let ctx = Arc::new(Ctx {
        key,
        auth: Authenticator::new(auth_cfg)?,
        hbbs_addr: hbbs_addr.clone(),
        connect_timeout,
        first_frame_timeout,
    });

    let listener = TcpListener::bind(&listen_addr).await.with_context(|| format!("binding {listen_addr}"))?;
    info!(listen = %listen_addr, hbbs = %hbbs_addr, "rustdesk-keyexchange-proxy started");

    let shutdown = CancellationToken::new();
    let tracker = TaskTracker::new();
    let slots = Arc::new(Semaphore::new(max_conns));
    let mut signal = std::pin::pin!(shutdown_signal());

    loop {
        tokio::select! {
            _ = &mut signal => {
                info!("shutdown signal received, closing listener");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(x) => x,
                    Err(e) => {
                        warn!("accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    warn!(%peer, "MAX_CONNECTIONS={max_conns} reached, dropping connection");
                    continue;
                };
                let (ctx, sd) = (ctx.clone(), shutdown.clone());
                tracker.spawn(async move {
                    proxy::handle_conn(stream, peer, ctx, sd).await;
                    drop(permit);
                });
            }
        }
    }

    drop(listener);
    tracker.close();
    shutdown.cancel();
    if tokio::time::timeout(grace, tracker.wait()).await.is_err() {
        warn!("{} connections still open after {:?}, exiting anyway", tracker.len(), grace);
    }
    info!("bye");
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
