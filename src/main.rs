//! rustdesk-keyexchange-proxy
//!
//! A TCP proxy in front of the OSS `hbbs` rendezvous port (TCP 21116) that performs the
//! `secure_tcp` key exchange RustDesk clients (1.4.1+) run when they are logged in to an API
//! server, and optionally enforces `MUST_LOGIN`.
//!
//! Three listeners share one process:
//! - `LISTEN_ADDR` (TCP 21116): rendezvous clients → hbbs, secure_tcp handled here;
//! - `WS_ID_LISTEN_ADDR` (21118, `/ws/id`): the same over WebSocket;
//! - `WS_RELAY_LISTEN_ADDR` (21119, `/ws/relay`): WebSocket relay clients → hbbr.


use anyhow::{Context, Result};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{error, info, warn};

use rustdesk_keyexchange_proxy::auth::{AuthConfig, Authenticator};
use rustdesk_keyexchange_proxy::crypto::ServerKey;
use rustdesk_keyexchange_proxy::proxy::{self, Ctx};
use rustdesk_keyexchange_proxy::ws_bridge;

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| default.to_string())
}

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

/// A listen address, or `None` when set to `off` / `none` / `disabled` / `0`.
fn env_listen(name: &str, default: &str) -> Option<String> {
    let v = env_or(name, default);
    match v.to_ascii_lowercase().as_str() {
        "off" | "none" | "disabled" | "false" | "0" => None,
        _ => Some(v),
    }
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
    let ws_id_addr = env_listen("WS_ID_LISTEN_ADDR", "0.0.0.0:21118");
    let ws_relay_addr = env_listen("WS_RELAY_LISTEN_ADDR", "0.0.0.0:21119");
    let hbbs_addr = env_or("HBBS_ADDR", "127.0.0.1:21116");
    let hbbr_addr = env_or("HBBR_ADDR", "127.0.0.1:21117");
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
        hbbr_addr: hbbr_addr.clone(),
        connect_timeout,
        first_frame_timeout,
    });

    // Bind everything before serving, so a port clash fails the start instead of one listener.
    let tcp = bind(&listen_addr).await?;
    let ws_id = match &ws_id_addr {
        Some(a) => Some(bind(a).await?),
        None => None,
    };
    let ws_relay = match &ws_relay_addr {
        Some(a) => Some(bind(a).await?),
        None => None,
    };
    info!(
        tcp = %listen_addr,
        ws_id = ws_id_addr.as_deref().unwrap_or("off"),
        ws_relay = ws_relay_addr.as_deref().unwrap_or("off"),
        hbbs = %hbbs_addr,
        hbbr = %hbbr_addr,
        "rustdesk-keyexchange-proxy started"
    );

    // `stop` ends the accept loops; `shutdown` then tells open connections to finish.
    let stop = CancellationToken::new();
    let shutdown = CancellationToken::new();
    let srv = Server {
        ctx,
        stop: stop.clone(),
        shutdown: shutdown.clone(),
        tracker: TaskTracker::new(),
        slots: Arc::new(Semaphore::new(max_conns)),
        max_conns,
    };

    let signal = {
        let stop = stop.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            info!("shutdown signal received, closing listeners");
            stop.cancel();
        })
    };

    let served = tokio::try_join!(
        srv.serve("tcp", Some(tcp), |s, p, ctx, sd| async move {
            s.set_nodelay(true).ok();
            proxy::handle_conn(s, p.to_string(), ctx, sd).await
        }),
        srv.serve("ws/id", ws_id, ws_bridge::handle_ws_id),
        srv.serve("ws/relay", ws_relay, ws_bridge::handle_ws_relay),
    );
    stop.cancel();
    signal.abort();

    srv.tracker.close();
    shutdown.cancel();
    if tokio::time::timeout(grace, srv.tracker.wait()).await.is_err() {
        warn!("{} connections still open after {:?}, exiting anyway", srv.tracker.len(), grace);
    }
    served?;
    info!("bye");
    Ok(())
}

async fn bind(addr: &str) -> Result<TcpListener> {
    TcpListener::bind(addr).await.with_context(|| format!("binding {addr}"))
}

struct Server {
    ctx: Arc<Ctx>,
    stop: CancellationToken,
    shutdown: CancellationToken,
    tracker: TaskTracker,
    /// Shared by all listeners.
    slots: Arc<Semaphore>,
    max_conns: usize,
}

impl Server {
    /// Accept loop for one listener (`None` = disabled). Each connection runs in its own task,
    /// so an error or a panic there never reaches the listener or the process.
    async fn serve<F, Fut>(&self, name: &'static str, listener: Option<TcpListener>, handler: F) -> Result<()>
    where
        F: Fn(TcpStream, SocketAddr, Arc<Ctx>, CancellationToken) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let Some(listener) = listener else { return Ok(()) };
        loop {
            let (stream, peer) = tokio::select! {
                _ = self.stop.cancelled() => return Ok(()),
                accepted = listener.accept() => match accepted {
                    Ok(x) => x,
                    Err(e) => {
                        warn!(listener = name, "accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                warn!(listener = name, %peer, "MAX_CONNECTIONS={} reached, dropping connection", self.max_conns);
                continue;
            };
            let fut = handler(stream, peer, self.ctx.clone(), self.shutdown.clone());
            self.tracker.spawn(async move {
                fut.await;
                drop(permit);
            });
        }
    }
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
