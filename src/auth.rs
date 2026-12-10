//! `MUST_LOGIN` enforcement: checks the `token` carried by `PunchHoleRequest` / `RequestRelay`.
//!
//! The token is the access token the client got from the API server's `/api/login`.
//! Verification order:
//! 1. empty token -> denied;
//! 2. `JWT_SECRET` set and the token is a valid, unexpired HS256 JWT -> allowed
//!    (compatible with lejianwen/rustdesk-server's `RUSTDESK_API_JWT_KEY`);
//! 3. `API_SERVER_URL` set -> `POST {API_SERVER_URL}/api/currentUser` with
//!    `Authorization: Bearer <token>`; 200 = valid, 401/403 = invalid. Results are cached
//!    (positive `AUTH_CACHE_TTL_SECS`, negative `AUTH_NEGATIVE_TTL_SECS`);
//! 4. neither configured -> any non-empty token is accepted (lejianwen behaviour without secret).

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};

pub const MSG_LOGIN_REQUIRED: &str = "Connection failed, please login!";
pub const MSG_TOKEN_INVALID: &str = "Token error, please log out and log back in!";
pub const MSG_AUTH_UNAVAILABLE: &str = "Authentication service unavailable, please try again later";

const CACHE_MAX_ENTRIES: usize = 10_000;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub must_login: bool,
    pub jwt_secret: Option<String>,
    pub api_server_url: Option<String>,
    pub cache_ttl: Duration,
    pub negative_ttl: Duration,
    pub request_timeout: Duration,
    /// Allow the connection when the API server cannot be reached.
    pub fail_open: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny(&'static str),
}

pub struct Authenticator {
    cfg: AuthConfig,
    http: Option<reqwest::Client>,
    cache: Mutex<HashMap<[u8; 32], (Instant, bool)>>,
}

impl Authenticator {
    pub fn new(cfg: AuthConfig) -> anyhow::Result<Self> {
        let http = match &cfg.api_server_url {
            Some(_) => Some(reqwest::Client::builder().timeout(cfg.request_timeout).build()?),
            None => None,
        };
        Ok(Self { cfg, http, cache: Mutex::new(HashMap::new()) })
    }

    pub fn enabled(&self) -> bool {
        self.cfg.must_login
    }

    pub async fn check(&self, token: &str) -> Verdict {
        if !self.cfg.must_login {
            return Verdict::Allow;
        }
        if token.is_empty() {
            return Verdict::Deny(MSG_LOGIN_REQUIRED);
        }
        if let Some(secret) = &self.cfg.jwt_secret {
            match verify_hs256(token, secret.as_bytes(), unix_now()) {
                Ok(()) => return Verdict::Allow,
                Err(e) => {
                    debug!("token is not a valid JWT: {e}");
                    if self.cfg.api_server_url.is_none() {
                        return Verdict::Deny(MSG_TOKEN_INVALID);
                    }
                }
            }
        }
        let Some(base) = &self.cfg.api_server_url else {
            return Verdict::Allow;
        };
        let h: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if let Some(valid) = self.cached(&h) {
            return if valid { Verdict::Allow } else { Verdict::Deny(MSG_TOKEN_INVALID) };
        }
        match self.ask_api(base, token).await {
            Ok(valid) => {
                self.remember(h, valid);
                if valid { Verdict::Allow } else { Verdict::Deny(MSG_TOKEN_INVALID) }
            }
            Err(e) => {
                warn!("token check against API server failed: {e}");
                if self.cfg.fail_open { Verdict::Allow } else { Verdict::Deny(MSG_AUTH_UNAVAILABLE) }
            }
        }
    }

    fn cached(&self, h: &[u8; 32]) -> Option<bool> {
        let cache = self.cache.lock().unwrap();
        let (at, valid) = cache.get(h)?;
        let ttl = if *valid { self.cfg.cache_ttl } else { self.cfg.negative_ttl };
        (at.elapsed() < ttl).then_some(*valid)
    }

    fn remember(&self, h: [u8; 32], valid: bool) {
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= CACHE_MAX_ENTRIES {
            let (pos, neg) = (self.cfg.cache_ttl, self.cfg.negative_ttl);
            cache.retain(|_, (at, v)| at.elapsed() < if *v { pos } else { neg });
            if cache.len() >= CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(h, (Instant::now(), valid));
    }

    async fn ask_api(&self, base: &str, token: &str) -> anyhow::Result<bool> {
        let http = self.http.as_ref().expect("client built when URL is set");
        let url = format!("{}/api/currentUser", base.trim_end_matches('/'));
        let resp = http.post(&url).bearer_auth(token).send().await?;
        match resp.status().as_u16() {
            200..=299 => Ok(true),
            401 | 403 => Ok(false),
            s => anyhow::bail!("unexpected HTTP status {s} from {url}"),
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Verifies an HS256 JWT signature and its `exp` claim (required, like lejianwen's server).
pub fn verify_hs256(token: &str, secret: &[u8], now: u64) -> Result<(), &'static str> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("not three dot-separated parts");
    };
    let header: serde_json::Value =
        serde_json::from_slice(&b64.decode(h).map_err(|_| "bad header encoding")?)
            .map_err(|_| "bad header json")?;
    if header.get("alg").and_then(|a| a.as_str()) != Some("HS256") {
        return Err("alg is not HS256");
    }
    let sig = b64.decode(s).map_err(|_| "bad signature encoding")?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| "bad secret")?;
    mac.update(h.as_bytes());
    mac.update(b".");
    mac.update(p.as_bytes());
    mac.verify_slice(&sig).map_err(|_| "signature mismatch")?;
    let claims: serde_json::Value =
        serde_json::from_slice(&b64.decode(p).map_err(|_| "bad payload encoding")?)
            .map_err(|_| "bad payload json")?;
    match claims.get("exp").and_then(|e| e.as_u64()) {
        Some(exp) if exp > now => Ok(()),
        Some(_) => Err("expired"),
        None => Err("no exp claim"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn make_jwt(secret: &[u8], claims: &str) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let h = b64.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let p = b64.encode(claims);
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(format!("{h}.{p}").as_bytes());
        format!("{h}.{p}.{}", b64.encode(mac.finalize().into_bytes()))
    }

    fn cfg() -> AuthConfig {
        AuthConfig {
            must_login: true,
            jwt_secret: None,
            api_server_url: None,
            cache_ttl: Duration::from_secs(60),
            negative_ttl: Duration::from_secs(10),
            request_timeout: Duration::from_secs(1),
            fail_open: false,
        }
    }

    #[test]
    fn jwt_verification() {
        let t = make_jwt(b"s3cret", r#"{"user_id":1,"exp":2000}"#);
        assert_eq!(verify_hs256(&t, b"s3cret", 1000), Ok(()));
        assert_eq!(verify_hs256(&t, b"s3cret", 2000), Err("expired"));
        assert_eq!(verify_hs256(&t, b"other", 1000), Err("signature mismatch"));
        let no_exp = make_jwt(b"s3cret", r#"{"user_id":1}"#);
        assert_eq!(verify_hs256(&no_exp, b"s3cret", 1000), Err("no exp claim"));
        assert!(verify_hs256("opaque-token", b"s3cret", 1000).is_err());
    }

    #[tokio::test]
    async fn must_login_modes() {
        let off = Authenticator::new(AuthConfig { must_login: false, ..cfg() }).unwrap();
        assert_eq!(off.check("").await, Verdict::Allow);

        let any = Authenticator::new(cfg()).unwrap();
        assert_eq!(any.check("").await, Verdict::Deny(MSG_LOGIN_REQUIRED));
        assert_eq!(any.check("whatever").await, Verdict::Allow);

        let jwt = Authenticator::new(AuthConfig { jwt_secret: Some("k".into()), ..cfg() }).unwrap();
        assert_eq!(jwt.check("opaque").await, Verdict::Deny(MSG_TOKEN_INVALID));
        let good = make_jwt(b"k", &format!(r#"{{"exp":{}}}"#, unix_now() + 60));
        assert_eq!(jwt.check(&good).await, Verdict::Allow);
    }

    /// Tiny HTTP server standing in for the FastAPI `/api/currentUser` endpoint.
    async fn fake_api(valid_token: &'static str) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                assert!(req.starts_with("post /api/currentuser "));
                let ok = req.contains(&format!("authorization: bearer {valid_token}"));
                let resp = if ok {
                    "HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}"
                } else {
                    "HTTP/1.1 401 Unauthorized\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}"
                };
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        (format!("http://{addr}"), hits)
    }

    #[tokio::test]
    async fn api_server_verification_with_cache() {
        let (url, hits) = fake_api("goodtoken").await;
        let a = Authenticator::new(AuthConfig { api_server_url: Some(url), ..cfg() }).unwrap();
        assert_eq!(a.check("goodtoken").await, Verdict::Allow);
        assert_eq!(a.check("goodtoken").await, Verdict::Allow);
        assert_eq!(a.check("badtoken").await, Verdict::Deny(MSG_TOKEN_INVALID));
        assert_eq!(a.check("badtoken").await, Verdict::Deny(MSG_TOKEN_INVALID));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2, "second lookups come from the cache");
    }

    #[tokio::test]
    async fn api_server_down_fail_closed_or_open() {
        let url = Some("http://127.0.0.1:9".to_string());
        let closed = Authenticator::new(AuthConfig { api_server_url: url.clone(), ..cfg() }).unwrap();
        assert_eq!(closed.check("t").await, Verdict::Deny(MSG_AUTH_UNAVAILABLE));
        let open = Authenticator::new(AuthConfig { api_server_url: url, fail_open: true, ..cfg() }).unwrap();
        assert_eq!(open.check("t").await, Verdict::Allow);
    }
}
