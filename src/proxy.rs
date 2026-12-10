//! Per-connection proxy logic.
//!
//! ```text
//! client ──TCP──▶ proxy ──TCP──▶ hbbs
//!   1. proxy → client : KeyExchange{ keys:[sign(eph_pk)] }        (always, right after accept)
//!   2. client → proxy : first frame
//!        KeyExchange{keys:[client_pk, sealed_key]} → encrypted mode (decrypt c→s, encrypt s→c)
//!        anything else (old / logged-out client)   → plaintext mode, frame forwarded as is
//! ```
//!
//! Sending the KeyExchange to every client is what lejianwen/rustdesk-server and hbbs-pro do:
//! clients that don't run `secure_tcp` simply ignore the unknown message.

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use prost::Message;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::auth::{Authenticator, Verdict};
use crate::codec::{read_frame, write_frame};
use crate::crypto::{Handshake, Opener, Sealer, ServerKey};
use crate::proto::{
    PunchHoleResponse, RelayResponse, RendezvousMessage, rendezvous_message::Union,
};

const HANDSHAKE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

pub struct Ctx {
    pub key: ServerKey,
    pub auth: Authenticator,
    pub hbbs_addr: String,
    pub connect_timeout: Duration,
    /// How long to wait for the client's first frame (hbbs itself closes idle TCP after 30 s).
    pub first_frame_timeout: Duration,
}

pub async fn handle_conn(client: TcpStream, peer: SocketAddr, ctx: Arc<Ctx>, shutdown: CancellationToken) {
    debug!(%peer, "accepted");
    match handle_inner(client, peer, &ctx, &shutdown).await {
        Ok(()) => debug!(%peer, "closed"),
        Err(e) => debug!(%peer, "closed: {e:#}"),
    }
}

async fn handle_inner(mut client: TcpStream, peer: SocketAddr, ctx: &Ctx, shutdown: &CancellationToken) -> Result<()> {
    client.set_nodelay(true).ok();

    // Phase 1: the server speaks first.
    let hs = Handshake::new();
    timeout(HANDSHAKE_WRITE_TIMEOUT, write_frame(&mut client, &hs.phase1_message(&ctx.key)))
        .await
        .context("timed out sending KeyExchange")??;

    let mut upstream = timeout(ctx.connect_timeout, TcpStream::connect(&ctx.hbbs_addr))
        .await
        .with_context(|| format!("timed out connecting to hbbs at {}", ctx.hbbs_addr))?
        .with_context(|| format!("connecting to hbbs at {}", ctx.hbbs_addr))?;
    upstream.set_nodelay(true).ok();

    // Read the first frame straight from the socket (no buffering), so that in raw mode
    // nothing read ahead is lost.
    let first = tokio::select! {
        r = timeout(ctx.first_frame_timeout, read_frame(&mut client)) => match r {
            Err(_) => bail!("no data from client within {:?}", ctx.first_frame_timeout),
            Ok(r) => match r? {
                Some(f) => f,
                None => return Ok(()),
            },
        },
        _ = shutdown.cancelled() => return Ok(()),
    };

    let reply = match RendezvousMessage::parse(&first).and_then(|m| m.union) {
        Some(Union::KeyExchange(ke)) => Some(ke),
        _ => None,
    };

    if let Some(reply) = reply {
        let (sealer, opener) = hs.complete(&reply).context("key exchange")?;
        info!(%peer, "connection secured (secure_tcp)");
        return pipe_framed(client, upstream, Some((sealer, opener)), None, peer, ctx, shutdown).await;
    }
    drop(hs);

    if ctx.auth.enabled() {
        // Must look inside every frame for tokens, so stay framed even without encryption.
        debug!(%peer, "plaintext client (no KeyExchange), framed mode for MUST_LOGIN");
        return pipe_framed(client, upstream, None, Some(first), peer, ctx, shutdown).await;
    }

    debug!(%peer, "plaintext client (no KeyExchange), raw passthrough");
    write_frame(&mut upstream, &first).await?;
    tokio::select! {
        r = tokio::io::copy_bidirectional(&mut client, &mut upstream) => { r?; }
        _ = shutdown.cancelled() => {}
    }
    Ok(())
}

/// What the client→hbbs direction ended with.
enum C2U {
    Eof,
    Denied,
}

async fn pipe_framed(
    client: TcpStream,
    upstream: TcpStream,
    crypto: Option<(Sealer, Opener)>,
    first: Option<Bytes>,
    peer: SocketAddr,
    ctx: &Ctx,
    shutdown: &CancellationToken,
) -> Result<()> {
    let (client_r, client_w) = client.into_split();
    let (up_r, up_w) = upstream.into_split();
    let (sealer, opener) = match crypto {
        Some((s, o)) => (Some(s), Some(o)),
        None => (None, None),
    };

    // A single task owns the client's write half, so the send nonce only advances in one
    // place and both directions can queue messages (hbbs replies, our own refusals).
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    let writer = tokio::spawn(client_writer(client_w, rx, sealer));

    let result = {
        let up2c = hbbs_to_client(up_r, tx.clone());
        let c2u = client_to_hbbs(client_r, up_w, opener, first, tx, peer, ctx);
        tokio::select! {
            r = up2c => r.map(|_| ()),
            r = c2u => r.map(|_| ()),
            _ = shutdown.cancelled() => Ok(()),
        }
        // both futures (and every Sender) are dropped here, which lets the writer finish
    };

    // Let queued messages (e.g. a refusal) reach the client before the socket goes away.
    let mut writer = writer;
    if timeout(WRITER_DRAIN_TIMEOUT, &mut writer).await.is_err() {
        writer.abort();
    }
    result
}

async fn client_writer(mut w: OwnedWriteHalf, mut rx: mpsc::Receiver<Bytes>, mut sealer: Option<Sealer>) -> Result<()> {
    while let Some(msg) = rx.recv().await {
        match sealer.as_mut() {
            Some(s) => write_frame(&mut w, &s.seal(&msg)).await?,
            None => write_frame(&mut w, &msg).await?,
        }
    }
    w.shutdown().await.ok();
    Ok(())
}

async fn hbbs_to_client(up_r: OwnedReadHalf, tx: mpsc::Sender<Bytes>) -> Result<()> {
    let mut up_r = BufReader::new(up_r);
    while let Some(frame) = read_frame(&mut up_r).await.context("reading from hbbs")? {
        if tx.send(frame).await.is_err() {
            break; // client writer gone
        }
    }
    Ok(())
}

async fn client_to_hbbs(
    client_r: OwnedReadHalf,
    mut up_w: OwnedWriteHalf,
    mut opener: Option<Opener>,
    first: Option<Bytes>,
    tx: mpsc::Sender<Bytes>,
    peer: SocketAddr,
    ctx: &Ctx,
) -> Result<C2U> {
    let mut client_r = BufReader::new(client_r);
    let mut pending = first;
    loop {
        let frame = match pending.take() {
            Some(f) => f,
            None => match read_frame(&mut client_r).await.context("reading from client")? {
                Some(f) => f,
                None => return Ok(C2U::Eof),
            },
        };
        let plain: Bytes = match opener.as_mut() {
            Some(o) => o.open(&frame)?.into(),
            None => frame,
        };
        if let Some(refusal) = screen(&plain, peer, &ctx.auth).await {
            let _ = tx.send(refusal).await;
            return Ok(C2U::Denied);
        }
        write_frame(&mut up_w, &plain).await.context("writing to hbbs")?;
    }
}

/// `MUST_LOGIN`: returns the refusal to send back when a connection request lacks a valid token.
async fn screen(plain: &[u8], peer: SocketAddr, auth: &Authenticator) -> Option<Bytes> {
    if !auth.enabled() {
        return None;
    }
    let msg = RendezvousMessage::parse(plain)?;
    let refusal = match msg.union? {
        Union::PunchHoleRequest(ph) => match auth.check(&ph.token).await {
            Verdict::Allow => return None,
            Verdict::Deny(reason) => {
                warn!(%peer, target_id = %ph.id, reason, "PunchHoleRequest denied");
                Union::PunchHoleResponse(PunchHoleResponse { other_failure: reason.to_string() })
            }
        },
        Union::RequestRelay(rr) => match auth.check(&rr.token).await {
            Verdict::Allow => return None,
            Verdict::Deny(reason) => {
                warn!(%peer, target_id = %rr.id, reason, "RequestRelay denied");
                Union::RelayResponse(RelayResponse { uuid: rr.uuid, refuse_reason: reason.to_string() })
            }
        },
        _ => return None,
    };
    Some(RendezvousMessage::wrap(refusal).encode_to_vec().into())
}

#[cfg(test)]
mod tests {
    //! End-to-end: libsodium-based client (same calls as the RustDesk client) ↔ proxy ↔ fake hbbs.
    use super::*;
    use crate::auth::{AuthConfig, MSG_LOGIN_REQUIRED};
    use crate::proto::{KeyExchange, PunchHoleRequest};
    use base64::Engine as _;
    use sodiumoxide::crypto::{box_, secretbox, sign};
    use tokio::net::TcpListener;

    const SEED: [u8; 32] = [3u8; 32];

    fn server_key() -> ServerKey {
        ServerKey::from_bytes(base64::engine::general_purpose::STANDARD.encode(SEED).as_bytes()).unwrap()
    }

    fn rs_pk() -> sign::PublicKey {
        let (pk, _) = sign::keypair_from_seed(&sign::Seed(SEED));
        pk
    }

    /// Answers PunchHoleRequest with a PunchHoleResponse naming the id; echoes anything else.
    async fn fake_hbbs() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    while let Ok(Some(f)) = read_frame(&mut s).await {
                        let out = match RendezvousMessage::parse(&f).and_then(|m| m.union) {
                            Some(Union::PunchHoleRequest(ph)) => RendezvousMessage::wrap(Union::PunchHoleResponse(
                                PunchHoleResponse { other_failure: format!("hbbs saw {}", ph.id) },
                            ))
                            .encode_to_vec(),
                            _ => f.to_vec(),
                        };
                        if write_frame(&mut s, &out).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    async fn start_proxy(must_login: bool) -> (SocketAddr, CancellationToken) {
        let hbbs = fake_hbbs().await;
        let ctx = Arc::new(Ctx {
            key: server_key(),
            auth: Authenticator::new(AuthConfig {
                must_login,
                jwt_secret: None,
                api_server_url: None,
                cache_ttl: Duration::from_secs(60),
                negative_ttl: Duration::from_secs(10),
                request_timeout: Duration::from_secs(1),
                fail_open: false,
            })
            .unwrap(),
            hbbs_addr: hbbs.to_string(),
            connect_timeout: Duration::from_secs(2),
            first_frame_timeout: Duration::from_secs(5),
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let sd = CancellationToken::new();
        let sd2 = sd.clone();
        tokio::spawn(async move {
            loop {
                let (s, p) = l.accept().await.unwrap();
                tokio::spawn(handle_conn(s, p, ctx.clone(), sd2.clone()));
            }
        });
        (addr, sd)
    }

    fn punch(id: &str, token: &str) -> Vec<u8> {
        RendezvousMessage::wrap(Union::PunchHoleRequest(PunchHoleRequest {
            id: id.into(),
            token: token.into(),
            version: "1.4.1".into(),
        }))
        .encode_to_vec()
    }

    fn nonce(n: u64) -> secretbox::Nonce {
        let mut x = [0u8; 24];
        x[..8].copy_from_slice(&n.to_le_bytes());
        secretbox::Nonce(x)
    }

    /// The client half of `secure_tcp`, written with libsodium like `rustdesk/src/common.rs`.
    async fn secure_client(addr: SocketAddr) -> (TcpStream, secretbox::Key) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let f = read_frame(&mut s).await.unwrap().unwrap();
        let Some(Union::KeyExchange(ex)) = RendezvousMessage::parse(&f).unwrap().union else { panic!("no KX") };
        assert_eq!(ex.keys.len(), 1);
        let their = sign::verify(&ex.keys[0], &rs_pk()).expect("signature by the hbbs key");
        let their = box_::PublicKey::from_slice(&their).unwrap();
        let (our_pk, our_sk) = box_::gen_keypair();
        let key = secretbox::gen_key();
        let sealed = box_::seal(&key.0, &box_::Nonce([0; 24]), &their, &our_sk);
        let out = RendezvousMessage::wrap(Union::KeyExchange(KeyExchange {
            keys: vec![our_pk.0.to_vec(), sealed],
            ..Default::default()
        }));
        write_frame(&mut s, &out.encode_to_vec()).await.unwrap();
        (s, key)
    }

    fn other_failure(plain: &[u8]) -> String {
        match RendezvousMessage::parse(plain).unwrap().union {
            Some(Union::PunchHoleResponse(r)) => r.other_failure,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn secure_client_talks_to_hbbs_through_proxy() {
        let (addr, _sd) = start_proxy(false).await;
        let (mut s, key) = secure_client(addr).await;
        for n in 1..=3u64 {
            let id = format!("peer{n}");
            write_frame(&mut s, &secretbox::seal(&punch(&id, "tok"), &nonce(n), &key)).await.unwrap();
            let ct = read_frame(&mut s).await.unwrap().unwrap();
            let plain = secretbox::open(&ct, &nonce(n), &key).expect("reply encrypted with send nonce n");
            assert_eq!(other_failure(&plain), format!("hbbs saw {id}"));
        }
    }

    #[tokio::test]
    async fn plaintext_client_is_passed_through() {
        let (addr, _sd) = start_proxy(false).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        // An old / logged-out client sends right away; it will find our KX first and ignore it.
        write_frame(&mut s, &punch("old", "")).await.unwrap();
        let kx = read_frame(&mut s).await.unwrap().unwrap();
        assert!(matches!(RendezvousMessage::parse(&kx).unwrap().union, Some(Union::KeyExchange(_))));
        let r = read_frame(&mut s).await.unwrap().unwrap();
        assert_eq!(other_failure(&r), "hbbs saw old");
        // raw mode keeps working for further frames
        write_frame(&mut s, b"\x7a\x00").await.unwrap();
        assert_eq!(&read_frame(&mut s).await.unwrap().unwrap()[..], b"\x7a\x00");
    }

    #[tokio::test]
    async fn must_login_refuses_inside_the_encrypted_channel() {
        let (addr, _sd) = start_proxy(true).await;
        let (mut s, key) = secure_client(addr).await;
        write_frame(&mut s, &secretbox::seal(&punch("x", ""), &nonce(1), &key)).await.unwrap();
        let ct = read_frame(&mut s).await.unwrap().unwrap();
        let plain = secretbox::open(&ct, &nonce(1), &key).unwrap();
        assert_eq!(other_failure(&plain), MSG_LOGIN_REQUIRED);
        assert!(read_frame(&mut s).await.unwrap().is_none(), "connection closed after refusal");

        // with a token it goes through
        let (mut s, key) = secure_client(addr).await;
        write_frame(&mut s, &secretbox::seal(&punch("y", "tok"), &nonce(1), &key)).await.unwrap();
        let ct = read_frame(&mut s).await.unwrap().unwrap();
        assert_eq!(other_failure(&secretbox::open(&ct, &nonce(1), &key).unwrap()), "hbbs saw y");
    }

    #[tokio::test]
    async fn must_login_refuses_plaintext_clients_without_token() {
        let (addr, _sd) = start_proxy(true).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        write_frame(&mut s, &punch("x", "")).await.unwrap();
        let _kx = read_frame(&mut s).await.unwrap().unwrap();
        let r = read_frame(&mut s).await.unwrap().unwrap();
        assert_eq!(other_failure(&r), MSG_LOGIN_REQUIRED);
    }

    #[tokio::test]
    async fn bad_ciphertext_closes_the_connection() {
        let (addr, _sd) = start_proxy(false).await;
        let (mut s, _key) = secure_client(addr).await;
        write_frame(&mut s, &[0u8; 40]).await.unwrap();
        assert!(read_frame(&mut s).await.unwrap_or(None).is_none());
    }
}
