//! Helpers shared by the end-to-end tests of `proxy` and `ws_bridge`.

use crate::auth::{AuthConfig, Authenticator};
use crate::codec::{read_frame, write_frame};
use crate::crypto::ServerKey;
use crate::proto::{KeyExchange, PunchHoleRequest, PunchHoleResponse, RendezvousMessage, rendezvous_message::Union};
use crate::proxy::Ctx;
use base64::Engine as _;
use prost::Message;
use sodiumoxide::crypto::{box_, secretbox, sign};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

pub const SEED: [u8; 32] = [3u8; 32];

pub fn server_key() -> ServerKey {
    ServerKey::from_bytes(base64::engine::general_purpose::STANDARD.encode(SEED).as_bytes()).unwrap()
}

pub fn rs_pk() -> sign::PublicKey {
    let (pk, _) = sign::keypair_from_seed(&sign::Seed(SEED));
    pk
}

/// Answers PunchHoleRequest with a PunchHoleResponse naming the id; echoes anything else.
pub async fn fake_hbbs() -> SocketAddr {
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

/// Echoes every frame back, like a relay whose other end mirrors what it gets.
pub async fn fake_hbbr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                while let Ok(Some(f)) = read_frame(&mut s).await {
                    if write_frame(&mut s, &f).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

pub fn ctx(hbbs: SocketAddr, hbbr: SocketAddr, must_login: bool) -> Arc<Ctx> {
    Arc::new(Ctx {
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
        hbbr_addr: hbbr.to_string(),
        connect_timeout: Duration::from_secs(2),
        first_frame_timeout: Duration::from_secs(5),
    })
}

pub fn punch(id: &str, token: &str) -> Vec<u8> {
    RendezvousMessage::wrap(Union::PunchHoleRequest(PunchHoleRequest {
        id: id.into(),
        token: token.into(),
        version: "1.4.1".into(),
    }))
    .encode_to_vec()
}

pub fn nonce(n: u64) -> secretbox::Nonce {
    let mut x = [0u8; 24];
    x[..8].copy_from_slice(&n.to_le_bytes());
    secretbox::Nonce(x)
}

/// The client half of `secure_tcp`, written with libsodium like `rustdesk/src/common.rs`:
/// takes the server's KeyExchange, returns the reply to send and the stream key.
pub fn client_key_exchange(server_kx: &[u8]) -> (Vec<u8>, secretbox::Key) {
    let Some(Union::KeyExchange(ex)) = RendezvousMessage::parse(server_kx).unwrap().union else { panic!("no KX") };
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
    (out.encode_to_vec(), key)
}

pub fn other_failure(plain: &[u8]) -> String {
    match RendezvousMessage::parse(plain).unwrap().union {
        Some(Union::PunchHoleResponse(r)) => r.other_failure,
        other => panic!("unexpected {other:?}"),
    }
}
