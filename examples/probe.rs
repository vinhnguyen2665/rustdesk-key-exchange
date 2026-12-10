//! Test client: performs the RustDesk client's half of `secure_tcp` against a server and sends
//! one `PunchHoleRequest`, using libsodium exactly like `rustdesk/src/common.rs`.
//!
//!   cargo run --example probe -- <host:port> <server public key base64> [token] [--plain]
//!
//! Prints what the server answered. Exit code 0 when an (encrypted) reply came back.

use prost::Message;
use rustdesk_keyexchange_proxy::codec::{read_frame, write_frame};
use rustdesk_keyexchange_proxy::proto::{KeyExchange, PunchHoleRequest, RendezvousMessage, rendezvous_message::Union};
use sodiumoxide::crypto::{box_, secretbox, sign};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

fn nonce(n: u64) -> secretbox::Nonce {
    let mut x = [0u8; 24];
    x[..8].copy_from_slice(&n.to_le_bytes());
    secretbox::Nonce(x)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let addr = args.get(1).expect("host:port");
    let pk_b64 = args.get(2).expect("server public key (base64)");
    let token = args.get(3).filter(|t| !t.starts_with("--")).cloned().unwrap_or_default();
    let plain = args.iter().any(|a| a == "--plain");
    use base64::Engine as _;
    let rs_pk = sign::PublicKey::from_slice(&base64::engine::general_purpose::STANDARD.decode(pk_b64)?)
        .expect("32-byte key");

    let mut s = TcpStream::connect(addr).await?;
    let t = Duration::from_secs(5);
    let punch = RendezvousMessage::wrap(Union::PunchHoleRequest(PunchHoleRequest {
        id: "999999999".into(),
        token: token.clone(),
        version: "1.4.1".into(),
    }))
    .encode_to_vec();

    if plain {
        write_frame(&mut s, &punch).await?;
        for _ in 0..2 {
            let f = timeout(t, read_frame(&mut s)).await??.expect("reply");
            println!("plain frame: {:?}", RendezvousMessage::parse(&f).map(|m| m.union));
        }
        return Ok(());
    }

    let f = timeout(t, read_frame(&mut s)).await.map_err(|_| anyhow::anyhow!("deadline has elapsed (no KeyExchange from server)"))??
        .expect("server closed");
    let Some(Union::KeyExchange(ex)) = RendezvousMessage::parse(&f).and_then(|m| m.union) else {
        anyhow::bail!("first frame is not a KeyExchange");
    };
    let their = sign::verify(&ex.keys[0], &rs_pk).map_err(|_| anyhow::anyhow!("Signature mismatch in key exchange"))?;
    println!("KeyExchange signature OK (version {})", ex.version);
    let their = box_::PublicKey::from_slice(&their).unwrap();
    let (our_pk, our_sk) = box_::gen_keypair();
    let key = secretbox::gen_key();
    let sealed = box_::seal(&key.0, &box_::Nonce([0; 24]), &their, &our_sk);
    let reply = RendezvousMessage::wrap(Union::KeyExchange(KeyExchange {
        keys: vec![our_pk.0.to_vec(), sealed],
        ..Default::default()
    }));
    write_frame(&mut s, &reply.encode_to_vec()).await?;
    write_frame(&mut s, &secretbox::seal(&punch, &nonce(1), &key)).await?;
    let ct = timeout(t, read_frame(&mut s)).await??.expect("server closed without reply");
    let pt = secretbox::open(&ct, &nonce(1), &key).map_err(|_| anyhow::anyhow!("cannot decrypt reply"))?;
    println!("decrypted reply ({} bytes, hex {}): {:?}", pt.len(), pt.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        RendezvousMessage::parse(&pt).map(|m| m.union));
    Ok(())
}
