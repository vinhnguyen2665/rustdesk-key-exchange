//! Server half of RustDesk's `secure_tcp` key exchange, and the per-connection cipher.
//!
//! Wire protocol, as implemented by the client (`rustdesk/src/common.rs::key_exchange`) and by
//! `hbb_common::tcp::{FramedStream, Encrypt}`:
//!
//! 1. Right after the TCP accept, the **server speaks first**: it sends
//!    `RendezvousMessage { key_exchange: KeyExchange { keys: [crypto_sign(eph_pk, server_sk)] } }`
//!    where `eph_pk` is a fresh Curve25519 (`crypto_box`) public key and the signed blob is
//!    libsodium's combined format: 64-byte Ed25519 signature followed by the 32-byte message.
//! 2. The client verifies it with the server public key it was configured with, generates its
//!    own ephemeral box key pair and a random 32-byte `secretbox` key, seals that key with
//!    `crypto_box(nonce = 0, their = eph_pk, ours = client_eph_sk)` and replies
//!    `KeyExchange { keys: [client_eph_pk, sealed_key] }` (in the clear).
//! 3. From then on every frame in both directions is `crypto_secretbox` (XSalsa20-Poly1305)
//!    under that symmetric key. The nonce is a little-endian u64 counter in the first 8 of 24
//!    bytes, starting at 1, with separate counters for sending and receiving. A received frame
//!    of 0 or 1 bytes is passed through unencrypted and does not advance the counter.
//!
//! Note the session cipher is `secretbox` with the client-chosen key, not `crypto_box` between
//! the two ephemeral keys; `crypto_box` is only used once, to open the sealed key.
//!
//! This implements key-exchange version 0 (the original scheme), which every client from
//! 1.4.x onward understands. We never advertise a higher version and never send
//! `signed_params`, so newer clients also pick version 0.

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use crypto_box::{
    SalsaBox,
    aead::{Aead, KeyInit, OsRng},
};
use crypto_secretbox::XSalsa20Poly1305;
use ed25519_dalek::{Signer, SigningKey};
use prost::Message;
use std::path::Path;
use zeroize::Zeroizing;

use crate::proto::{KeyExchange, RendezvousMessage, rendezvous_message::Union};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// The hbbs long-term Ed25519 key (`id_ed25519`).
pub struct ServerKey {
    signing: SigningKey,
}

impl ServerKey {
    pub fn load(path: &Path) -> Result<Self> {
        let data = Zeroizing::new(
            std::fs::read(path).with_context(|| format!("reading key file {}", path.display()))?,
        );
        Self::from_bytes(&data).with_context(|| format!("parsing key file {}", path.display()))
    }

    /// Accepts the formats hbbs uses or that are easy to produce by hand:
    /// raw 64 bytes (`seed || public`), or Base64 text of 64 bytes (what hbbs writes to
    /// `id_ed25519`) or of a 32-byte seed.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let raw: Zeroizing<Vec<u8>> = if data.len() == 64 {
            Zeroizing::new(data.to_vec())
        } else {
            let text = std::str::from_utf8(data).map_err(|_| {
                anyhow!("key is {} bytes and not text; expected 64 raw bytes or Base64", data.len())
            })?;
            Zeroizing::new(
                B64.decode(text.trim())
                    .map_err(|e| anyhow!("key is neither 64 raw bytes nor valid Base64: {e}"))?,
            )
        };
        let seed: [u8; 32] = match raw.len() {
            64 | 32 => raw[..32].try_into().unwrap(),
            n => bail!("decoded key is {n} bytes, expected 64 (seed||public) or 32 (seed)"),
        };
        let signing = SigningKey::from_bytes(&seed);
        if raw.len() == 64 && signing.verifying_key().as_bytes()[..] != raw[32..] {
            bail!("the public half of the key does not match its secret seed; the key file is corrupt");
        }
        Ok(Self { signing })
    }

    /// The public key in the Base64 form RustDesk clients are configured with (`id_ed25519.pub`).
    pub fn public_base64(&self) -> String {
        B64.encode(self.signing.verifying_key().as_bytes())
    }

    /// libsodium `crypto_sign` combined format: `signature (64) || message`.
    pub fn sign_combined(&self, msg: &[u8]) -> Vec<u8> {
        let sig = self.signing.sign(msg);
        let mut out = Vec::with_capacity(64 + msg.len());
        out.extend_from_slice(&sig.to_bytes());
        out.extend_from_slice(msg);
        out
    }
}

/// One connection's ephemeral key pair, alive only until the client's reply arrives.
pub struct Handshake {
    sk: crypto_box::SecretKey,
}

impl Default for Handshake {
    fn default() -> Self {
        Self::new()
    }
}

impl Handshake {
    pub fn new() -> Self {
        Self { sk: crypto_box::SecretKey::generate(&mut OsRng) }
    }

    pub fn public_key(&self) -> [u8; 32] {
        *self.sk.public_key().as_bytes()
    }

    /// The encoded `RendezvousMessage` the server sends first (phase 1).
    pub fn phase1_message(&self, server: &ServerKey) -> Vec<u8> {
        let pk = self.public_key();
        // X25519 public keys are canonical field elements, so bit 255 is always clear; a set
        // bit would tell new clients to demand `signed_params`, which we don't send.
        debug_assert_eq!(pk[31] & 0x80, 0);
        RendezvousMessage::wrap(Union::KeyExchange(KeyExchange {
            keys: vec![server.sign_combined(&pk)],
            ..Default::default()
        }))
        .encode_to_vec()
    }

    /// Opens the client's phase-2 reply and returns the session cipher pair.
    pub fn complete(self, reply: &KeyExchange) -> Result<(Sealer, Opener)> {
        if reply.keys.len() != 2 {
            bail!("phase-2 KeyExchange has {} keys, expected 2", reply.keys.len());
        }
        if reply.version != 0 {
            bail!("client picked key-exchange version {}, but only 0 was offered", reply.version);
        }
        let their_pk: [u8; 32] = reply.keys[0]
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("client ephemeral key is {} bytes, expected 32", reply.keys[0].len()))?;
        let their_pk = crypto_box::PublicKey::from(their_pk);
        let sealed = &reply.keys[1];
        let zero_nonce = crypto_box::Nonce::default();
        let key = Zeroizing::new(
            SalsaBox::new(&their_pk, &self.sk)
                .decrypt(&zero_nonce, sealed.as_slice())
                .map_err(|_| anyhow!("cannot open the sealed session key (box decryption failed)"))?,
        );
        if key.len() != 32 {
            bail!("session key is {} bytes, expected 32", key.len());
        }
        let cipher = XSalsa20Poly1305::new_from_slice(&key).expect("32-byte key");
        Ok((Sealer { cipher: cipher.clone(), seq: 0 }, Opener { cipher, seq: 0 }))
    }
}

fn nonce(seq: u64) -> crypto_secretbox::Nonce {
    let mut n = crypto_secretbox::Nonce::default();
    n[..8].copy_from_slice(&seq.to_le_bytes());
    n
}

/// Encrypts frames going to the client (`Encrypt::enc`).
pub struct Sealer {
    cipher: XSalsa20Poly1305,
    seq: u64,
}

impl Sealer {
    pub fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        self.seq += 1;
        self.cipher
            .encrypt(&nonce(self.seq), plain)
            .expect("XSalsa20Poly1305 encryption cannot fail for in-memory buffers")
    }
}

/// Decrypts frames coming from the client (`Encrypt::dec`).
pub struct Opener {
    cipher: XSalsa20Poly1305,
    seq: u64,
}

impl Opener {
    pub fn open(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        // hbb_common passes 0/1-byte frames through without touching the counter.
        if data.len() <= 1 {
            return Ok(data.to_vec());
        }
        self.seq += 1;
        self.cipher
            .decrypt(&nonce(self.seq), data)
            .map_err(|_| anyhow!("decryption failed at receive nonce {}", self.seq))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> (ServerKey, [u8; 64]) {
        let seed = [7u8; 32];
        let sk = SigningKey::from_bytes(&seed);
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&seed);
        raw[32..].copy_from_slice(sk.verifying_key().as_bytes());
        (ServerKey::from_bytes(&raw).unwrap(), raw)
    }

    #[test]
    fn key_loading_formats() {
        let (k, raw) = test_key();
        let b64 = B64.encode(raw);
        let from_text = ServerKey::from_bytes(format!("{b64}\n").as_bytes()).unwrap();
        assert_eq!(from_text.public_base64(), k.public_base64());
        let from_seed = ServerKey::from_bytes(B64.encode(&raw[..32]).as_bytes()).unwrap();
        assert_eq!(from_seed.public_base64(), k.public_base64());
        let mut bad = raw;
        bad[40] ^= 1;
        assert!(ServerKey::from_bytes(&bad).is_err());
        assert!(ServerKey::from_bytes(b"not a key").is_err());
    }

    /// (b) 96-byte libsodium-format signature round trip, checked with libsodium itself.
    #[test]
    fn signed_blob_verifies_with_libsodium() {
        use sodiumoxide::crypto::sign;
        let (k, raw) = test_key();
        let hs = Handshake::new();
        let blob = k.sign_combined(&hs.public_key());
        assert_eq!(blob.len(), 96);
        let pk = sign::PublicKey::from_slice(&raw[32..]).unwrap();
        let opened = sign::verify(&blob, &pk).expect("libsodium accepts our signature");
        assert_eq!(opened, hs.public_key());
        // Byte-identical to libsodium's own signing (Ed25519 is deterministic).
        let lsk = sign::SecretKey::from_slice(&raw).unwrap();
        assert_eq!(sign::sign(&hs.public_key(), &lsk), blob);
    }

    /// (b) Full exchange + secretbox traffic with increasing nonces, the client side done
    /// with libsodium exactly as `rustdesk/src/common.rs` and `hbb_common::tcp` do it.
    #[test]
    fn exchange_and_traffic_interop_with_libsodium_client() {
        use sodiumoxide::crypto::{box_, secretbox, sign};
        let (k, raw) = test_key();
        let rs_pk = sign::PublicKey::from_slice(&raw[32..]).unwrap();

        let hs = Handshake::new();
        let phase1 = RendezvousMessage::decode(&hs.phase1_message(&k)[..]).unwrap();
        let Some(Union::KeyExchange(ex)) = phase1.union else { panic!() };
        assert_eq!(ex.keys.len(), 1);
        assert_eq!(ex.version, 0);
        assert!(ex.signed_params.is_empty());

        // --- client: create_symmetric_key_msg ---
        let their_pk = sign::verify(&ex.keys[0], &rs_pk).unwrap();
        let their_pk = box_::PublicKey::from_slice(&their_pk).unwrap();
        let (our_pk, our_sk) = box_::gen_keypair();
        let key = secretbox::gen_key();
        let sealed = box_::seal(&key.0, &box_::Nonce([0; 24]), &their_pk, &our_sk);
        let reply = KeyExchange { keys: vec![our_pk.0.to_vec(), sealed], ..Default::default() };

        let (mut sealer, mut opener) = hs.complete(&reply).unwrap();
        let cnonce = |n: u64| {
            let mut x = [0u8; 24];
            x[..8].copy_from_slice(&n.to_le_bytes());
            secretbox::Nonce(x)
        };
        // client -> server, nonces 1..=3, with a 1-byte frame in between that is not encrypted
        for (i, msg) in [&b"first"[..], b"second", b"third"].iter().enumerate() {
            let ct = secretbox::seal(msg, &cnonce(i as u64 + 1), &key);
            assert_eq!(opener.open(&ct).unwrap(), *msg);
            assert_eq!(opener.open(&[0x42]).unwrap(), vec![0x42]);
        }
        // server -> client, independent counter also starting at 1
        for n in 1..=3u64 {
            let msg = format!("reply {n}");
            let ct = sealer.seal(msg.as_bytes());
            assert_eq!(secretbox::open(&ct, &cnonce(n), &key).unwrap(), msg.as_bytes());
        }
        // replayed / out-of-order frame fails
        let ct = secretbox::seal(b"x", &cnonce(1), &key);
        assert!(opener.open(&ct).is_err());
    }

    #[test]
    fn complete_rejects_malformed_replies() {
        let hs = || Handshake::new();
        assert!(hs().complete(&KeyExchange { keys: vec![vec![0; 32]], ..Default::default() }).is_err());
        assert!(hs()
            .complete(&KeyExchange { keys: vec![vec![0; 31], vec![0; 48]], ..Default::default() })
            .is_err());
        assert!(hs()
            .complete(&KeyExchange { keys: vec![vec![9; 32], vec![0; 48]], ..Default::default() })
            .is_err());
        assert!(hs()
            .complete(&KeyExchange { keys: vec![vec![9; 32], vec![0; 48]], version: 1, ..Default::default() })
            .is_err());
    }
}
