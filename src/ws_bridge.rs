//! WebSocket ⇄ TCP bridges for RustDesk's `/ws/id` (port 21118) and `/ws/relay` (port 21119).
//!
//! ```text
//! nginx ──WS 21118──▶ proxy ──TCP (BytesCodec)──▶ hbbs:21116   (secure_tcp handled, see proxy.rs)
//! nginx ──WS 21119──▶ proxy ──TCP (BytesCodec)──▶ hbbr:21117   (bytes passed through)
//! ```
//!
//! ## Framing
//!
//! Over WebSocket RustDesk does **not** use `BytesCodec`: one binary WebSocket message carries
//! exactly one RustDesk message, with no length header (`hbb_common/src/websocket.rs`:
//! `send_bytes` → `WsMessage::Binary(bytes)`, `next()` returns each `Binary` as it is). The web
//! client does the same. Over TCP every message carries a 1–4 byte `BytesCodec` header.
//!
//! [`WsByteStream`] converts between the two so that the rest of the proxy sees the same
//! framed byte stream as on TCP:
//! - reading: each `Binary` message comes out as `header || payload`;
//! - writing: the bytes written are cut at frame boundaries and each frame's payload is sent as
//!   one `Binary` message.
//!
//! Encryption (`secretbox`) is per message on both transports, so a message encrypted for one
//! is valid on the other once re-framed. That is what lets a WebSocket peer reach hbbs/hbbr over
//! plain TCP, and talk through hbbr to a peer that uses TCP.

use anyhow::{Context as _, Result};
use bytes::{Buf, BytesMut};
use futures_util::{Sink, Stream};
use std::io::{self, Cursor};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::codec::{decode_header, encode_header};
use crate::proxy::{self, Ctx};

/// Largest message accepted from or sent to a WebSocket peer. Same as tungstenite's default and
/// RustDesk's own (`DEFAULT_MAX_MESSAGE_SIZE`). Relay traffic carries video, so this is larger
/// than the rendezvous-only `codec::MAX_FRAME_SIZE`.
pub const MAX_WS_MESSAGE: usize = 64 << 20;

/// Time allowed for the HTTP Upgrade request after the TCP connection is accepted.
const UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);

/// Once this many bytes wait in the write buffer behind a full sink, `poll_write` pushes back.
const WRITE_HIGH_WATER: usize = 256 * 1024;

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default().max_message_size(Some(MAX_WS_MESSAGE)).max_frame_size(Some(MAX_WS_MESSAGE))
}

fn ws_to_io(e: WsError) -> io::Error {
    match e {
        WsError::Io(e) => e,
        WsError::ConnectionClosed | WsError::AlreadyClosed => io::Error::new(io::ErrorKind::BrokenPipe, e),
        e => io::Error::other(e),
    }
}

/// A WebSocket presented as a `BytesCodec`-framed byte stream (see the module docs).
///
/// No background task: everything happens inside `poll_*`, so dropping the stream releases
/// everything at once.
pub struct WsByteStream<S> {
    ws: WebSocketStream<S>,
    /// The current incoming message (header + payload) and how much of it was read.
    rd: Cursor<Vec<u8>>,
    read_eof: bool,
    /// Bytes written that are not yet sent: possibly several frames, the last one incomplete.
    wbuf: BytesMut,
}

impl<S> WsByteStream<S> {
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self { ws, rd: Cursor::new(Vec::new()), read_eof: false, wbuf: BytesMut::new() }
    }

    pub fn get_ref(&self) -> &WebSocketStream<S> {
        &self.ws
    }
}

/// `Some((header_len, payload_len))` once `buf` holds a whole header.
fn frame_header(buf: &[u8]) -> io::Result<Option<(usize, usize)>> {
    let Some(&b0) = buf.first() else { return Ok(None) };
    let hlen = ((b0 & 0x3) + 1) as usize;
    if buf.len() < hlen {
        return Ok(None);
    }
    let len = decode_header(&buf[..hlen]);
    if len > MAX_WS_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame of {len} bytes exceeds MAX_WS_MESSAGE")));
    }
    Ok(Some((hlen, len)))
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsByteStream<S> {
    /// Sends every complete frame in `wbuf` as a Binary message (buffered by tungstenite, not
    /// flushed). `Ready(Ok)` means only an incomplete frame, if any, is left.
    fn poll_send_frames(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let Some((hlen, len)) = frame_header(&self.wbuf)? else { return Poll::Ready(Ok(())) };
            if self.wbuf.len() < hlen + len {
                return Poll::Ready(Ok(()));
            }
            ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(ws_to_io)?;
            self.wbuf.advance(hlen);
            let payload = self.wbuf.split_to(len).freeze();
            Pin::new(&mut self.ws).start_send(Message::Binary(payload)).map_err(ws_to_io)?;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            // Leftover of the current message first, so nothing is lost when `buf` is small.
            let pos = this.rd.position() as usize;
            let data = this.rd.get_ref();
            if pos < data.len() {
                let n = buf.remaining().min(data.len() - pos);
                buf.put_slice(&data[pos..pos + n]);
                this.rd.set_position((pos + n) as u64);
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(())); // EOF: nothing filled
            }
            let payload = match ready!(Pin::new(&mut this.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(b))) => b,
                // RustDesk accepts text frames before encryption is on; treat them as bytes.
                Some(Ok(Message::Text(t))) => t.as_bytes().to_vec().into(),
                // Pings are answered by tungstenite itself.
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Close(_))) | None => {
                    this.read_eof = true;
                    continue;
                }
                Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => {
                    this.read_eof = true;
                    continue;
                }
                Some(Err(e)) => return Poll::Ready(Err(ws_to_io(e))),
            };
            let mut msg = encode_header(payload.len())?;
            msg.extend_from_slice(&payload);
            this.rd = Cursor::new(msg);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Back-pressure: refuse more bytes while complete frames are stuck behind a full sink.
        if this.poll_send_frames(cx)?.is_pending() && this.wbuf.len() >= WRITE_HIGH_WATER {
            return Poll::Pending;
        }
        this.wbuf.extend_from_slice(buf);
        // Pending here only means the frames go out on the next write/flush (waker registered).
        let _ = this.poll_send_frames(cx)?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send_frames(cx))?;
        Pin::new(&mut this.ws).poll_flush(cx).map_err(ws_to_io)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_send_frames(cx))?;
        if !this.wbuf.is_empty() {
            debug!(bytes = this.wbuf.len(), "dropping incomplete frame at shutdown");
            this.wbuf.clear();
        }
        // Sends a Close frame. The peer may already be gone; that is a clean end too.
        match ready!(Pin::new(&mut this.ws).poll_close(cx)) {
            Ok(()) | Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => Poll::Ready(Ok(())),
            Err(e) => Poll::Ready(Err(ws_to_io(e))),
        }
    }
}

/// Runs the HTTP Upgrade (any path: `/`, `/ws/id`, `/ws/relay/`…). Returns the stream and a
/// label for logs that includes the address nginx reports in `X-Real-IP` / `X-Forwarded-For`.
pub async fn accept(tcp: TcpStream, peer: std::net::SocketAddr) -> Result<(WsByteStream<TcpStream>, String)> {
    tcp.set_nodelay(true).ok();
    let mut forwarded: Option<String> = None;
    let callback = |req: &Request, resp: Response| {
        let h = req.headers();
        forwarded = h
            .get("x-real-ip")
            .or_else(|| h.get("x-forwarded-for"))
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(',').next().unwrap_or(v).trim().to_string());
        debug!(%peer, path = %req.uri(), "websocket upgrade");
        Ok(resp)
    };
    let ws = timeout(UPGRADE_TIMEOUT, tokio_tungstenite::accept_hdr_async_with_config(tcp, callback, Some(ws_config())))
        .await
        .context("timed out waiting for the WebSocket upgrade")?
        .context("WebSocket upgrade")?;
    let label = match forwarded {
        Some(real) => format!("{real} (via {peer}, ws)"),
        None => format!("{peer} (ws)"),
    };
    Ok((WsByteStream::new(ws), label))
}

/// Port 21118: WebSocket rendezvous client → the same secure_tcp proxy as TCP 21116.
pub async fn handle_ws_id(tcp: TcpStream, peer: std::net::SocketAddr, ctx: Arc<Ctx>, shutdown: CancellationToken) {
    let (ws, label) = match accept(tcp, peer).await {
        Ok(x) => x,
        Err(e) => return debug!(%peer, "ws/id: {e:#}"),
    };
    proxy::handle_conn(ws, label, ctx, shutdown).await;
}

/// Port 21119: WebSocket relay client ⇄ hbbr, bytes passed through (re-framed only).
pub async fn handle_ws_relay(tcp: TcpStream, peer: std::net::SocketAddr, ctx: Arc<Ctx>, shutdown: CancellationToken) {
    let (ws, label) = match accept(tcp, peer).await {
        Ok(x) => x,
        Err(e) => return debug!(%peer, "ws/relay: {e:#}"),
    };
    match relay(ws, &label, &ctx, &shutdown).await {
        Ok((up, down)) => debug!(peer = %label, up, down, "ws/relay closed"),
        Err(e) => debug!(peer = %label, "ws/relay closed: {e:#}"),
    }
}

async fn relay<S: AsyncRead + AsyncWrite + Unpin>(
    mut ws: WsByteStream<S>,
    peer: &str,
    ctx: &Ctx,
    shutdown: &CancellationToken,
) -> Result<(u64, u64)> {
    let mut hbbr = timeout(ctx.connect_timeout, TcpStream::connect(&ctx.hbbr_addr))
        .await
        .with_context(|| format!("timed out connecting to hbbr at {}", ctx.hbbr_addr))?
        .with_context(|| format!("connecting to hbbr at {}", ctx.hbbr_addr))?;
    hbbr.set_nodelay(true).ok();
    info!(%peer, "ws/relay bridged to hbbr");
    let res = tokio::select! {
        r = tokio::io::copy_bidirectional(&mut ws, &mut hbbr) => r.map_err(Into::into),
        _ = shutdown.cancelled() => Ok((0, 0)),
    };
    // copy_bidirectional already shuts down each side on EOF; this covers errors and shutdown.
    let _ = timeout(Duration::from_secs(1), ws.shutdown()).await;
    let _ = hbbr.shutdown().await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{read_frame, write_frame};
    use crate::test_util::*;
    use futures_util::{SinkExt, StreamExt};
    use sodiumoxide::crypto::secretbox;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::protocol::Role;

    async fn ws_pair() -> (WsByteStream<DuplexStream>, WebSocketStream<DuplexStream>) {
        let (a, b) = tokio::io::duplex(1024);
        let server = WebSocketStream::from_raw_socket(a, Role::Server, None).await;
        let client = WebSocketStream::from_raw_socket(b, Role::Client, None).await;
        (WsByteStream::new(server), client)
    }

    fn framed(payloads: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for p in payloads {
            out.extend(encode_header(p.len()).unwrap());
            out.extend(p);
        }
        out
    }

    fn payloads() -> Vec<Vec<u8>> {
        // Covers the 1-, 2- and 3-byte headers and an empty message.
        [0usize, 1, 5, 0x3F, 0x40, 300, 0x3FFF, 0x4000, 70_000]
            .iter()
            .map(|&n| (0..n).map(|i| (i * 7 % 251) as u8).collect())
            .collect()
    }

    #[tokio::test]
    async fn writes_in_tiny_chunks_become_one_message_per_frame() {
        let (mut bs, mut client) = ws_pair().await;
        let want = payloads();
        let wire = framed(&want);
        let writer = tokio::spawn(async move {
            // 1..=3 byte writes: headers and payloads split everywhere.
            let mut i = 0;
            let mut step = 1;
            while i < wire.len() {
                let end = (i + step).min(wire.len());
                bs.write_all(&wire[i..end]).await.unwrap();
                i = end;
                step = step % 3 + 1;
            }
            bs.flush().await.unwrap();
            bs.shutdown().await.unwrap();
        });
        for p in &want {
            match client.next().await.unwrap().unwrap() {
                Message::Binary(b) => assert_eq!(&b[..], &p[..], "len {}", p.len()),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(matches!(client.next().await, Some(Ok(Message::Close(_)))), "shutdown sends Close");
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn messages_read_back_through_small_buffers() {
        let (mut bs, mut client) = ws_pair().await;
        let want = payloads();
        let to_send = want.clone();
        let sender = tokio::spawn(async move {
            for (i, p) in to_send.into_iter().enumerate() {
                if i == 2 {
                    client.send(Message::Ping(vec![1, 2].into())).await.unwrap(); // skipped
                }
                client.send(Message::Binary(p.into())).await.unwrap();
            }
            client.send(Message::Close(None)).await.unwrap();
            // keep polling so the close handshake completes
            while let Some(Ok(_)) = client.next().await {}
        });
        // Read with a 3-byte buffer: every message spans several poll_read calls.
        let mut wire = Vec::new();
        let mut chunk = [0u8; 3];
        loop {
            let n = bs.read(&mut chunk).await.unwrap();
            if n == 0 {
                break; // Close → clean EOF
            }
            wire.extend_from_slice(&chunk[..n]);
        }
        // Completes the close handshake (as copy_bidirectional / the proxy writer do).
        bs.shutdown().await.unwrap();
        drop(bs); // the server closes the TCP connection, which ends the client's read loop
        assert_eq!(wire, framed(&want));
        let mut rd = &wire[..];
        for p in &want {
            assert_eq!(&read_frame(&mut rd).await.unwrap().unwrap()[..], &p[..]);
        }
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_frame_header_is_an_error() {
        let (mut bs, _client) = ws_pair().await;
        let hdr = encode_header(MAX_WS_MESSAGE + 1).unwrap();
        let err = bs.write_all(&hdr).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    type Client = WebSocketStream<TcpStream>;

    /// Starts one listener of the given kind, as `main` does.
    async fn listen(ctx: Arc<Ctx>, relay: bool) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let sd = CancellationToken::new();
        tokio::spawn(async move {
            loop {
                let (s, p) = l.accept().await.unwrap();
                if relay {
                    tokio::spawn(handle_ws_relay(s, p, ctx.clone(), sd.clone()));
                } else {
                    tokio::spawn(handle_ws_id(s, p, ctx.clone(), sd.clone()));
                }
            }
        });
        addr
    }

    async fn ws_connect(addr: SocketAddr, path: &str) -> Client {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}{path}"), tcp).await.unwrap();
        ws
    }

    async fn next_bin(c: &mut Client) -> Vec<u8> {
        loop {
            match c.next().await.expect("message").expect("ws ok") {
                Message::Binary(b) => return b.to_vec(),
                Message::Ping(_) | Message::Pong(_) => continue,
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn secure_ws_client_talks_to_hbbs_through_proxy() {
        let ctx = ctx(fake_hbbs().await, fake_hbbr().await, false);
        let addr = listen(ctx, false).await;
        for path in ["/ws/id", "/", "/ws/id/"] {
            let mut c = ws_connect(addr, path).await;
            // Same secure_tcp handshake as on TCP, but one message per WS frame, no BytesCodec.
            let kx = next_bin(&mut c).await;
            let (reply, key) = client_key_exchange(&kx);
            c.send(Message::Binary(reply.into())).await.unwrap();
            for n in 1..=3u64 {
                let id = format!("{path}-peer{n}");
                c.send(Message::Binary(secretbox::seal(&punch(&id, "tok"), &nonce(n), &key).into())).await.unwrap();
                let ct = next_bin(&mut c).await;
                let plain = secretbox::open(&ct, &nonce(n), &key).expect("reply encrypted with send nonce n");
                assert_eq!(other_failure(&plain), format!("hbbs saw {id}"));
            }
        }
    }

    #[tokio::test]
    async fn plaintext_ws_client_is_passed_through() {
        let ctx = ctx(fake_hbbs().await, fake_hbbr().await, false);
        let addr = listen(ctx, false).await;
        let mut c = ws_connect(addr, "/ws/id").await;
        c.send(Message::Binary(punch("web", "").into())).await.unwrap();
        let _kx = next_bin(&mut c).await; // ignored by plaintext clients
        assert_eq!(other_failure(&next_bin(&mut c).await), "hbbs saw web");
        // raw mode keeps re-framing later messages
        c.send(Message::Binary(vec![0x7a, 0x00].into())).await.unwrap();
        assert_eq!(next_bin(&mut c).await, vec![0x7a, 0x00]);
    }

    #[tokio::test]
    async fn must_login_applies_to_ws_clients() {
        let ctx = ctx(fake_hbbs().await, fake_hbbr().await, true);
        let addr = listen(ctx, false).await;
        let mut c = ws_connect(addr, "/ws/id").await;
        let (reply, key) = client_key_exchange(&next_bin(&mut c).await);
        c.send(Message::Binary(reply.into())).await.unwrap();
        c.send(Message::Binary(secretbox::seal(&punch("x", ""), &nonce(1), &key).into())).await.unwrap();
        let plain = secretbox::open(&next_bin(&mut c).await, &nonce(1), &key).unwrap();
        assert_eq!(other_failure(&plain), crate::auth::MSG_LOGIN_REQUIRED);
    }

    #[tokio::test]
    async fn ws_relay_bridges_to_hbbr_and_closes_cleanly() {
        let hbbr = fake_hbbr().await;
        let ctx = ctx(fake_hbbs().await, hbbr, false);
        let addr = listen(ctx, true).await;
        let mut c = ws_connect(addr, "/ws/relay").await;
        for len in [0usize, 10, 1000, 100_000] {
            let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();
            c.send(Message::Binary(msg.clone().into())).await.unwrap();
            assert_eq!(next_bin(&mut c).await, msg, "len {len}");
        }
        c.close(None).await.unwrap();
        // The bridge answers our Close and ends the connection.
        let rest = tokio::time::timeout(Duration::from_secs(3), async { while c.next().await.is_some() {} }).await;
        assert!(rest.is_ok(), "bridge closed the WebSocket");
    }

    #[tokio::test]
    async fn ws_relay_ends_when_hbbr_closes() {
        // hbbr that reads one frame then hangs up
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hbbr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let f = read_frame(&mut s).await.unwrap().unwrap();
            write_frame(&mut s, &f).await.unwrap();
        });
        let ctx = ctx(fake_hbbs().await, hbbr, false);
        let addr = listen(ctx, true).await;
        let mut c = ws_connect(addr, "/ws/relay").await;
        c.send(Message::Binary(b"bye".to_vec().into())).await.unwrap();
        assert_eq!(next_bin(&mut c).await, b"bye");
        let end = tokio::time::timeout(Duration::from_secs(3), c.next()).await.expect("closed in time");
        assert!(matches!(end, Some(Ok(Message::Close(_))) | None), "got {end:?}");
    }
}
