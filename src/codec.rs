//! RustDesk `BytesCodec` framing.
//!
//! Every message on a RustDesk TCP connection is prefixed by a 1–4 byte little-endian
//! header. The two low bits of the first byte give the header length minus one, and the
//! remaining bits hold the payload length:
//!
//! | mode (`b0 & 3`) | header | max payload  |
//! |-----------------|--------|--------------|
//! | 0               | 1 byte | `0x3F`       |
//! | 1               | 2 bytes| `0x3FFF`     |
//! | 2               | 3 bytes| `0x3F_FFFF`  |
//! | 3               | 4 bytes| `0x3FFF_FFFF`|
//!
//! This mirrors `hbb_common::bytes_codec::BytesCodec` byte for byte (the encoder always
//! picks the shortest header).

use bytes::{Bytes, BytesMut};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Upper bound on a single frame, to stop a peer from making us allocate gigabytes by
/// announcing a huge length. Rendezvous messages are tiny; 10 MiB is very generous.
pub const MAX_FRAME_SIZE: usize = 10 * 1024 * 1024;

/// Largest payload a 4-byte header can describe.
const MAX_ENCODABLE: usize = 0x3FFF_FFFF;

/// Encodes the header for a payload of `len` bytes.
pub fn encode_header(len: usize) -> io::Result<Vec<u8>> {
    let h = if len <= 0x3F {
        vec![(len << 2) as u8]
    } else if len <= 0x3FFF {
        (((len << 2) as u16) | 0x1).to_le_bytes().to_vec()
    } else if len <= 0x3F_FFFF {
        let h = ((len << 2) as u32) | 0x2;
        h.to_le_bytes()[..3].to_vec()
    } else if len <= MAX_ENCODABLE {
        (((len << 2) as u32) | 0x3).to_le_bytes().to_vec()
    } else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large to encode"));
    };
    Ok(h)
}

/// Decodes a complete header (`hdr.len()` must equal `(hdr[0] & 3) + 1`) into a payload length.
pub fn decode_header(hdr: &[u8]) -> usize {
    let mut n = 0usize;
    for (i, b) in hdr.iter().enumerate() {
        n |= (*b as usize) << (8 * i);
    }
    n >> 2
}

/// Reads one frame. Returns `Ok(None)` on a clean EOF before the first header byte.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Bytes>> {
    let mut hdr = [0u8; 4];
    match r.read_exact(&mut hdr[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let head_len = ((hdr[0] & 0x3) + 1) as usize;
    if head_len > 1 {
        r.read_exact(&mut hdr[1..head_len]).await?;
    }
    let len = decode_header(&hdr[..head_len]);
    if len > MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes exceeds MAX_FRAME_SIZE"),
        ));
    }
    let mut buf = BytesMut::zeroed(len);
    r.read_exact(&mut buf).await?;
    Ok(Some(buf.freeze()))
}

/// Writes one frame (header + payload) and flushes.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let mut out = encode_header(payload.len())?;
    out.extend_from_slice(payload);
    w.write_all(&out).await?;
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn roundtrip(len: usize, expected_header_len: usize) {
        let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        write_frame(&mut wire, &payload).await.unwrap();
        assert_eq!(wire.len(), expected_header_len + len, "len={len}");
        assert_eq!((wire[0] & 3) as usize + 1, expected_header_len, "mode for len={len}");
        let mut rd = &wire[..];
        let got = read_frame(&mut rd).await.unwrap().unwrap();
        assert_eq!(&got[..], &payload[..]);
        assert!(read_frame(&mut rd).await.unwrap().is_none(), "clean EOF after the frame");
    }

    #[tokio::test]
    async fn all_four_header_modes_roundtrip() {
        // mode 0: 1-byte header
        roundtrip(0, 1).await;
        roundtrip(1, 1).await;
        roundtrip(0x3F, 1).await;
        // mode 1: 2-byte header
        roundtrip(0x40, 2).await;
        roundtrip(0x3FFF, 2).await;
        // mode 2: 3-byte header
        roundtrip(0x4000, 3).await;
        roundtrip(0x3F_FFFF, 3).await;
        // mode 3: 4-byte header (only header bytes checked: payloads this big exceed MAX_FRAME_SIZE)
        roundtrip(0x40_0000, 4).await;
    }

    #[test]
    fn header_bytes_match_hbb_common() {
        // Values computed by hand from hbb_common's BytesCodec::encode.
        assert_eq!(encode_header(5).unwrap(), vec![5 << 2]);
        assert_eq!(encode_header(0x40).unwrap(), vec![0x01, 0x01]); // (0x40<<2)|1 = 0x101
        assert_eq!(encode_header(0x4000).unwrap(), vec![0x02, 0x00, 0x01]); // 0x10002
        assert_eq!(encode_header(0x40_0000).unwrap(), vec![0x03, 0x00, 0x00, 0x01]); // 0x1000003
        assert_eq!(encode_header(MAX_ENCODABLE).unwrap(), vec![0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(encode_header(MAX_ENCODABLE + 1).is_err());
        for len in [0usize, 7, 0x3F, 0x40, 0x3FFF, 0x4000, 0x3F_FFFF, 0x40_0000, MAX_ENCODABLE] {
            assert_eq!(decode_header(&encode_header(len).unwrap()), len);
        }
    }

    #[tokio::test]
    async fn oversized_frame_is_rejected_without_allocating() {
        // 4-byte header announcing ~1 GiB.
        let hdr = encode_header(MAX_ENCODABLE).unwrap();
        let mut rd = &hdr[..];
        let err = read_frame(&mut rd).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn truncated_frame_is_an_error() {
        let mut wire = Vec::new();
        write_frame(&mut wire, b"hello world").await.unwrap();
        wire.truncate(5);
        let mut rd = &wire[..];
        assert!(read_frame(&mut rd).await.is_err());
    }
}
