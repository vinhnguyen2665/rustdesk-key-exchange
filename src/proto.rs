//! The minimal subset of RustDesk's `rendezvous.proto` this proxy needs, written as
//! hand-derived `prost` messages so the build needs no `protoc`.
//!
//! Field numbers are taken from `hbb_common/protos/rendezvous.proto` upstream (see
//! `proto/rendezvous_subset.proto`). Note they differ from the numbers in the original plan:
//! `punch_hole_request = 8`, `request_relay = 18`, `key_exchange = 25`.
//!
//! The proxy only *parses* these messages. Frames are always forwarded as the original
//! bytes, never re-encoded, so fields not modelled here are never lost.

use prost::Message;

#[derive(Clone, PartialEq, Message)]
pub struct KeyExchange {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub keys: Vec<Vec<u8>>,
    /// Server: newest KX version it speaks. Client: the version it picked. 0 = original scheme.
    #[prost(uint32, tag = "2")]
    pub version: u32,
    #[prost(bytes = "vec", tag = "3")]
    pub signed_params: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PunchHoleRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "5")]
    pub token: String,
    #[prost(string, tag = "6")]
    pub version: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PunchHoleResponse {
    #[prost(string, tag = "7")]
    pub other_failure: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RequestRelay {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub uuid: String,
    #[prost(string, tag = "8")]
    pub token: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RelayResponse {
    #[prost(string, tag = "2")]
    pub uuid: String,
    #[prost(string, tag = "6")]
    pub refuse_reason: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RendezvousMessage {
    #[prost(oneof = "rendezvous_message::Union", tags = "8, 11, 18, 19, 25")]
    pub union: Option<rendezvous_message::Union>,
}

pub mod rendezvous_message {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Union {
        #[prost(message, tag = "8")]
        PunchHoleRequest(super::PunchHoleRequest),
        #[prost(message, tag = "11")]
        PunchHoleResponse(super::PunchHoleResponse),
        #[prost(message, tag = "18")]
        RequestRelay(super::RequestRelay),
        #[prost(message, tag = "19")]
        RelayResponse(super::RelayResponse),
        #[prost(message, tag = "25")]
        KeyExchange(super::KeyExchange),
    }
}

use rendezvous_message::Union;

impl RendezvousMessage {
    pub fn wrap(u: Union) -> Self {
        Self { union: Some(u) }
    }

    /// Parses a frame, returning `None` for anything that is not valid protobuf (which a
    /// rendezvous frame always is) so callers can treat it as "not interesting".
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        Self::decode(bytes).ok()
    }
}

/// Wire prefix of a `RendezvousMessage` whose union is `key_exchange` (field 25,
/// length-delimited): tag varint `(25 << 3) | 2 = 202` = `[0xCA, 0x01]`.
pub const KEY_EXCHANGE_TAG: [u8; 2] = [0xCA, 0x01];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_exchange_wire_tag() {
        let m = RendezvousMessage::wrap(Union::KeyExchange(KeyExchange {
            keys: vec![vec![1, 2, 3]],
            ..Default::default()
        }));
        let b = m.encode_to_vec();
        assert_eq!(&b[..2], &KEY_EXCHANGE_TAG);
    }

    #[test]
    fn unknown_union_parses_as_none() {
        // RegisterPk is field 15: tag (15<<3)|2 = 0x7A, empty sub-message.
        let m = RendezvousMessage::parse(&[0x7A, 0x00]).unwrap();
        assert!(m.union.is_none());
    }

    #[test]
    fn punch_hole_request_token_is_field_5_of_field_8() {
        // id = "123" (field 1), token = "tok" (field 5) inside field 8.
        let inner = [0x0A, 3, b'1', b'2', b'3', 0x2A, 3, b't', b'o', b'k'];
        let mut b = vec![(8 << 3) | 2, inner.len() as u8];
        b.extend_from_slice(&inner);
        match RendezvousMessage::parse(&b).unwrap().union {
            Some(Union::PunchHoleRequest(ph)) => {
                assert_eq!(ph.id, "123");
                assert_eq!(ph.token, "tok");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
