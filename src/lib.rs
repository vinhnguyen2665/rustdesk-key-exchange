//! Library half of `rustdesk-keyexchange-proxy`, split out so `examples/probe.rs` and
//! integration tests can reuse the codec, protobuf and crypto code.

pub mod auth;
pub mod codec;
pub mod crypto;
pub mod proto;
pub mod proxy;
pub mod ws_bridge;

#[cfg(test)]
mod test_util;
