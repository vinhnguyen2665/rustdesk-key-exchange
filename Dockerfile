# syntax=docker/dockerfile:1
# ---- build: static musl binary ----
# rust:1.83 (from the plan) is too old for current versions of tokio/prost/crypto crates
# (edition 2024 needs >= 1.85), so the build uses a current toolchain.
FROM rust:1.93-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
# Cache dependencies separately from the source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/deps/rustdesk_keyexchange_proxy* target/release/rustdesk-keyexchange-proxy*
COPY src ./src
RUN cargo build --release --locked \
    && strip target/release/rustdesk-keyexchange-proxy

# ---- runtime: nothing but the binary ----
FROM scratch
COPY --from=build /src/target/release/rustdesk-keyexchange-proxy /rustdesk-keyexchange-proxy
ENV LISTEN_ADDR=0.0.0.0:21116 \
    WS_ID_LISTEN_ADDR=0.0.0.0:21118 \
    WS_RELAY_LISTEN_ADDR=0.0.0.0:21119 \
    HBBS_ADDR=hbbs:21116 \
    HBBR_ADDR=hbbr:21117 \
    KEY_FILE_PATH=/data/id_ed25519 \
    RUST_LOG=info
# 21116: rendezvous TCP, 21118: /ws/id, 21119: /ws/relay
EXPOSE 21116/tcp 21118/tcp 21119/tcp
ENTRYPOINT ["/rustdesk-keyexchange-proxy"]
