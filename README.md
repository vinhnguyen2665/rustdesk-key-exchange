# rustdesk-keyexchange-proxy

Proxy TCP viết bằng Rust, đứng trước cổng **TCP 21116** của `hbbs` OSS
(`rustdesk/rustdesk-server`), thực hiện bắt tay `secure_tcp` (`KeyExchange`) mà RustDesk
client 1.4.1 – 1.5.x chạy khi **đã đăng nhập API server**, và (tùy chọn) chặn kết nối
không có token hợp lệ (`MUST_LOGIN`).

Nó sửa lỗi `Failed to secure tcp: deadline has elapsed`: client đã đăng nhập chờ server
gửi `KeyExchange` trước, còn hbbs OSS không bao giờ gửi, nên client hết thời gian chờ.

```text
RustDesk Client ──TCP 21116 (mã hóa secretbox)──▶ keyexchange-proxy ──TCP (plaintext)──▶ hbbs OSS
RustDesk Client ──UDP 21116 ───────────────────────────────────────────────────────────▶ hbbs OSS
nginx ──WS 21118 (/ws/id, mã hóa hoặc plain)─────▶ keyexchange-proxy ──TCP 21116────────▶ hbbs OSS
nginx ──WS 21119 (/ws/relay)─────────────────────▶ keyexchange-proxy ──TCP 21117────────▶ hbbr OSS
```

Ba listener chạy chung một process (plan/2): TCP 21116, WebSocket 21118 (`/ws/id`) và
WebSocket 21119 (`/ws/relay`). Client bật **Use WebSocket** và Web Client đi qua 21118/21119.

Image cuối chỉ ~3,4 MB (binary musl tĩnh trên `scratch`).

## Giao thức (đã đối chiếu với mã nguồn RustDesk)

Đối chiếu với `rustdesk/src/common.rs::key_exchange`, `hbb_common/src/tcp.rs` (commit
`4aa4ed2`) và `lejianwen/rustdesk-server/src/rendezvous_server.rs`:

1. Ngay khi nhận kết nối, **proxy gửi trước**
   `RendezvousMessage{key_exchange: KeyExchange{keys:[crypto_sign(eph_pk)]}}`.
   `eph_pk` là khóa Curve25519 tạm, sinh riêng cho mỗi kết nối. `crypto_sign` theo định dạng
   libsodium: chữ ký Ed25519 64 byte + 32 byte `eph_pk` = 96 byte, ký bằng `id_ed25519` của hbbs.
2. Client kiểm tra chữ ký bằng public key đã cấu hình, tự sinh khóa đối xứng 32 byte, niêm
   phong bằng `crypto_box(nonce=0)` rồi trả `KeyExchange{keys:[client_eph_pk, sealed_key]}`.
3. Từ đó mọi frame hai chiều là `crypto_secretbox` (XSalsa20-Poly1305) với khóa đối xứng đó.
   Nonce là bộ đếm u64 little-endian ở 8 byte đầu của 24 byte, bắt đầu từ 1, đếm riêng cho
   chiều gửi và chiều nhận. Frame nhận dài 0–1 byte đi nguyên, không tăng nonce.

Client cũ hoặc chưa đăng nhập không chạy `secure_tcp`: frame đầu của chúng không phải
`KeyExchange`, proxy chuyển tiếp nguyên vẹn rồi pipe raw hai chiều. Gói `KeyExchange` proxy
gửi trước sẽ bị chúng bỏ qua, giống cách lejianwen/hbbs-pro vẫn làm.

### Chỗ khác với plan/1 (plan ghi sai so với mã nguồn thật)

| plan/1 | Thực tế (đã làm theo) |
|---|---|
| `key_exchange = 22`, tag `[0xB2,0x01]` | `key_exchange = 25`, tag `[0xCA,0x01]` |
| `punch_hole_request = 6`, `request_relay = 9` | `= 8` và `= 18` |
| Client gửi `KeyExchange` trước, proxy trả lời | **Server gửi trước**. Client chờ, đây chính là lý do "deadline has elapsed" |
| Kênh mã hóa = `SalsaBox(client_pk, server_sk)` | `crypto_box` chỉ dùng một lần để mở khóa đối xứng. Kênh dùng `secretbox` với khóa do client sinh |
| `rust:1.83` | `rust:1.93-alpine`, vì tokio/prost/crypto bản hiện tại cần edition 2024 (≥ 1.85) |

### WebSocket (plan/2)

- **21118 `/ws/id`**: nâng cấp HTTP→WebSocket (chấp nhận mọi path), rồi chạy **đúng logic
  của cổng 21116**: gửi `KeyExchange` trước, client đã đăng nhập thì mã hóa secretbox, client
  chưa đăng nhập/Web Client thì chuyển tiếp plain. `MUST_LOGIN` áp dụng như TCP.
- **21119 `/ws/relay`**: nâng cấp rồi `copy_bidirectional` với `hbbr:21117`.
- Adapter `WsByteStream` (`src/ws_bridge.rs`) biến WebSocket thành byte stream
  `AsyncRead + AsyncWrite`, nên `proxy::handle_conn` giờ nhận stream generic.
- Log ghi IP thật từ header `X-Real-IP` / `X-Forwarded-For` của nginx.

**Chỗ khác với plan/2:** plan ghi payload trong mỗi `Message::Binary` có khung `BytesCodec`
như TCP. Mã nguồn RustDesk (`hbb_common/src/websocket.rs`) cho thấy ngược lại: **mỗi message
WebSocket là đúng một message RustDesk, không có header độ dài**. Nếu chỉ copy byte thì hbbs/
hbbr sẽ đọc sai khung. Vì vậy `WsByteStream` chuyển khung: chiều đọc thêm header `BytesCodec`
vào trước mỗi message; chiều ghi cắt byte stream theo khung, mỗi khung gửi thành một
`Binary`. Mã hóa secretbox là theo từng message nên vẫn đúng sau khi chuyển khung, kể cả khi
một đầu relay dùng WebSocket còn đầu kia dùng TCP. Giới hạn message WebSocket là 64 MiB
(giống RustDesk). Dùng `tokio-tungstenite 0.30` (bản hiện tại) thay vì 0.24.

Proxy chỉ cung cấp KX **version 0** (bản gốc): không quảng bá `version`, không gửi
`signed_params`. Client mọi phiên bản từ 1.4.x đều hiểu, client mới tự chọn version 0.

## Cấu hình (biến môi trường)

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `LISTEN_ADDR` | `0.0.0.0:21116` | Địa chỉ lắng nghe TCP rendezvous |
| `WS_ID_LISTEN_ADDR` | `0.0.0.0:21118` | WebSocket `/ws/id` → hbbs. `off` để tắt |
| `WS_RELAY_LISTEN_ADDR` | `0.0.0.0:21119` | WebSocket `/ws/relay` → hbbr. `off` để tắt |
| `HBBS_ADDR` | `127.0.0.1:21116` (image Docker: `hbbs:21116`) | Cổng TCP 21116 nội bộ của hbbs |
| `HBBR_ADDR` | `127.0.0.1:21117` (image Docker: `hbbr:21117`) | Cổng TCP relay của hbbr |
| `KEY_FILE_PATH` | `/data/id_ed25519` | Khóa riêng của hbbs: Base64 của 64 byte (file hbbs sinh ra), raw 64 byte, hoặc Base64 seed 32 byte |
| `MUST_LOGIN` | `false` | `true`: `PunchHoleRequest`/`RequestRelay` phải có token hợp lệ |
| `API_SERVER_URL` | — | Kiểm tra token bằng `POST {URL}/api/currentUser` + `Authorization: Bearer`. 200 là hợp lệ, 401/403 là không hợp lệ |
| `JWT_SECRET` (hoặc `RUSTDESK_API_JWT_KEY`) | — | Kiểm tra token HS256 tại chỗ (tương thích lejianwen). Token không phải JWT thì chuyển sang hỏi API nếu có |
| `AUTH_CACHE_TTL_SECS` / `AUTH_NEGATIVE_TTL_SECS` | `60` / `10` | Thời gian cache kết quả hợp lệ / không hợp lệ |
| `AUTH_TIMEOUT_SECS` | `3` | Timeout gọi API |
| `AUTH_FAIL_OPEN` | `false` | Cho qua khi API không phản hồi (mặc định là chặn) |
| `CONNECT_TIMEOUT_SECS` | `10` | Timeout kết nối tới hbbs |
| `FIRST_FRAME_TIMEOUT_SECS` | `30` | Chờ frame đầu từ client |
| `MAX_CONNECTIONS` | `10000` | Giới hạn kết nối đồng thời (chung cho cả 3 listener) |
| `SHUTDOWN_GRACE_SECS` | `5` | Thời gian chờ khi nhận SIGTERM/SIGINT |
| `RUST_LOG` | `info` | `debug` để xem từng kết nối |

Khi `MUST_LOGIN` từ chối, client nhận lại `PunchHoleResponse.other_failure` hoặc
`RelayResponse.refuse_reason` (đã mã hóa nếu kênh đã mã hóa) với thông báo
"Connection failed, please login!" / "Token error, please log out and log back in!", rồi
kết nối bị đóng. Yêu cầu đó không bao giờ tới hbbs.

## Triển khai

Xem [docker-compose.yml](docker-compose.yml). Điểm mấu chốt:

- hbbs **không** publish TCP 21116 và 21118 nữa, chỉ publish `21116/udp`, `21115`. hbbr
  không publish 21119 nữa. Proxy publish `21116/tcp`, `21118`, `21119`. Cổng trên host giữ
  nguyên nên cấu hình nginx (`/ws/id` → 21118, `/ws/relay` → 21119) không cần sửa.
- Proxy mount cùng thư mục dữ liệu của hbbs ở chế độ **read-only** để đọc `id_ed25519`.
  Khi khởi động, proxy log public key, hãy so với key cấu hình trên client.
- Không bao giờ commit `id_ed25519` (`.gitignore` đã chặn).

```bash
docker compose up -d --build
```

```bash
docker compose logs -f keyexchange-proxy
```

## Hạn chế cần biết: hbbs thấy IP của proxy

hbbs OSS không hỗ trợ PROXY protocol, nên với mọi kết nối **TCP** 21116, hbbs thấy địa chỉ
của proxy thay vì IP thật của client. Định tuyến phản hồi vẫn đúng (mỗi kết nối có cổng
nguồn riêng), nhưng:

- Địa chỉ người gọi mà hbbs gửi cho máy bị điều khiển để đục lỗ (`PunchHole.socket_addr`) là
  địa chỉ của proxy. Kết nối P2P trực tiếp vì vậy khó thành công hơn và **sẽ đi relay
  (hbbr) nhiều hơn**.
- Không còn nhận diện được "cùng mạng LAN" (`same_intranet`) dựa trên IP public trùng nhau.
- Log của hbbs ghi IP của proxy.

Điều này áp dụng cho cả client chưa đăng nhập. Đăng ký/heartbeat qua UDP không bị ảnh hưởng.
Cách khắc phục triệt để là chạy proxy ở chế độ transparent (`IP_TRANSPARENT` + policy routing
trên host) hoặc dùng hbbs có sẵn KeyExchange (lejianwen/rustdesk-server). Phần này chưa làm.

## Phát triển & kiểm thử

```bash
cargo test
```

28 test, gồm:
- BytesCodec cả 4 chế độ header 1/2/3/4 byte, giới hạn 10 MiB, frame bị cắt.
- Chữ ký 96 byte được **libsodium** (`sodiumoxide`) chấp nhận, trùng từng byte với chữ ký
  libsodium tự tạo.
- Trao đổi khóa + secretbox với nonce tăng dần, phía client viết bằng libsodium đúng như
  RustDesk client.
- End-to-end client ↔ proxy ↔ hbbs giả: client mã hóa, client plaintext, `MUST_LOGIN` từ
  chối trong kênh mã hóa và plaintext, ciphertext hỏng thì đóng kết nối.
- JWT HS256, kiểm tra token qua API giả kèm cache, API sập (fail-closed/fail-open).
- `WsByteStream`: ghi từng mẩu 1–3 byte ra đúng một message mỗi khung, đọc qua buffer 3 byte
  không mất byte, bỏ qua Ping, Close thành EOF, khung quá lớn bị từ chối.
- End-to-end WebSocket: KeyExchange + secretbox qua `/ws/id` (cả path `/`, `/ws/id/`), client
  plain, `MUST_LOGIN`, relay tới hbbr giả và đóng sạch khi một đầu ngắt.

Công cụ thử nhanh với server thật (client giả lập bằng libsodium):

```bash
cargo run --example probe -- <host:21116> "<public key base64>" [token] [--plain]
```

Đã thử với image `rustdesk/rustdesk-server:latest` thật: gọi thẳng hbbs thì tái hiện đúng
`deadline has elapsed`; qua proxy thì bắt tay thành công và nhận được `PunchHoleResponse`
đã mã hóa từ hbbs.
