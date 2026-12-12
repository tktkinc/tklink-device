# `tklink-device` — Rust SDK for Tk Link Native Devices Relay

First-class Rust library implementing **both caller and origin roles** for the deployed Tk Link
native QUIC / HTTP/3 devices relay (`devices.<base>`, specified in
[`docs/DEVICES_RELAY.md`](../../../docs/DEVICES_RELAY.md)).

## Connect to a peer

```rust
let session = tklink_device::connect(config, service_id, b"my-app/1")?;
let stream = session.open_stream()?;
```

Pass a `DeviceConfig` with your local device UUID and credentials, the destination
service UUID, and the peer protocol. Each call opens a dedicated broker connection,
binds the device, requests an admission, and tries direct QUIC with relay fallback.
Closing or dropping the session shuts down that connection. To share a running
device across calls, use `device.admit_and_dial(service_id, alpn)`.

## What this crate implements

### Native QUIC Admissions (`DeviceEndpoint` — recommended)

* **Single-socket shared-device driver (`DeviceEndpoint::connect`)**:
  * Multiplexes one authenticated `devices.<base>` HTTP/3 control connection, outbound caller
    QUIC sessions, and inbound origin QUIC sessions over a
    **single bound UDP port**.
  * Requires `DeviceConfig::device_service_id`, the UUID of a service owned by the device principal (or named in its acting-service certificate). The control connection becomes ready after the broker accepts `PUT /relay/device/<uuid>`. Serving an application still requires `serve_service`.
  * The caller generates a fresh 17-byte source CID per dial. Its bootstrap CID contains the caller and origin numeric device service IDs plus eight random bytes. Each rotated CID contains its own device service ID plus twelve fresh random bytes.
  * Uses ordinary unmodified QUIC v1 handshakes with stock client Initial DCIDs and
    `<admission_id>.relay.<base>` SNI — no custom TLS extensions, no preannounced or hashed
    first datagrams, and no per-client `CONNECT` stream.
* **Reusable expiring admissions (`admit` / `dial` / `dial_with_options`)**:
  * `admit(service_id)` requests a reusable expiring admission via
    `POST /services/<id>/admissions`.
  * `dial(&admission, alpn)` supports multiple **concurrent** direct and/or relayed QUIC
    connections and fresh re-dials after closing earlier sessions before expiry.
  * Defaults to **direct-first with fresh relayed fallback** (`DialStrategy::DirectFirstThenRelay`):
    probes distinct direct candidates and falls back to a fresh QUIC handshake over
    the available relay routes if direct fails or times out.
  * Authenticates the origin via normal TLS 1.3 certificate proof pinned to `origin_spki`
    learned from authenticated control (never trusting SNI or a shared wildcard secret).
* **Origin serving (`serve_service` / `accept_session` / `cancel_admission`)**:
  * Registers services with `PUT /services/<id>/relay` and reads its notices
    from the control stream, the open response to the device bind (fail-closed on `notices_overflow`).
  * Inspects incoming ClientHello SNI before sending anything, using BoringSSL's early
    ClientHello callback (`set_select_certificate_callback`, which holds the handshake with
    `SelectCertError::RETRY`) on a throwaway probe connection that has no way to send:
    unknown SNIs are dropped silently,
    and valid admission Initials are held silently until a matching authenticated `admitted`
    notice arrives or is fetched over control.
  * Reports `started`, `established`, `failed`, and `closed` lifecycle events over
    `POST /relay/admissions/<id>/handshakes` for both direct and relayed attempts, uses only
    broker-allocated routable CIDs, and enforces TLS 1.3 client-certificate SPKI pinning
    (`peer_spki`)—silently dropping bad-key peers without custom outward errors or application
    access.
  * Exposes `AdmissionSessionInfo::broker_direct_endpoint` (the broker-issued candidate from
    `POST /services/:id/admissions`) separately from `peer_addr` (the relay or direct endpoint
    dialed). The origin does not advertise an RFC 9000 `preferred_address`. The origin
    registers its broker-supplied CIDs on the shared UDP socket and dispatches egress by
    `quiche::SendInfo::from`. The caller chooses a 17-byte source CID that identifies both device services for the first Initial. Relays deliver the unchanged Initial to the origin device. Its first reply and later traffic route by the destination CID. Direct UDP paths continue to use
    ordinary RFC 9000 `PATH_CHALLENGE` / `PATH_RESPONSE` validation on initially-relayed
    sessions. Callers have no automatic migration policy; applications can explicitly opt in
    via `AdmissionSession::migrate_to_path(target, timeout)`.
  * **Rebind limits**: the origin learns its validated external endpoint
    (`DeviceEndpoint::observed_endpoint`) from the broker's `PUT /services/:id/relay` response
    (cleared when all services are unregistered). Because `devices.<base>` does not push
    unsolicited NAT rebind notifications back to the origin, an upstream NAT rebind transparent
    to the origin's local UDP socket updates the broker's `admission.direct_endpoint`
    immediately while the origin's observed endpoint refreshes on the next idempotent
    `serve_service(id)` call.
  * Exposes authenticated subjects (`AdmissionSubject`: `Principal`, acting `Service`, or
    `OauthUser`) and broker-verified layered [`AuthContext`] (including authoritative
    `membership_id`) derived solely from `devices.<base>` control.
* **Application protocols on admitted QUIC connections**
  * Configure `inner_alpns` with `h3` for HTTP/3 and separate application identifiers
    for opaque streams. All sessions use the same admission and authorization hooks.
  * `listen_http3(service_id)` receives requests for the service across connections
    negotiating `h3`. Otherwise use `accept_session()` and then `accept_h3_request()`
    for `h3` or `accept_stream()` for other protocols. Each session has one consumer.
  * Use `auth_context()` for identity and `peer_cert_der()` for the verified TLS peer.
    A gateway connection carries an OAuth user's authority. A native HTTP/3 caller
    authenticates with its own key. ALPN only identifies the application protocol.
  * **Control-server SPKI binding & TLS 1.3 resumption**: `DeviceEndpoint` independently records
    the live `devices.<base>` TLS server SPKI (`DeviceEndpoint::control_server_spki()`) and
    requires exact mTLS proof of that same SPKI on every gateway connection (admission
    `gateway_spki` is a cross-check only, never an alternate trusted key). Optional ticket-based
    resumption (`DeviceEndpoint::control_session_ticket()` +
    `DeviceEndpoint::connect_with_session_ticket()`) scopes tickets to `(broker_server_name,
    client_spki, server_spki)`, preserves the exact original proven server SPKI across resumption
    (falling back cleanly to a full handshake if the broker declines resumption on a retired key),
    and never enables 0-RTT early data. The origin `authorizer` runs for both native and gateway admissions.
  * `DeviceConfig::handshake_verifier` is an optional check inside every peer E2E inner TLS
    handshake, on both the caller and the origin side, after the peer's key has matched the
    broker's pin. It is shown the peer's leaf certificate, any certificates the peer sent after
    it (to verify an issuing authority), the admission and service, the path and remote address,
    and on the origin the caller's `AuthContext`. It returns a `HandshakeVerdict`: `Accept`,
    `Reject(HandshakeAlert)` to fail the handshake and send the peer that TLS alert (the peer's
    dial returns `Error::HandshakeRejected { by_peer: true, alert }`), or `Ignore` to fail it
    and send nothing more, so the peer only times out. A dial this endpoint's verifier refused
    returns `Error::HandshakeRejected { by_peer: false, .. }` and is not retried over the relay;
    an origin surfaces no session. Nothing is added after the handshake: report other errors
    over your own control channel. It runs on the driver thread and must not block.
  * `DeviceEndpoint::accept_notice_timeout(timeout)` surfaces ordered
    `AdmissionNotice::{InviteRedeemed, OAuthAuthorized, Admitted, Cancelled, Unknown}` notices.
    `InviteRedeemed` carries the service, the grant request ID and `invite`, the same object
    the invite lookup returns, narrowed to that service. The SDK sends
    `tklink-invite-redeemed: 1` on device binding to enable this event for the lifetime of that
    control connection. Bound devices that opt in receive notices for their own service and for
    registered services. Notices arrive on the open bind response; nothing is polled. The enum
    is non-exhaustive: a type newer than the SDK arrives as `AdmissionNotice::Unknown` with its
    whole JSON object, and known types keep unrecognised fields in `extra`.
* **Device carrier selection**. `DeviceEndpoint::connect` starts with native UDP QUIC. On timeout the SDK tries WebTransport over H3, WebTransport over H2, then a TLS WebSocket to `/connect`. Each carries the encrypted devices-control QUIC packets and independently encrypted peer QUIC packets. A single carrier serves all admissions for the device. The SDK reserves queue capacity for control packets and schedules queued peer packets round-robin by connection. TCP-based carriers can delay control behind a peer frame already being written.
* `connect_with_transport(config, carrier_config, preference, ticket)` can pin a carrier using `Http3Only`, `WebTransportH3Only`, `WebTransportH2Only`, or `WebSocketOnly`. `control_transport()`, `transport_stats()` and `udp_recovery_signal()` expose carrier selection, packet counters and activity-gated STUN results. An authenticated native handover waits for active carrier-bound sessions and registrations to finish.

## Security & Scope

* **No insecure certificate defaults**: neither outer broker TLS nor inner origin TLS offers a
  skip-verify mode. Both require non-empty [`TrustRoots`] (`TrustRoots::WebPkiRoots` or explicit
  custom PEM/DER roots) and non-empty SNI hostnames verified against peer certificates.
* **Direct-path migration & peer discovery**: supports authenticated 69-byte `0x00 "TKD1"` peer
  discovery over direct UDP, explicit
  `AdmissionSession::migrate_to_path`, and automatic direct/relay path fallback.
* **IPv4 only**: matches the current `devices.<base>` HTTP/3 edge.

## Stack choice & upstream reference

* Uses stock crates.io **`quiche = "0.30.1"`** (feature `boringssl-boring-crate`) +
  **`boring = "5.6.1"`** + **`mio = "1.2"`** + **`webpki-root-certs = "1.0"`**.
* The admission probe lets the origin decrypt and reassemble incoming QUIC v1 Initial
     ClientHellos (including ones split across several Initial packets) using `quiche`'s own
     crypto/frame engine and read the SNI from BoringSSL's early ClientHello callback before
     emitting anything, avoiding a separate QUIC crypto parser.

## Quickstart

### Native QUIC Admissions (Single-Socket `DeviceEndpoint`)

```rust,no_run
use std::io::{Read, Write};
use tklink_device::{DeviceConfig, DeviceEndpoint, DeviceTimeouts, TlsIdentity, TrustRoots};

let device = DeviceEndpoint::connect(DeviceConfig {
    device_service_id: "a8824611-c79e-4c37-b280-9c477a1bb550".into(),
    broker_addr: "203.0.113.10:443".parse()?,
    broker_server_name: "devices.tktk.link".into(),
    broker_trust: TrustRoots::WebPkiRoots,
    device_identity: TlsIdentity::from_pem_files("device.crt", "device.key")?,
    serving_identity: None,
    inner_alpns: vec![b"my-app/1".to_vec()],
    authorizer: None,
        handshake_verifier: None,
    max_pending_attempts: 64,
    max_sessions: 256,
    timeouts: DeviceTimeouts::default(),
})?;

// Serve a service on this device's single UDP socket:
device.serve_service("a8824611-c79e-4c37-b280-9c477a1bb550")?;

// Or admit and dial another service (direct-first + fresh relayed fallback) on the SAME socket:
let admission = device.admit("a8824611-c79e-4c37-b280-9c477a1bb550")?;
let session = device.dial(&admission, b"my-app/1")?;
let mut stream = session.open_stream()?;
stream.write_all(b"ping")?;
stream.finish()?;
let mut reply = Vec::new();
stream.read_to_end(&mut reply)?;
session.close()?;
device.close()?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Run the [admission example](examples/admission.rs) to serve and dial peer QUIC. The [OAuth HTTP origin](examples/oauth_http_origin.rs) serves HTTP/3 and peer QUIC on the same device. Enable OAuth on an allowed user or managing-user grant as described in the [grant setup](../../../docs/DEVICES_RELAY.md#per-grant-allowed_auth_methods).

### One URL that invites and signs in

An origin can give a person a single URL to add to their client. Create an invite with `"allowed_auth_methods": ["mtls", "oauth"]` over the management API, using the origin's own certificate:

```sh
curl --cert origin.pem --key origin-key.pem \
  -H 'Content-Type: application/json' \
  -d '{"services":["<service>"],"scope":"user","allowed_auth_methods":["mtls","oauth"],
       "details":{"<service>":{"label":"Tools","description":"Shared tools"}}}' \
  'https://api.<base>/v1/service-invites'
```

The `201` response carries `invite_id` and, once, `invite_token`. That token is the code. Build the link yourself: any URL your origin serves, with `_invite=<code>` in the query, for example `https://<service>.http.<base>/mcp?_invite=<code>`. Hand that over.

`listen_http3` receives requests for that URL like any other, with the path and query untouched, so `H3OriginRequest::path()` carries `_invite=<code>` on every request the client sends to it and the origin can tell which invite a caller came through. The first time the person's client asks for the URL, Tk Link answers `401` with metadata whose `resource` is that same URL, the client starts OAuth for it, and their sign-in and consent redeem the invite. The grant is written `allowed` with `["mtls", "oauth"]`, so there is nothing for the origin to approve or enable, and the request that follows reaches the origin with that `membership_id`.

A connected origin receives `AdmissionNotice::InviteRedeemed` (invite ID, redeeming user, membership ID) and then `OAuthAuthorized`. Notices are live only, so an origin that was offline when the person signed in looks the invite up by ID (`GET /v1/service-invites/<invite_id>`) and still receives their first request once it serves.

The invite is single use and expires after seven days. A URL that carries it belongs to the account that redeemed it: its second client signs in there with plain OAuth, and any other account is refused (`403 invite_mismatch` on requests) even with its own access to the service. An invite that has expired, was revoked, or was used by someone else stops the sign-in with an error page and writes no grant. A client that drops the query when it names the service signs in without the invite: it gets a token only if the person already holds the grant, the invite stays unused, and its requests to the invite URL are still refused.

## Platforms, prerequisites, and limitations

### Native UDP / TLS prerequisites

* Requires a native OS UDP socket (`mio::net::UdpSocket`) and BoringSSL compilation via
  `boring-sys` (`cmake`, a C/C++ compiler such as `clang`, and `libclang` for `bindgen`).
* Minimum Supported Rust Version (MSRV): **Rust 1.88** (edition 2024; required by `quiche` 0.30).
* Bundled trust roots (`TrustRoots::WebPkiRoots`) are pure data (`webpki-root-certs`), avoiding
  OS-specific certificate store bindings while still supporting explicit custom PEM/DER roots.

### Tested targets

| Target | Status | Notes |
|---|---|---|
| `aarch64-apple-darwin` (host macOS) | **Built & runtime-tested** | Full unit suite + real Elixir broker end-to-end interop suite |
| `aarch64-apple-ios-sim` (iOS Simulator) | **Cross-compiled (`cargo check`)** | Requires Xcode `iPhoneSimulator` SDK + `cmake`/`clang` |
| `aarch64-apple-ios` (iOS device) | **Cross-compiled (`cargo check`)** | Requires Xcode `iPhoneOS` SDK + `cmake`/`clang` |
| `x86_64-apple-darwin` (macOS x86_64) | **Cross-compiled (`cargo check`)** | Requires macOS SDK + `cmake`/`clang` |
| `aarch64-linux-android` (Android arm64) | **Library built and both examples linked** | TKOS NDK 27.2.12479018, Android SDK CMake 3.22.1, API 35. No on-device run. |
| `wasm32-unknown-unknown` / browsers | **Unsupported** | See Browser / WebAssembly limitations below |

For the Android build, set `ANDROID_NDK_HOME` to the NDK directory and put the Android SDK's `cmake/3.22.1/bin` on `PATH`. In the crate directory run:

```sh
cargo ndk -P 35 -t arm64-v8a build --locked --lib --examples
```

### Browser / WebAssembly limitations

This crate does **not** support `wasm32-unknown-unknown` or browser runtimes:
1. Browsers cannot bind raw UDP sockets (`mio::net::UdpSocket`) or multiplex two QUIC
   connections over a single client UDP 4-tuple/pinhole.
2. Browser WebTransport / Fetch APIs do not expose raw QUIC Initial datagrams, arbitrary
   raw UDP demultiplexing by
   QUIC Connection ID.
3. `boring-sys` compiles native C/assembly BoringSSL and requires a native target toolchain.

## Testing

### Unit tests, lints, and formatting

```sh
cargo fmt --check
cargo test --lib
cargo clippy --all-targets -- -D warnings
cargo package --list --allow-dirty
```

### Broker interop suite

The end-to-end suite that runs this crate against a real broker lives with the broker, in
the `tk-link` repository under `sdk/rust/interop`, which uses this repository as a submodule.
