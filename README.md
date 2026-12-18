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
binds the device, resolves the membership routes, and tries direct QUIC with relay fallback.
Closing or dropping the session shuts down that connection. To share a running
device across calls, use `device.admit_and_dial(service_id, alpn)`.

## Paired relay connections

Exchange the membership UUID and the two public key IDs during pairing.
Use `identity.spki_sha256()?` to get each ID. Store the peer’s ID locally.

```rust
// Origin, before DeviceEndpoint::connect and serve_service
origin_config.authorizer = Some(tklink_device::paired_members([
    (membership_id.clone(), saved_caller_key_id),
])?);

// Standalone caller
let session = tklink_device::connect_member(
    broker_addr, devices_host, broker_trust, caller_identity,
    &membership_id, saved_origin_key_id, b"my-app/1",
)?;
```

The caller needs a principal membership and its matching private key.
The membership UUID can be reused. Each call opens a separate relay path
carrying end-to-end QUIC. The origin checks the caller certificate against
the admission key. The authorizer also restricts peer sessions to the saved
membership and key pairs. The caller always verifies the saved origin key.

## Reconnecting after sleep

Keep the client and peer handles alive. Call `session()` when the protocol
needs the peer again. A live session is reused. Only the requested closed
peer gets a new admission and mutually authenticated peer connection.

```rust
let client = tklink_device::DeviceClient::new(config);
let mut peer = client.connect(&service_id, b"my-protocol")?;
// Later, after wake
let session = peer.session()?;
let stream = session.open_stream()?;
```

The serving SDK issues its own TLS session ticket. The caller holds it in
memory on the logical peer. A new admission still checks current access.
`peer.session()?` can resume peer TLS without sending early application data.
If your protocol can handle replay, call this directly **instead of** calling
`session()` first on wake.

```rust
let stream = peer.open_stream_with_early_data(b"GET status\n")?;
let resumed = peer.current().monitor().snapshot()?.is_resumed();
let accepted = peer.current().early_data_accepted();
```

To open an independent connection while keeping the original alive, use
`peer.connect_another()?` or supply an opening message.

```rust
let (second, stream) = peer.connect_another_with_early_data(b"GET status\n")?;
```

Each peer handle offers its saved ticket once. The new handle can receive a
fresh ticket. Check `peer.current().has_session_ticket()` for availability.
A missing ticket falls back to a full handshake.

The prefix must be 1 to 1024 bytes on a raw stream. It can travel in the first
flight on a resumed connection. A live connection or a full handshake uses
ordinary stream data. The returned stream continues after the prefix. The
application handles duplicate requests. A custom handshake verifier requires fresh certificate
verification. A changed origin process or expired ticket can also force a full
handshake.

The first caller after a broker disconnect reopens the shared binding with
the last in-memory ticket. `client.endpoint()?.control_early_bind_accepted()`
reports whether TLS accepted the early bind. Use
`DeviceClient::new(config).with_early_bind(false)` to disable early binds while
retaining TLS resumption. Manually captured control tickets require
`ticket.with_early_bind(true)` to opt in. The SDK waits for authentication
and the bound event before requesting admissions. Each protocol reopens
streams and decides which operations to retry. Inspect `peer.current()` without
reconnecting or call `peer.reconnect()?` if a failed peer path still looks open.
The client does not restore origin listeners or standalone membership calls.

## Receiving early streams

Call `origin.set_early_session_delivery(true)` before serving to let the
application read raw 0-RTT streams immediately. By default, `accept_session()`
waits for TLS and authorization. HTTP/3 always waits.

```rust
origin.set_early_session_delivery(true);
origin.serve_service(&service_id)?;
if let Some(session) = origin.accept_session()? {
    if let Some(stream) = session.accept_stream()? {
        // Read replay-safe input now, or wait before processing it.
        session.wait_confirmed(std::time::Duration::from_secs(5))?;
        // Continue using the same stream.
    }
}
```

An early session has an authorized admission and a pinned ticket identity.
Its sender may be replaying a previous first flight. `was_offered_early()`
records how the session was delivered. Use `session.wait_handshake(timeout)?`
to wake when peer TLS succeeds, or check `is_handshake_complete()` without
blocking. `wait_confirmed(timeout)` and `is_confirmed()` also require broker confirmation for detached callers.
The protocol decides whether to act immediately, buffer input, or wait.
A timeout leaves confirmation pending. A failed handshake or rejected
confirmation closes the session and fails its streams.

## Sharing a bidirectional stream

Wrap a `RelayStream` in `Arc` and clone the handle for the reader and writer.
Use `let mut io = handle.as_ref();` on each thread with `std::io::{Read, Write}`.
A blocked read releases the buffer lock, so another thread can write or call
`finish()`. Use `stop_reading(code)` to interrupt reads or `reset(code)` to
interrupt writes. Dropping one handle leaves the others usable.

## UDP socket sharing

Concurrent connections from the same device key to the same broker IP and
port share one UDP socket in a process. This includes independent endpoints,
native paired calls and WebTransport over HTTP/3. Each connection keeps its
own authentication, routes and idle timer. Closing one leaves others running.
The final close releases the port. A new network or NAT can change the public
port even while the local socket remains open.

## HTTP/3 requests

The device bind is a long-lived HTTP/3 request. A bound endpoint can issue
management requests on other streams over the selected transport.

```rust
use tklink_device::{HostConnection, http::Request};

let list = || Request::get("/v1/services").body(Vec::new());
let response = device.api_request(list()?)?;

// A different authority has its own TLS handshake on the same UDP port.
let api = HostConnection::connect(&config, "api.tktk.link")?;
let response = api.request(list()?)?;
```

Use the same configured edge address and device key for each hostname.
`HostConnection` uses native HTTP/3 and can present the configured identity
if the named server requests it. It does not bind a device. Supply an
origin-form URI and buffer responses up to 128 KiB. The SDK sets the authority
and content length. For management calls that need the device carrier
fallbacks, use `device.api_request`.

## Transport and peer path

Both `connect` and `connect_member` try native HTTP/3 over UDP, WebTransport
over HTTP/3, WebTransport over HTTP/2 and finally WSS. Use
`connect_member_with_transport` to pin a transport or adjust timeouts.
Selection happens during setup. Paired sessions stay on the selected relay
transport. A bound device can also recover UDP after falling back.

```rust
let transport = session.broker_transport();
let path = session.current_path()?;
println!("Broker {transport:?}, peer {path:?}");
```

`ControlTransport::Http3` means native UDP to the broker. A peer session
can still be relayed over that transport. `session.info().path` records the
initial path. Query `current_path()` again after migration for the live
`AdmissionPath::Direct` or `AdmissionPath::Relay` on either endpoint.

## Binding peer state to a UI

Subscribe once to a logical peer to follow it across reconnects. The watch
is independent of the peer handle, so the app can still use the peer to dial
on demand. Each call creates an independent reader.

```rust
let mut updates = peer.watch_state();
while let Some(state) = updates.changed().await {
    println!("{:?} via {:?}, broker {:?}, RTT {:?}",
        state.status, state.path, state.transport, state.rtt);
    // Send the newest state to the UI on its own thread.
}
```

The first update comes from the driver without waiting for traffic or a
statistics interval. `updates.latest()` reads without consuming the pending
update and returns `None` until the first sample. Slow consumers get only
the newest state. Use `connection_ref` to detect a new session even if the
UI missed a brief `Reconnecting` state. The byte totals start over then.

- `peer.watch_state()` stays open across disconnects, successful or failed
  reconnects, and 0-RTT replacement sessions. A separate `connect_another()`
  gets its own watches. A subscription never reconnects a peer.
- `session.watch_state()` follows just one QUIC session. It publishes
  `Disconnected` with final byte totals, clears RTT and loss, and ends.
- Lifecycle, direct/relay and broker carrier changes bypass throttling.
  Statistics update at most every 500 ms by default. Use
  `watch_state_with_interval(Duration::from_secs(1))` to change that.
  The driver schedules a final update for pending changes and uses no periodic
  UI timer. Both watching and reading the latest state send no packets.
- `packet_loss` estimates the fraction of outgoing QUIC packets declared lost
  on the active path over roughly ten seconds. It needs at least ten packets
  sent since observation began or the path changed. Loss detection can lag
  transmission. Idle readings can be stale. `bytes_sent` and `bytes_received`
  count QUIC traffic across the session's paths.

## Monitoring QUIC connections

`session.rtt()` returns the smoothed end-to-end round-trip time as
`Option<Duration>` for the active direct or relayed path. It returns `None`
until that path has a sample, after disconnect, or if the driver cannot
provide a snapshot. This passive read sends no packets. An idle session can
retain an old estimate, so a value alone does not establish reachability.

Use `session.monitor()` for peer QUIC or `endpoint.monitor()` for broker
control QUIC. Clone the monitor to observe it from another thread. A monitor
keeps the final snapshot available without keeping a connection open.

```rust
let monitor = session.monitor();
let conn = monitor.snapshot()?;
let rtt = conn.rtt(); // No extra driver query.
println!("sent {} received {}", conn.stats().sent, conn.stats().recv);
for path in conn.path_stats().filter(|p| p.active) {
    println!("peer {} RTT {:?} lost {}", path.peer_addr, path.rtt, path.lost);
}
while let Some(event) = monitor.path_event_next() {
    println!("{event:?}");
}
```

Each snapshot records quiche's handshake, resumption, draining, closure,
idle timeout, local and peer errors and next timer. Read a new snapshot
for each sample. A live read makes one synchronous driver request, so
avoid calling it inside a driver callback. Clones consume the same bounded
queue of the 64 most recent path events. Broker connection counters restart
when control moves to a new QUIC connection.

`monitor.is_closed()` and `conn.retired` indicate that the SDK stopped driving
the connection. The final quiche snapshot can still be draining. Check
`conn.is_timed_out()`, `conn.local_error()` and `conn.peer_error()` for the
transport's view of shutdown. `conn.timeout()` includes internal timers.
For recent authenticated traffic on each peer path use `session.path_health()?`.

## What this crate implements

### Native QUIC Admissions (`DeviceEndpoint` — recommended)

* **Single-socket shared-device driver (`DeviceEndpoint::connect`)**:
  * Multiplexes one authenticated `devices.<base>` HTTP/3 control connection, outbound caller
    QUIC sessions, and inbound origin QUIC sessions over a
    **single bound UDP port**.
  * Requires `DeviceConfig::device_service_id`, the UUID of a service owned by the device principal (or named in its acting-service certificate). The control connection becomes ready after the broker accepts `PUT /relay/device/<uuid>`. Call `serve_service` with that same UUID. Open a separate endpoint to serve another UUID, even when both have the same owner.
  * The caller generates a fresh 17-byte source CID per dial. Its bootstrap CID contains the caller and origin numeric device service IDs plus eight random bytes. Each rotated CID contains its own device service ID plus twelve fresh random bytes.
  * Uses ordinary unmodified QUIC v1 handshakes with stock client Initial DCIDs and
    `<membership_id>.relay.<base>` SNI — no custom TLS extensions, no preannounced or hashed
    first datagrams, and no per-client `CONNECT` stream.
* **Membership routes**
  * `device.request_admission(service_id)?.wait()?` calls `POST /services/<id>/routes`.
    The returned `Admission` holds the stable membership SNI, origin key and route
    candidates. Its `admission_id` field is the discovery route key and
    `expires_at` is `None`. This replaces both `admit` and `membership_routes`.
  * Call `dial(&routes, alpn)` for concurrent direct or relayed sessions.
    Resolve again when device registrations change.
  * Defaults to **direct-first with fresh relayed fallback** (`DialStrategy::DirectFirstThenRelay`):
    probes distinct direct candidates and falls back to a fresh QUIC handshake over
    the available relay routes if direct fails or times out.
  * Authenticates the origin via normal TLS 1.3 certificate proof pinned to `origin_spki`
    learned from authenticated control (never trusting SNI or a shared wildcard secret).
* **Selecting an origin by capability**
  * Call `device.serve_service_with_capabilities(service_id, &["audio", "video"])?`
    to advertise opaque, case-sensitive strings for one connection. Registering
    again replaces the list. Repeat on reconnect. An empty list or
    `serve_service(service_id)` means unrestricted support.
  * Call `device.request_admission_with_capabilities(service_id, &["audio"])?.wait()?`
    or keep the request handle for progress and cancellation. The ticket variant is
    `request_attached_admission_with_capabilities(service_id, ticket, required)`.
    Empty requirements accept any origin. Cache the result by service and requirements.
  * For a dedicated session use `tklink_device::connect_with_capabilities(config, service_id, alpn, &["audio"])`.
    On a bound endpoint use `device.admit_and_dial_with_capabilities(service_id, alpn, &["audio"])`.
    For a reconnectable peer use `client.connect_with_capabilities(service_id, alpn, &["audio"])`
    or `client.connect_with_options_and_capabilities(service_id, alpn, options, &["audio"])`.
    Reconnects and additional sessions keep the peer's requirements, including
    early-data attempts. Other peers on the shared client can request different capabilities.
    These helpers block during admission. Use the request handle above for cancellation.
  * Each returned origin supports all requested strings. If none match, handle
    `Error::CapabilitiesUnavailable { supported, combinations }`. The first field
    contains requested strings present somewhere. Each combination lists all strings
    available together on one origin. Retry with a subset only if the app allows it.
    Offline requests still wait. Nonempty lists require a broker that acknowledges them.
* **Origin serving (`serve_service` / `accept_session` / `cancel_admission`)**:
  * Registers the bound service with `PUT /services/<id>/relay` and reads its notices
    from the control stream, the open response to the device bind (fail-closed on `notices_overflow`).
  * Inspects incoming ClientHello SNI before sending anything, using BoringSSL's early
    ClientHello callback (`set_select_certificate_callback`, which holds the handshake with
    `SelectCertError::RETRY`) on a throwaway probe connection that has no way to send:
    unknown SNIs are dropped silently,
    and a racing Initial can wait for its authenticated membership record.
  * Matches the membership SNI and native caller route, pins the TLS peer
    key and applies local policy. Origin CIDs are issued locally. Detached
    WSS peers retain the legacy handshake reporting protocol.
  * Exposes `AdmissionSessionInfo::broker_direct_endpoint` (the broker-issued candidate from
    `POST /services/:id/routes`) separately from `peer_addr` (the relay or direct endpoint
    dialed). The origin does not advertise an RFC 9000 `preferred_address`. The origin
    registers its broker-supplied CIDs on the shared UDP socket and dispatches egress by
    `quiche::SendInfo::from`. The caller chooses a 17-byte source CID that identifies both device services for the first Initial. Relays deliver the unchanged Initial to the origin device. Its first reply and later traffic route by the destination CID. Direct UDP paths continue to use
    ordinary RFC 9000 `PATH_CHALLENGE` / `PATH_RESPONSE` validation on initially-relayed
    sessions. Callers have no automatic migration policy; applications can explicitly opt in
    via `AdmissionSession::migrate_to_path(target, timeout)`.
  * **Rebind limits**: the origin learns its validated external endpoint
    (`DeviceEndpoint::observed_endpoint`) from the broker's `PUT /services/:id/relay` response
    (cleared when the service is unregistered). Because `devices.<base>` does not push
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
    and can queue HTTP/3 setup and the bind in 0-RTT. The origin `authorizer` runs for both native and gateway admissions.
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
    `AdmissionNotice::{MembershipChanged, InviteRedeemed, OAuthAuthorized, Admitted, Cancelled, Unknown}` notices.
    `MembershipChanged` carries `seq`, `service_id` and `membership_id` for a direct grant to
    this principal, including on caller-only bindings. Use `api_request` to read `GET /v1/grants`
    on bind and on each hint. Verify the current allowed row and match its optional
    `recipient_context` to the open pairing request. Hints may repeat and grant no access.
    `InviteRedeemed` carries the service, the grant request ID and `invite`, the same object
    the invite lookup returns, narrowed to that service. The SDK sends
    `tklink-invite-redeemed: 1` on device binding to enable this event for the lifetime of that
    control connection. Bound devices that opt in receive notices for their own service and for
    registered services. Notices arrive on the open bind response; nothing is polled. The enum
    is non-exhaustive: a type newer than the SDK arrives as `AdmissionNotice::Unknown` with its
    whole JSON object, and known types keep unrecognised fields in `extra`.
* **Waiting for an origin**. Keep the endpoint and the `AdmissionRequest` alive for as long as needed. The SDK requests NDJSON on the route stream. While the origin has no validated path, the broker sends a waiting update every five seconds. The SDK coalesces unread updates. Neither the broker nor `DeviceTimeouts.control_request` sets a route deadline. Revocation, transport failure or closing the device can end the wait.
  * Call `request.next_update(timeout)?` for `Some(AdmissionUpdate::Waiting)` or `Some(AdmissionUpdate::Admitted(route))`. A local timeout returns `None` and leaves the request running. Call `request.cancel()` or drop the request to stop just that stream.
  * `request.wait()?` consumes the handle and blocks until the outcome. The combined connect and dial helpers also block for a route. Use the request handle when you need cancellation. For ticket-based requests, use `request_attached_admission(service_id, ticket)`.
  * If dialing a cached relay route fails with `Error::RouteUnavailable`, request a fresh route. An Initial refusal is an unauthenticated retry hint. Always check the peer key during the handshake.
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
let pending = device.request_admission("b83e55ba-7cd1-4903-862a-da7705494c60")?;
let admission = pending.wait()?;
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

Create a user invite with `"allowed_auth_methods": ["http"]`. Append
`?_invite=<invite_token>` to a path on the service item's `http_url`. Sign-in
and consent bind that HTTP membership hostname to the redeeming account.
The gateway prepends the configured `path_prefix` and preserves the query.

Read `req.auth_context().user_id`, `http_membership_id` and `path_prefix` on
HTTP/3 requests. The last two are optional for legacy service-host logins.
The gateway uses `<http_membership_id>.http.relay.<base>` for SNI. Whole-service
OAuth uses `<user_id>.<membership_id>.http.relay.<base>`. Each gateway node can
reuse the connection across OAuth clients for the same membership. Use
`req.oauth()` for the current stream's `OAuthDelegation { client_id, scope, exp }`.
The SDK consumes the three `x-tklink-oauth-*` headers only for a verified gateway
and filters reserved headers from ordinary request headers. Native HTTP/3
requests return `None`. Token expiry is in Unix seconds.

A connected origin receives `InviteRedeemedNotice::http_membership` on
redemption, then an OAuth authorization notice. `AdmittedNotice::member`
contains the profile shared at admission time. A disconnected origin can
look up the invite with `GET /v1/service-invites/<invite_id>`.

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
