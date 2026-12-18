//! Native QUIC admission endpoint (`DeviceEndpoint`) multiplexing authenticated `devices.<base>`
//! HTTP/3 control, outbound caller dials (direct-first with fresh relayed fallback), and inbound
//! origin sessions over a single bound UDP socket.
//!
//! Bound devices use membership SNI and native QUIC v1 handshakes.
//! Both peers verify TLS certificates against the public keys learned from
//! authenticated control. Paired devices also check independently saved keys.

mod monitor;
mod pending;
use pending::AdmissionReply;
pub use pending::{AdmissionRequest, AdmissionUpdate};
mod reconnect;
mod state;
use crate::udp::UdpLane;
use crate::{
    carrier::{
        Carrier, CarrierConfig, CarrierLane, ControlTransport, TransportPreference, TransportStats,
    },
    error::{Error, Result},
    error::{classify_handshake_close, classify_quic_close},
    h3_server::{H3OriginRequest, H3OriginStreamInner},
    stream::{CmdQueue, RelayStream, StreamInner, lock_recover, wait_recover},
    stun::{BrokerStunProber, UdpRecoverySignal},
    tls::{
        AdmissionProbe, HandshakeVerdict, PeerCertCheck, TlsIdentity, TrustRoots,
        build_admission_client_quic_config, build_admission_server_quic_config,
        build_client_quic_config, constant_time_eq_32, random_bytes, spki_sha256,
    },
    wire::{
        self, Admission, AdmissionNotice, AdmissionPath, AdmissionRegistration, AdmissionSubject,
        AdmittedNotice, AttemptAuthorization, AuthContext, DISCOVERY_NONCE_LEN, DiscoveryDirection,
        DiscoveryObservedNotice, DiscoveryPacket, DiscoveryPacketKind, DiscoveryReportRequest,
        DiscoverySecret, HTTP3_ALPN, HandshakeEvent, HandshakeReportRequest, ListenerKind,
        MAX_FIRST_FLIGHT_DATAGRAMS, SessionMode, SuppliedCid, normalize_admission_id,
        normalize_service_id, relay_domain_from_devices_host,
    },
};
use mio::{Events, Poll, Token, Waker};
use monitor::MonitorState;
pub use monitor::{
    ConnectionError, ConnectionMonitor, ConnectionSnapshot, PathEvent, PathStats, Stats,
};
use quiche::h3::{self, NameValue};
pub use reconnect::{DeviceClient, PeerConnection};
use reconnect::{DialPlan, PeerTicket};
pub use state::{ConnectionState, ConnectionStateWatch, ConnectionStatus};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

// BoringSSL ssl_early_data_reason_t exposed numerically by quiche.
const SSL_EARLY_DATA_ACCEPTED: u32 = 2;
const INVITE_REDEEMED_HEADER: (&[u8], &[u8]) = (b"tklink-invite-redeemed", b"1");

const WAKE_TOKEN: Token = Token(1);
const LOCAL_CID_LEN: usize = 16;
// The local control SCID is 16 bytes. Keep its prefix disjoint from the 17-byte
// broker-minted device family so the shared socket can demux a short header unambiguously.
/// Splits one server-sent event into its `event` name and joined `data`. `id:` lines repeat
/// the notice's own seq and `:` lines are keepalive comments; both are skipped.
fn parse_sse_event(event: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(event);
    let mut name = String::new();
    let mut data = String::new();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("event:") {
            name = value.trim().to_owned();
        } else if let Some(value) = line.strip_prefix("data:") {
            data.push_str(value.strip_prefix(' ').unwrap_or(value));
        }
    }
    (name, data)
}

/// Offset just past the first complete server-sent event (terminated by a blank line).
fn find_event_end(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\n\n").map(|i| i + 2)
}

/// Appends bytes read from the control stream and moves every event they complete into
/// `events`, so `body` only ever holds one unfinished event. A burst of small events can
/// be far larger than the event size limit; only a single event may not be.
fn buffer_control_events(
    body: &mut Vec<u8>,
    chunk: &[u8],
    events: &mut Vec<Vec<u8>>,
) -> Result<()> {
    body.extend_from_slice(chunk);
    while let Some(end) = find_event_end(body) {
        events.push(body.drain(..end).collect());
    }
    if body.len() >= MAX_CONTROL_BODY {
        return Err(Error::Protocol(
            "control event exceeds the event size limit".into(),
        ));
    }
    Ok(())
}

fn control_scid() -> Result<[u8; LOCAL_CID_LEN]> {
    let mut cid = random_bytes::<LOCAL_CID_LEN>()?;
    if let Some(first) = cid.first_mut() {
        *first &= 0x7f;
    }
    Ok(cid)
}

fn device_cid(device: Option<u32>) -> Result<SuppliedCid> {
    let service = device.ok_or_else(|| Error::Protocol("missing device registration".into()))?;
    let mut cid = Vec::with_capacity(17);
    cid.push(0xe0);
    cid.extend_from_slice(&service.to_be_bytes());
    cid.extend_from_slice(&random_bytes::<12>()?);
    Ok(SuppliedCid {
        cid,
        reset_token: u128::from_be_bytes(random_bytes::<16>()?),
    })
}

// As an Initial SCID this identifies the caller and the device that should receive
// its first packet. Once the origin uses it as a DCID it routes back to the caller.
fn bootstrap_scid(caller: Option<u32>, origin: u32) -> Result<Vec<u8>> {
    let caller = caller.ok_or_else(|| Error::Protocol("missing device registration".into()))?;
    let mut cid = Vec::with_capacity(17);
    cid.push(0xe1);
    cid.extend_from_slice(&caller.to_be_bytes());
    cid.extend_from_slice(&origin.to_be_bytes());
    cid.extend_from_slice(&random_bytes::<8>()?);
    Ok(cid)
}

fn unique_capabilities(values: &[&str]) -> Vec<String> {
    let mut seen = HashSet::new();
    values
        .iter()
        .copied()
        .filter(|v| seen.insert(*v))
        .map(str::to_owned)
        .collect()
}

const MAX_PENDING_UDP: usize = 512;
const MAX_CONTROL_BODY: usize = 128 * 1024;
const MAX_STREAMS_PER_SESSION: usize = 128;
const MAX_CANCELLED_CACHE: usize = 1024;
const CANCELLED_RETENTION: Duration = Duration::from_secs(600);

// Bounded peer-discovery & Tailscale-adapted send-path constants.
const MAX_HELD_DISCOVERY_PINGS: usize = 64;
const MAX_HELD_DISCOVERY_PER_ADMISSION: usize = 4;
const DISCOVERY_HOLD_TTL: Duration = Duration::from_secs(5);
const DISCOVERY_PING_INTERVAL: Duration = Duration::from_millis(65);
const MAX_ORIGIN_PROACTIVE_PINGS: u8 = 5;
const MAX_CALLER_PREDIAL_PINGS: u8 = 5;
const MAX_CALLER_BG_PINGS: u8 = 12;
const MAX_SEEN_DISCOVERY_NONCES: usize = 64;
const MAX_SENT_DISCOVERY_NONCES: usize = 64;
const MAX_CONTROL_REPORTS_PER_ADMISSION: u8 = 8;
const DISCOVERY_REPORT_MIN_INTERVAL: Duration = Duration::from_millis(120);
const DISCOVERY_SENT_NONCE_TTL: Duration = Duration::from_secs(15);

const TRUST_UDP_ADDR_DURATION: Duration = Duration::from_millis(2_500);
const ACTIVE_PROBE_IDLE_CUTOFF: Duration = Duration::from_secs(15);
const DIRECT_LIVENESS_PROBE_INTERVAL: Duration = Duration::from_millis(350);
const DIRECT_LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const DIRECT_MISSES_FOR_FALLBACK: u8 = 2;
const RELAY_STANDBY_CHECK_INTERVAL: Duration = Duration::from_millis(2_000);
const RELAY_FRESHNESS_TTL: Duration = Duration::from_secs(8);
const RELAY_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const DIRECT_UPGRADE_PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const FAILED_CANDIDATE_COOLDOWN: Duration = Duration::from_secs(2);
const FALLBACK_BACKOFF_BASE_MS: u64 = 1_000;
const FALLBACK_BACKOFF_MAX_MS: u64 = 8_000;
const BG_DISCOVERY_BACKOFF_BASE_MS: u64 = 350;
const BG_DISCOVERY_BACKOFF_MAX_MS: u64 = 4_000;

/// Optional synchronous origin-side authorization hook invoked for peer E2E admissions
/// (`SessionMode::PeerE2e`) after receiving an authenticated [`AdmittedNotice`] from
/// `devices.<base>` and before initiating a handshake response.
///
/// Applies to every admitted transport peer, including the HTTP gateway.
pub type AdmissionAuthorizer = Arc<dyn Fn(&AdmittedNotice) -> bool + Send + Sync>;

/// Restrict inbound peer QUIC to the membership IDs and caller SPKI hashes
/// saved during pairing. The TLS handshake independently verifies possession.
/// Gateway OAuth sessions use their own authorization policy.
pub fn paired_members(
    pairs: impl IntoIterator<Item = (String, [u8; 32])>,
) -> Result<AdmissionAuthorizer> {
    let mut pins = std::collections::HashMap::new();
    for (id, key) in pairs {
        if pins.insert(normalize_service_id(&id)?, key).is_some() {
            return Err(Error::InvalidConfig("duplicate paired membership".into()));
        }
    }
    Ok(Arc::new(move |notice| {
        pins.get(&notice.membership_id)
            .zip(notice.peer_spki.as_ref())
            .is_some_and(|(pin, peer)| constant_time_eq_32(pin, peer))
    }))
}

/// The peer of an inner (device-to-device) handshake, as a [`HandshakeVerifier`] sees it.
#[derive(Debug)]
pub struct HandshakePeer<'a> {
    /// Which side this endpoint is: `Caller` when it dialled, `Origin` when it is serving.
    pub role: AdmissionRole,
    /// Admission the handshake belongs to.
    pub admission_id: &'a str,
    /// Target service UUID.
    pub service_id: &'a str,
    /// Whether this handshake runs directly between the devices or through the relay.
    pub path: AdmissionPath,
    /// Where this handshake's packets go to and come from. On the direct path that is the
    /// peer's own address; on the relay path it is the relay, not the peer.
    pub remote_addr: SocketAddr,
    /// The peer's leaf certificate. Its key already matched the pin from the broker; nothing
    /// else in it has been checked by anyone.
    pub cert_der: &'a [u8],
    /// The certificates the peer sent after its leaf, in the order sent (normally its
    /// intermediates). Unverified: use them to build a path to an authority you trust.
    pub chain_der: &'a [Vec<u8>],
    /// Broker-verified authentication context of the caller (origin side only).
    pub auth_context: Option<&'a AuthContext>,
}

/// Optional check run inside every peer E2E inner TLS handshake, on both the caller and the
/// origin side, after the peer's key has matched the pin learned from the broker.
///
/// [`HandshakeVerdict::Reject`] fails the handshake and sends the peer the chosen TLS alert,
/// which its dial or accept reports as [`Error::HandshakeRejected`].
/// [`HandshakeVerdict::Ignore`] fails it and sends the peer nothing more, so the peer only
/// times out. Either way a dial on this side returns [`Error::HandshakeRejected`] without
/// retrying over the relay, and an origin never surfaces a session.
///
/// It runs on the endpoint's driver thread and must not block. Gateway handshakes
/// expose the gateway certificate and the user's attested authorization context.
pub type HandshakeVerifier = Arc<dyn Fn(&HandshakePeer<'_>) -> HandshakeVerdict + Send + Sync>;

/// Remembers a verifier's refusal where the driver that owns the connection can see it.
fn record_refusal(
    seen: &OnceLock<HandshakeVerdict>,
    verdict: HandshakeVerdict,
) -> HandshakeVerdict {
    if verdict != HandshakeVerdict::Accept {
        let _ = seen.set(verdict);
    }
    verdict
}

/// Timeouts, polling cadence, and lifecycle limits for a [`DeviceEndpoint`].
#[derive(Debug, Clone)]
pub struct DeviceTimeouts {
    /// Deadline for outer HTTP/3 control handshake + `SETTINGS` receipt.
    pub outer_handshake: Duration,
    /// Deadline for synchronous control requests (`PUT/DELETE /services/:id/relay`,
    /// `DELETE /relay/admissions/:id`). Route requests have no deadline.
    pub control_request: Duration,
    /// Deadline for the direct UDP candidate during `DirectFirstThenRelay` (or `DirectOnly`).
    pub direct_dial: Duration,
    /// Deadline for the relayed QUIC handshake (or fallback after direct fails/times out).
    pub relay_dial: Duration,
    /// Outer control connection keepalive ping cadence.
    pub keepalive_interval: Duration,
    /// QUIC max idle timeout for outer control and inner admission connections.
    pub idle_timeout: Duration,
    /// Maximum time an origin silently holds an incoming QUIC Initial while awaiting a matching
    /// authenticated `admitted` notice from control.
    pub pending_hold_ttl: Duration,
    /// Brief drain window on clean [`DeviceEndpoint::close`].
    pub close_drain: Duration,
}

impl Default for DeviceTimeouts {
    fn default() -> Self {
        Self {
            outer_handshake: Duration::from_secs(10),
            control_request: Duration::from_secs(40),
            direct_dial: Duration::from_millis(1_500),
            relay_dial: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(20),
            idle_timeout: Duration::from_secs(60),
            pending_hold_ttl: Duration::from_secs(5),
            close_drain: Duration::from_millis(250),
        }
    }
}

/// Configuration for a shared-socket native QUIC admissions [`DeviceEndpoint`].
///
/// One `DeviceEndpoint` reuses a single bound UDP socket and a single authenticated
/// `devices.<base>` HTTP/3 control connection for control RPCs, outbound caller sessions,
/// and inbound served origin sessions.
#[derive(Clone)]
pub struct DeviceConfig {
    /// UUID of the device's own service. The broker verifies ownership on control registration.
    pub device_service_id: String,
    /// IPv4 address and UDP port of the Tk Link HTTP/3 edge (`devices.<base>:443`).
    pub broker_addr: SocketAddr,
    /// Broker TLS SNI and HTTP/3 `:authority` (must be `devices.<base>`).
    pub broker_server_name: String,
    /// Trust anchors used to verify the broker's TLS certificate chain.
    pub broker_trust: TrustRoots,
    /// Device's registered principal or service TLS identity used for `devices.<base>` mTLS,
    /// outbound caller TLS proof, and default origin serving proof.
    pub device_identity: TlsIdentity,
    /// Optional explicit origin serving certificate and private key. When `None`, defaults to
    /// `device_identity` (matching the broker's advertised `origin_spki`).
    pub serving_identity: Option<TlsIdentity>,
    /// Inner QUIC ALPN protocols accepted when serving peer E2E origin admission connections.
    /// Defaults to `["h3"]` when empty. Use a separate ALPN for raw streams.
    pub inner_alpns: Vec<Vec<u8>>,
    /// Optional local origin-side policy hook checked against authenticated [`AdmittedNotice`].
    pub authorizer: Option<AdmissionAuthorizer>,
    /// Optional check inside each peer E2E inner handshake, on both sides.
    pub handshake_verifier: Option<HandshakeVerifier>,
    /// Maximum concurrent held incoming Initial attempts awaiting notices or `started` acks.
    pub max_pending_attempts: usize,
    /// Maximum concurrent active inbound origin admission sessions.
    pub max_sessions: usize,
    /// Handshake, dial, notice polling, and close timeouts.
    pub timeouts: DeviceTimeouts,
}

impl std::fmt::Debug for DeviceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceConfig")
            .field("device_service_id", &self.device_service_id)
            .field("broker_addr", &self.broker_addr)
            .field("broker_server_name", &self.broker_server_name)
            .field("broker_trust", &self.broker_trust)
            .field("device_identity", &self.device_identity)
            .field("serving_identity", &self.serving_identity.is_some())
            .field("inner_alpns", &self.inner_alpns)
            .field("authorizer", &self.authorizer.is_some())
            .field("handshake_verifier", &self.handshake_verifier.is_some())
            .field("max_pending_attempts", &self.max_pending_attempts)
            .field("max_sessions", &self.max_sessions)
            .field("timeouts", &self.timeouts)
            .finish()
    }
}

impl DeviceConfig {
    fn origin_alpns(&self) -> Vec<&[u8]> {
        if self.inner_alpns.is_empty() {
            vec![HTTP3_ALPN]
        } else {
            self.inner_alpns.iter().map(Vec::as_slice).collect()
        }
    }

    fn validate(&self) -> Result<String> {
        if !self.broker_addr.is_ipv4() {
            return Err(Error::InvalidConfig(
                "Tk Link devices relay currently requires an IPv4 broker address".into(),
            ));
        }
        if self.broker_addr.port() == 0 {
            return Err(Error::InvalidConfig(
                "broker address port must be non-zero".into(),
            ));
        }
        let relay_domain = relay_domain_from_devices_host(&self.broker_server_name)?;
        if self.inner_alpns.iter().any(Vec::is_empty) {
            return Err(Error::InvalidConfig(
                "inner_alpns entries must not be empty".into(),
            ));
        }
        if self.max_pending_attempts == 0 || self.max_sessions == 0 {
            return Err(Error::InvalidConfig(
                "max_pending_attempts and max_sessions must be greater than zero".into(),
            ));
        }
        Ok(relay_domain)
    }

    fn effective_serving_identity(&self) -> &TlsIdentity {
        self.serving_identity
            .as_ref()
            .unwrap_or(&self.device_identity)
    }
}

/// Strategy controlling how [`DeviceEndpoint::dial_with_options`] attempts direct vs relayed paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DialStrategy {
    /// Probe the available direct addresses first, then fall back to a fresh QUIC
    /// handshake over `admission.relay_endpoint` if direct fails or times out.
    #[default]
    DirectFirstThenRelay,
    /// Attempt direct addresses only (no relay fallback).
    DirectOnly,
    /// Skip direct and dial `admission.relay_endpoint` directly.
    RelayOnly,
}

/// Optional per-dial overrides for [`DeviceEndpoint::dial_with_options`].
#[derive(Debug, Clone, Default)]
pub struct DialOptions {
    /// Direct vs relay path selection strategy.
    pub strategy: DialStrategy,
    /// Optional override for direct candidate handshake timeout.
    pub direct_timeout: Option<Duration>,
    /// Optional override for relayed handshake timeout.
    pub relay_timeout: Option<Duration>,
    /// Optional override for the client certificate presented on the inner admission handshake.
    /// Defaults to the endpoint's `device_identity`.
    pub client_identity_override: Option<TlsIdentity>,
}

/// Local endpoint role for an established [`AdmissionSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionRole {
    /// Outbound caller connection initiated via [`DeviceEndpoint::dial`].
    Caller,
    /// Inbound origin connection accepted via [`DeviceEndpoint::accept_session`].
    Origin,
}

/// Verified metadata exposed on an established [`AdmissionSession`].
#[derive(Debug, Clone)]
pub struct AdmissionSessionInfo {
    /// Whether this side is the caller or the origin.
    pub role: AdmissionRole,
    /// Admission mode reported by the broker. Current brokers use `PeerE2e`.
    pub session_mode: SessionMode,
    /// Listener metadata for compatibility with older brokers.
    pub listener_kind: ListenerKind,
    /// Explicit inner protocol when advertised (e.g. `Some("h3")` for gateway).
    pub protocol: Option<String>,
    /// 34-char lowercase hex admission identifier.
    pub admission_id: String,
    /// SNI identifying the native or HTTP membership.
    pub hostname: String,
    /// Target service UUID.
    pub service_id: String,
    /// The caller's membership of the service (present on origin and paired caller sessions).
    pub membership_id: Option<String>,
    /// Initial path. Use [`AdmissionSession::current_path`] after migration.
    pub path: AdmissionPath,
    /// Unique per-QUIC-attempt reference identifier.
    pub connection_ref: String,
    /// Remote peer UDP address (connected target on caller; observed client address on origin).
    pub peer_addr: SocketAddr,
    /// Shared local UDP socket address bound by the [`DeviceEndpoint`].
    pub local_addr: SocketAddr,
    /// Direct UDP candidate advertised by `devices.<base>` in `POST /services/:service/routes`
    /// (present on caller sessions when provided by the broker; `None` on origin sessions).
    pub broker_direct_endpoint: Option<SocketAddr>,
    /// Verified peer SHA-256 SPKI pin.
    pub peer_spki: [u8; 32],
    /// Verified peer leaf X.509 certificate DER bytes.
    pub peer_cert_der: Vec<u8>,
    /// Negotiated inner QUIC ALPN protocol.
    pub negotiated_alpn: Vec<u8>,
    /// Authenticated caller subject derived solely from `devices.<base>` control (present on origin).
    pub subject: Option<AdmissionSubject>,
    /// Broker-verified layered authentication context (present on origin sessions).
    pub auth_context: Option<AuthContext>,
    /// Admission expiration timestamp in Unix seconds.
    pub expires_at: Option<u64>,
}

/// Per-path transport health snapshot for a live [`AdmissionSession`], derived strictly from
/// authenticated QUIC packet receipts and `PATH_CHALLENGE` / `PATH_RESPONSE` validation over the
/// actual direct and relay UDP data flows (never from control pings or broker ACKs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathHealthSnapshot {
    /// Currently active QUIC `(local_addr, peer_addr)` tuple.
    pub active_path: (SocketAddr, SocketAddr),
    /// Whether the active QUIC path is currently the relay flow (`relay_endpoint` on caller,
    /// or the broker relay address on the origin).
    pub active_is_relay: bool,
    /// Best validated direct peer UDP candidate known on this session (if any).
    pub best_direct: Option<SocketAddr>,
    /// Whether `best_direct` currently has an unexpired trust window (Tailscale Case 1).
    pub direct_trusted: bool,
    /// Whether the actual UDP relay data path has a fresh authenticated peer QUIC receipt.
    pub relay_data_healthy: bool,
    /// Whether a direct UDP data path has a fresh authenticated peer QUIC receipt.
    pub direct_data_healthy: bool,
    /// Authenticated QUIC packets received on the relay path in `quiche`.
    pub relay_quic_recv_packets: u64,
    /// Authenticated QUIC packets received on direct paths in `quiche`.
    pub direct_quic_recv_packets: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SessionHandleId {
    Outbound(u64),
    Origin(u64),
}

type HttpReply = mpsc::SyncSender<Result<http::Response<Vec<u8>>>>;

enum DeviceCmd {
    Request {
        request: Box<http::Request<Vec<u8>>>,
        reply: HttpReply,
        deadline: Instant,
    },
    Snapshot {
        session: Option<SessionHandleId>,
        reply: mpsc::SyncSender<Arc<ConnectionSnapshot>>,
    },
    ServeService {
        service_id: String,
        capabilities: Vec<String>,
        reply: mpsc::SyncSender<Result<AdmissionRegistration>>,
    },
    UnserveService {
        service_id: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    Admit {
        service_id: String,
        required: Vec<String>,
        body: Option<Vec<u8>>,
        reply: AdmissionReply,
    },
    CancelAdmission {
        admission_id: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    Dial {
        admission: Box<Admission>,
        alpn: Vec<u8>,
        options: DialPlan,
        reply: mpsc::SyncSender<Result<AdmissionSession>>,
    },
    OpenStream {
        session_id: SessionHandleId,
        reply: mpsc::SyncSender<Result<RelayStream>>,
    },
    MigratePath {
        session_id: SessionHandleId,
        target: SocketAddr,
        deadline: Instant,
        reply: mpsc::SyncSender<Result<()>>,
    },
    ActivePath {
        session_id: SessionHandleId,
        reply: mpsc::SyncSender<Result<(SocketAddr, SocketAddr)>>,
    },
    PathHealth {
        session_id: SessionHandleId,
        reply: mpsc::SyncSender<Result<PathHealthSnapshot>>,
    },
    CloseSession {
        session_id: SessionHandleId,
    },
}

struct QueuedOriginSession {
    id: u64,
    info: AdmissionSessionInfo,
    shared: Arc<AdmissionSessionShared>,
}

const MAX_BUFFERED_NOTICES: usize = 256;
const MAX_PENDING_H3_REQUESTS: usize = 256;

struct H3ServiceListenerShared {
    service_id: String,
    queue: Mutex<VecDeque<H3OriginRequest>>,
    cv: Condvar,
    closed: AtomicBool,
}

impl H3ServiceListenerShared {
    fn new(service_id: String) -> Arc<Self> {
        Arc::new(Self {
            service_id,
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
            closed: AtomicBool::new(false),
        })
    }

    fn try_push(&self, req: H3OriginRequest) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let mut queue = lock_recover(&self.queue);
        if self.closed.load(Ordering::Acquire) || queue.len() >= MAX_PENDING_H3_REQUESTS {
            return false;
        }
        queue.push_back(req);
        self.cv.notify_one();
        true
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let mut queue = lock_recover(&self.queue);
        queue.clear();
        self.cv.notify_all();
    }
}

/// Receives requests on admitted sessions negotiating `h3` for one service.
/// Other protocols continue through [`DeviceEndpoint::accept_session`].
pub struct H3ServiceListener {
    shared: Arc<H3ServiceListenerShared>,
    device: Arc<DeviceShared>,
}

impl std::fmt::Debug for H3ServiceListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3ServiceListener")
            .field("service_id", &self.shared.service_id)
            .field("closed", &self.shared.closed.load(Ordering::Acquire))
            .finish()
    }
}

impl H3ServiceListener {
    /// Returns the normalized service UUID this listener is attached to.
    pub fn service_id(&self) -> &str {
        &self.shared.service_id
    }

    /// Blocks until the next verified HTTP/3 request arrives for this service across any
    /// admitted HTTP/3 session. Returns `Ok(None)` when this listener is closed,
    /// the service is unserved, or the parent [`DeviceEndpoint`] closes.
    pub fn accept(&self) -> Result<Option<H3OriginRequest>> {
        let mut queue = lock_recover(&self.shared.queue);
        loop {
            if let Some(req) = queue.pop_front() {
                return Ok(Some(req));
            }
            if self.shared.closed.load(Ordering::Acquire)
                || self.device.closed.load(Ordering::Acquire)
            {
                return Ok(None);
            }
            queue = wait_recover(&self.shared.cv, queue);
        }
    }

    /// Waits up to `timeout` for the next verified HTTP/3 request for this service.
    /// Returns `Ok(None)` on listener/service/endpoint teardown, or `Err(Error::Timeout)` on timeout.
    pub fn accept_timeout(&self, timeout: Duration) -> Result<Option<H3OriginRequest>> {
        let deadline = Instant::now() + timeout;
        let mut queue = lock_recover(&self.shared.queue);
        loop {
            if let Some(req) = queue.pop_front() {
                return Ok(Some(req));
            }
            if self.shared.closed.load(Ordering::Acquire)
                || self.device.closed.load(Ordering::Acquire)
            {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout("service H3 request"));
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(queue, remaining)
                .unwrap_or_else(|p| p.into_inner());
            queue = guard;
        }
    }

    /// Detaches and closes this local listener, waking any blocked accept calls with `Ok(None)`.
    pub fn close(&self) {
        self.device
            .remove_h3_listener(&self.shared.service_id, &self.shared);
        self.shared.close();
    }
}

impl Drop for H3ServiceListener {
    fn drop(&mut self) {
        self.close();
    }
}

/// Opaque, scoped TLS 1.3 session ticket captured from an authenticated `devices.<base>` control
/// connection for optional ticket-based resumption via [`DeviceEndpoint::connect_with_session_ticket`].
///
/// Strictly scoped to the authenticated broker hostname (`broker_server_name`), client mTLS key
/// (`client_spki`), and original authenticated server public key (`server_spki`). A mismatched
/// ticket is silently ignored (falling back to a full TLS 1.3 handshake) rather than offered across
/// hosts or identities.
#[derive(Clone)]
pub struct ControlSessionTicket {
    broker_server_name: String,
    client_spki: [u8; 32],
    server_spki: [u8; 32],
    early_bind: bool,
    session_bytes: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for ControlSessionTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlSessionTicket")
            .field("broker_server_name", &self.broker_server_name)
            .field("client_spki", &hex::encode(self.client_spki))
            .field("server_spki", &hex::encode(self.server_spki))
            .field("session_bytes_len", &self.session_bytes.len())
            .finish()
    }
}

impl ControlSessionTicket {
    /// Opt into sending HTTP/3 setup and the device bind in the first flight.
    /// Newly captured tickets default to ordinary TLS resumption.
    pub fn with_early_bind(mut self, enabled: bool) -> Self {
        self.early_bind = enabled;
        self
    }

    /// Lowercase normalized `devices.<base>` hostname this ticket is bound to.
    pub fn broker_server_name(&self) -> &str {
        &self.broker_server_name
    }

    /// SHA-256 SPKI fingerprint of the client mTLS identity this ticket is bound to.
    pub fn client_spki(&self) -> [u8; 32] {
        self.client_spki
    }

    /// Exact original TLS server SPKI authenticated on the full handshake that minted this ticket.
    pub fn server_spki(&self) -> [u8; 32] {
        self.server_spki
    }

    fn matches_scope(&self, broker_server_name: &str, client_spki: &[u8; 32]) -> bool {
        self.broker_server_name == normalize_sni_host(broker_server_name)
            && constant_time_eq_32(&self.client_spki, client_spki)
    }
}

struct DeviceShared {
    monitor: Arc<MonitorState>,
    wake: Arc<Waker>,
    close_requested: AtomicBool,
    closed: AtomicBool,
    close_reason: Mutex<Option<String>>,
    control_server_spki: Mutex<Option<[u8; 32]>>,
    control_server_cert_der: Mutex<Option<Vec<u8>>>,
    control_is_resumed: AtomicBool,
    control_early_bind: AtomicBool,
    deliver_early: AtomicBool,
    control_session_ticket: Mutex<Option<ControlSessionTicket>>,
    transport_stats: Mutex<TransportStats>,
    udp_recovery_signal: Mutex<Option<UdpRecoverySignal>>,
    observed_endpoint: Mutex<Option<SocketAddr>>,
    registered_services: Mutex<HashSet<String>>,
    h3_listeners: Mutex<HashMap<String, Arc<H3ServiceListenerShared>>>,
    cmds: Mutex<CmdQueue<DeviceCmd>>,
    incoming_sessions: Mutex<VecDeque<QueuedOriginSession>>,
    sessions_cv: Condvar,
    incoming_notices: Mutex<VecDeque<AdmissionNotice>>,
    notices_cv: Condvar,
}

impl DeviceShared {
    fn new(wake: Arc<Waker>) -> Arc<Self> {
        Arc::new(Self {
            wake,
            monitor: Arc::default(),
            close_requested: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            close_reason: Mutex::new(None),
            control_server_spki: Mutex::new(None),
            control_server_cert_der: Mutex::new(None),
            control_is_resumed: AtomicBool::new(false),
            control_early_bind: AtomicBool::new(false),
            deliver_early: AtomicBool::new(false),
            control_session_ticket: Mutex::new(None),
            transport_stats: Mutex::new(TransportStats::default()),
            udp_recovery_signal: Mutex::new(None),
            observed_endpoint: Mutex::new(None),
            registered_services: Mutex::new(HashSet::new()),
            h3_listeners: Mutex::new(HashMap::new()),
            cmds: Mutex::new(CmdQueue::new()),
            incoming_sessions: Mutex::new(VecDeque::new()),
            sessions_cv: Condvar::new(),
            incoming_notices: Mutex::new(VecDeque::new()),
            notices_cv: Condvar::new(),
        })
    }

    fn mark_service_registered(&self, service_id: &str) {
        lock_recover(&self.registered_services).insert(service_id.to_owned());
    }

    fn mark_service_unregistered(&self, service_id: &str) {
        lock_recover(&self.registered_services).remove(service_id);
        let removed = lock_recover(&self.h3_listeners).remove(service_id);
        if let Some(listener) = removed {
            listener.close();
        }
    }

    fn attach_h3_listener(&self, service_id: &str) -> Result<Arc<H3ServiceListenerShared>> {
        if self.closed.load(Ordering::Acquire) {
            let reason = lock_recover(&self.close_reason)
                .clone()
                .unwrap_or_else(|| "device endpoint is closed".into());
            return Err(Error::Closed(reason));
        }
        if !lock_recover(&self.registered_services).contains(service_id) {
            return Err(Error::InvalidConfig(format!(
                "service {service_id} must be registered via serve_service before listen_http3"
            )));
        }
        let mut listeners = lock_recover(&self.h3_listeners);
        if listeners.contains_key(service_id) {
            return Err(Error::InvalidConfig(format!(
                "an H3ServiceListener is already attached for service {service_id}"
            )));
        }
        let listener = H3ServiceListenerShared::new(service_id.to_owned());
        listeners.insert(service_id.to_owned(), listener.clone());
        Ok(listener)
    }

    fn remove_h3_listener(&self, service_id: &str, target: &Arc<H3ServiceListenerShared>) {
        let mut listeners = lock_recover(&self.h3_listeners);
        if listeners
            .get(service_id)
            .is_some_and(|existing| Arc::ptr_eq(existing, target))
        {
            listeners.remove(service_id);
        }
    }

    fn get_h3_listener(&self, service_id: &str) -> Option<Arc<H3ServiceListenerShared>> {
        lock_recover(&self.h3_listeners).get(service_id).cloned()
    }

    fn push_notice(&self, notice: AdmissionNotice) {
        let mut queue = lock_recover(&self.incoming_notices);
        if queue.len() >= MAX_BUFFERED_NOTICES {
            let _ = queue.pop_front();
        }
        queue.push_back(notice);
        self.notices_cv.notify_all();
    }

    fn set_observed_endpoint(&self, endpoint: Option<SocketAddr>) {
        *lock_recover(&self.observed_endpoint) = endpoint;
    }

    fn set_transport_stats(&self, stats: TransportStats) {
        *lock_recover(&self.transport_stats) = stats;
    }

    fn set_udp_recovery_signal(&self, signal: Option<UdpRecoverySignal>) {
        *lock_recover(&self.udp_recovery_signal) = signal;
    }

    fn enqueue_cmd(&self, cmd: DeviceCmd) -> Result<()> {
        let mut queue = lock_recover(&self.cmds);
        if self.closed.load(Ordering::Acquire) {
            let reason = lock_recover(&self.close_reason)
                .clone()
                .unwrap_or_else(|| "device endpoint is closed".into());
            return Err(Error::Closed(reason));
        }
        queue.push(cmd).map_err(Error::Closed)
    }

    fn close_cmds(&self, reason: &str) {
        let drained = lock_recover(&self.cmds).close_and_drain(reason);
        for cmd in drained {
            match cmd {
                DeviceCmd::Request { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::ServeService { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::UnserveService { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::Admit { reply, .. } => {
                    reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::CancelAdmission { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::Dial { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::OpenStream { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::MigratePath { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::ActivePath { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::PathHealth { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                DeviceCmd::Snapshot { .. } | DeviceCmd::CloseSession { .. } => {}
            }
        }
    }

    fn offer_origin_session(
        &self,
        id: u64,
        info: AdmissionSessionInfo,
        shared: Arc<AdmissionSessionShared>,
    ) {
        lock_recover(&self.incoming_sessions).push_back(QueuedOriginSession { id, info, shared });
        self.sessions_cv.notify_one();
    }

    fn retire_origin_session(&self, id: u64, session: &AdmissionSessionShared, reason: String) {
        lock_recover(&self.incoming_sessions).retain(|queued| queued.id != id);
        session.mark_closed(reason);
    }

    fn mark_closed(&self, reason: String) {
        {
            let mut guard = lock_recover(&self.close_reason);
            if guard.is_none() {
                *guard = Some(reason);
            }
        }
        let mut queue = lock_recover(&self.incoming_sessions);
        queue.clear();
        lock_recover(&self.registered_services).clear();
        let listeners: Vec<Arc<H3ServiceListenerShared>> = lock_recover(&self.h3_listeners)
            .drain()
            .map(|(_, v)| v)
            .collect();
        self.closed.store(true, Ordering::Release);
        for listener in listeners {
            listener.close();
        }
        self.sessions_cv.notify_all();
        self.notices_cv.notify_all();
    }
}

struct AdmissionSessionShared {
    observers: state::Observers,
    ticket: OnceLock<Mutex<Option<PeerTicket>>>,
    early_stream: Mutex<Option<(RelayStream, usize)>>,
    early_accepted: AtomicBool,
    offered_early: AtomicBool,
    handshake_complete: AtomicBool,
    confirmed: AtomicBool,
    confirmation_cv: Condvar,
    monitor: Arc<MonitorState>,
    closed: AtomicBool,
    close_reason: Mutex<Option<String>>,
    incoming_streams: Mutex<VecDeque<RelayStream>>,
    incoming_h3_requests: Mutex<VecDeque<H3OriginRequest>>,
    streams_cv: Condvar,
}

impl AdmissionSessionShared {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            observers: state::Observers::default(),
            ticket: OnceLock::new(),
            early_stream: Mutex::new(None),
            early_accepted: AtomicBool::new(false),
            offered_early: AtomicBool::new(false),
            handshake_complete: AtomicBool::new(false),
            confirmed: AtomicBool::new(false),
            confirmation_cv: Condvar::new(),
            monitor: Arc::default(),
            closed: AtomicBool::new(false),
            close_reason: Mutex::new(None),
            incoming_streams: Mutex::new(VecDeque::new()),
            incoming_h3_requests: Mutex::new(VecDeque::new()),
            streams_cv: Condvar::new(),
        })
    }

    fn mark_closed(&self, reason: String) {
        {
            let mut guard = lock_recover(&self.close_reason);
            if guard.is_none() {
                *guard = Some(reason);
            }
        }
        let _q = lock_recover(&self.incoming_streams);
        let _hq = lock_recover(&self.incoming_h3_requests);
        self.closed.store(true, Ordering::Release);
        self.confirmation_cv.notify_all();
        self.streams_cv.notify_all();
        drop(_hq);
        drop(_q);
        self.finish_watchers();
    }
}

/// Connects to a peer service using a dedicated device endpoint.
///
/// Opens the broker transport, binds the local device, requests an admission,
/// then tries direct QUIC with relay fallback. Closing or dropping the returned
/// session also shuts down its endpoint. To share a running endpoint across
/// sessions, use [`DeviceEndpoint::admit_and_dial`].
pub fn connect(config: DeviceConfig, service_id: &str, alpn: &[u8]) -> Result<AdmissionSession> {
    connect_with_capabilities(config, service_id, alpn, &[])
}

/// Like [`connect`], requiring one origin to support every requested capability.
/// For cancellable admission use [`DeviceEndpoint::request_admission_with_capabilities`].
pub fn connect_with_capabilities(
    config: DeviceConfig,
    service_id: &str,
    alpn: &[u8],
    required: &[&str],
) -> Result<AdmissionSession> {
    let service_id = normalize_service_id(service_id)?;
    if alpn.is_empty() || alpn.len() > 255 {
        return Err(Error::InvalidConfig("ALPN must be 1 to 255 bytes".into()));
    }
    let endpoint = DeviceEndpoint::connect(config)?;
    let (_, mut session) =
        endpoint.admit_and_dial_with_capabilities(&service_id, alpn, required)?;
    session.owned_endpoint = Some(Box::new(endpoint));
    Ok(session)
}

/// Opens a relay-only peer QUIC session over native UDP, WebTransport or WSS.
/// Supply the origin SPKI SHA-256 saved during pairing. The membership
/// selects the expected caller key at the origin. No device bind is sent.
pub fn connect_member(
    broker_addr: SocketAddr,
    broker_server_name: &str,
    broker_trust: TrustRoots,
    identity: TlsIdentity,
    membership_id: &str,
    origin_spki: [u8; 32],
    alpn: &[u8],
) -> Result<AdmissionSession> {
    connect_member_with_transport(
        broker_addr,
        broker_server_name,
        broker_trust,
        identity,
        membership_id,
        origin_spki,
        alpn,
        CarrierConfig::default(),
        TransportPreference::Auto,
    )
}

/// Like [`connect_member`], with explicit transport preference and fallback settings.
/// The native attempt uses `broker_addr`. Carrier overrides apply to fallback listeners.
#[allow(clippy::too_many_arguments)]
pub fn connect_member_with_transport(
    broker_addr: SocketAddr,
    broker_server_name: &str,
    broker_trust: TrustRoots,
    identity: TlsIdentity,
    membership_id: &str,
    origin_spki: [u8; 32],
    alpn: &[u8],
    cfg: CarrierConfig,
    preference: TransportPreference,
) -> Result<AdmissionSession> {
    if alpn.is_empty() || alpn.len() > 255 {
        return Err(Error::InvalidConfig("ALPN must be 1 to 255 bytes".into()));
    }
    let mid = normalize_service_id(membership_id)?;
    let config = DeviceConfig {
        device_service_id: String::new(),
        broker_addr,
        broker_server_name: broker_server_name.to_owned(),
        broker_trust,
        device_identity: identity,
        serving_identity: None,
        inner_alpns: vec![],
        authorizer: None,
        handshake_verifier: None,
        max_pending_attempts: 1,
        max_sessions: 1,
        timeouts: DeviceTimeouts::default(),
    };
    let domain = config.validate()?;
    let poll = Poll::new()?;
    let wake = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN)?);
    let shared = DeviceShared::new(wake.clone());
    let carrier = Carrier::open_member(&config, &mid, &cfg, preference, wake)?;
    let Some((CarrierLane::Control, body)) = carrier.next_received()? else {
        return Err(Error::Protocol("missing admission".into()));
    };
    #[derive(serde::Deserialize)]
    struct Reply {
        membership_id: String,
        service: String,
        caller_device_service_id: u32,
    }
    let reply: Reply = serde_json::from_slice(&body).map_err(|e| Error::Protocol(e.to_string()))?;
    let mut admission = wire::parse_admission_response(&body, &reply.service, broker_addr)?;
    if reply.membership_id != mid
        || reply.caller_device_service_id < 0x80000000
        || !constant_time_eq_32(&origin_spki, &admission.origin_spki)
    {
        return Err(Error::Protocol(
            "paired membership or origin key mismatch".into(),
        ));
    }
    admission.direct_candidates.clear();
    admission.direct_endpoint = None;
    admission.discovery_secret = None;
    admission.relay_endpoint = broker_addr;
    let control_timeout = config.timeouts.control_request;
    let mut driver = DeviceDriver::new(
        config,
        domain,
        None,
        TransportPreference::Http3Only,
        None,
        poll,
        shared.clone(),
    )?;
    if let Some(local) = carrier.native_addr() {
        driver.local_addr = local;
    }
    driver.carrier = Some(carrier);
    driver.sync_transport_stats();
    driver.local_device_id = Some(reply.caller_device_service_id);
    driver.phase = ControlPhase::Ready;
    let local_addr = driver.local_addr;
    let thread = thread::Builder::new()
        .name("tklink-member".into())
        .spawn(move || {
            let reason = driver
                .member_loop()
                .err()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "member closed".into());
            driver.shared.close_cmds(&reason);
            driver.close_outbound(&reason);
            driver.shared.mark_closed(reason);
        })?;
    let endpoint = DeviceEndpoint {
        local_addr,
        control_timeout,
        shared,
        thread: Mutex::new(Some(thread)),
    };
    let mut session = endpoint.dial_with_options(
        &admission,
        alpn,
        DialOptions {
            strategy: DialStrategy::RelayOnly,
            ..Default::default()
        },
    )?;
    session.info.membership_id = Some(mid);
    session.owned_endpoint = Some(Box::new(endpoint));
    Ok(session)
}

/// A native QUIC admission session (caller or origin, direct or relayed).
/// An origin that opts into early delivery can receive a provisional session.
/// Check [`AdmissionSession::is_confirmed`] before relying on sender liveness.
pub struct AdmissionSession {
    owned_endpoint: Option<Box<DeviceEndpoint>>,
    id: SessionHandleId,
    info: AdmissionSessionInfo,
    device: Arc<DeviceShared>,
    shared: Arc<AdmissionSessionShared>,
}

impl std::fmt::Debug for AdmissionSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmissionSession")
            .field("info", &self.info)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl AdmissionSession {
    /// True if the origin offered this raw session before TLS completion.
    /// Its opening data can be replayed, even if confirmation has since arrived.
    pub fn was_offered_early(&self) -> bool {
        self.shared.offered_early.load(Ordering::Acquire)
    }

    /// Whether peer TLS completed successfully, independent of the broker acknowledgement.
    pub fn is_handshake_complete(&self) -> bool {
        self.shared.handshake_complete.load(Ordering::Acquire)
    }

    /// Wait for peer TLS Finished. The origin can still be awaiting the broker.
    pub fn wait_handshake(&self, timeout: Duration) -> Result<()> {
        self.wait_for(
            &self.shared.handshake_complete,
            timeout,
            "peer TLS handshake",
        )
    }

    /// The origin verified TLS and local policy, plus broker confirmation for detached peers.
    /// Outbound sessions are only returned after peer authentication.
    pub fn is_confirmed(&self) -> bool {
        self.shared.confirmed.load(Ordering::Acquire)
    }

    /// Wait for confirmation before committing work, or fail if the session closes.
    /// A timeout leaves the session open.
    pub fn wait_confirmed(&self, timeout: Duration) -> Result<()> {
        self.wait_for(&self.shared.confirmed, timeout, "peer session confirmation")
    }

    fn wait_for(&self, ready: &AtomicBool, timeout: Duration, stage: &'static str) -> Result<()> {
        let start = Instant::now();
        let mut guard = lock_recover(&self.shared.incoming_streams);
        while !ready.load(Ordering::Acquire) {
            if self.is_closed() {
                return Err(Error::Closed(
                    self.close_reason()
                        .unwrap_or_else(|| format!("peer closed before {stage}")),
                ));
            }
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(Error::Timeout(stage));
            }
            (guard, _) = self
                .shared
                .confirmation_cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
        }
        Ok(())
    }

    /// Whether TLS accepted early data on this peer connection.
    pub fn early_data_accepted(&self) -> bool {
        self.shared.early_accepted.load(Ordering::Acquire)
    }

    /// Whether the peer has sent a usable TLS ticket.
    pub fn has_session_ticket(&self) -> bool {
        self.shared
            .ticket
            .get()
            .is_some_and(|slot| lock_recover(slot).is_some())
    }

    /// Smoothed end-to-end RTT on the active direct or relayed peer path.
    ///
    /// Returns `None` before the first measurement, after shutdown, or if the
    /// driver cannot supply a snapshot. An idle peer's last estimate can be stale.
    /// This makes one synchronous driver query without probing or reconnecting.
    /// Call outside synchronous driver callbacks.
    pub fn rtt(&self) -> Option<Duration> {
        if self.is_closed() {
            return None;
        }
        self.monitor().snapshot().ok()?.rtt()
    }

    /// Observe the end-to-end peer QUIC connection on either side.
    pub fn monitor(&self) -> ConnectionMonitor {
        ConnectionMonitor::new(&self.device, Some(self.id), &self.shared.monitor)
    }

    /// Returns verified session metadata, peer SPKI/cert, path, and authenticated subject.
    pub fn info(&self) -> &AdmissionSessionInfo {
        &self.info
    }

    /// Current transport between this endpoint and the broker, even on a direct peer path.
    pub fn broker_transport(&self) -> ControlTransport {
        lock_recover(&self.device.transport_stats).transport
    }

    /// Live peer path, including migrations since the initial `info().path`.
    pub fn current_path(&self) -> Result<AdmissionPath> {
        Ok(if self.path_health()?.active_is_relay {
            AdmissionPath::Relay
        } else {
            AdmissionPath::Direct
        })
    }

    /// Opens a new locally initiated bidirectional QUIC stream on this session.
    pub fn open_stream(&self) -> Result<RelayStream> {
        if self.is_closed() {
            return Err(Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "admission session is closed".into()),
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.device.enqueue_cmd(DeviceCmd::OpenStream {
            session_id: self.id,
            reply: tx,
        })?;
        self.device.wake.wake()?;
        rx.recv().map_err(|_| {
            Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "device endpoint closed while opening stream".into()),
            )
        })?
    }

    /// Waits for the next peer-initiated bidirectional QUIC stream on this session.
    ///
    /// Returns `Ok(None)` when the session has closed.
    pub fn accept_stream(&self) -> Result<Option<RelayStream>> {
        let mut queue = lock_recover(&self.shared.incoming_streams);
        loop {
            if let Some(stream) = queue.pop_front() {
                return Ok(Some(stream));
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            queue = wait_recover(&self.shared.streams_cv, queue);
        }
    }

    /// Waits up to `timeout` for the next peer-initiated bidirectional QUIC stream.
    pub fn accept_stream_timeout(&self, timeout: Duration) -> Result<Option<RelayStream>> {
        let deadline = Instant::now() + timeout;
        let mut queue = lock_recover(&self.shared.incoming_streams);
        loop {
            if let Some(stream) = queue.pop_front() {
                return Ok(Some(stream));
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout("admission inner stream"));
            }
            let (guard, _) = self
                .shared
                .streams_cv
                .wait_timeout(queue, remaining)
                .unwrap_or_else(|p| p.into_inner());
            queue = guard;
        }
    }

    /// Waits for the next incoming HTTP/3 request on an `h3` origin session.
    ///
    /// Returns `Ok(None)` when the session has closed.
    pub fn accept_h3_request(&self) -> Result<Option<H3OriginRequest>> {
        let mut queue = lock_recover(&self.shared.incoming_h3_requests);
        loop {
            if let Some(req) = queue.pop_front() {
                return Ok(Some(req));
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            queue = wait_recover(&self.shared.streams_cv, queue);
        }
    }

    /// Waits up to `timeout` for the next incoming HTTP/3 request on an `h3` session.
    pub fn accept_h3_request_timeout(&self, timeout: Duration) -> Result<Option<H3OriginRequest>> {
        let deadline = Instant::now() + timeout;
        let mut queue = lock_recover(&self.shared.incoming_h3_requests);
        loop {
            if let Some(req) = queue.pop_front() {
                return Ok(Some(req));
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout("admission H3 request"));
            }
            let (guard, _) = self
                .shared
                .streams_cv
                .wait_timeout(queue, remaining)
                .unwrap_or_else(|p| p.into_inner());
            queue = guard;
        }
    }

    /// Explicitly probes `target` using ordinary RFC 9000 QUIC `PATH_CHALLENGE` / `PATH_RESPONSE`
    /// path validation on this already-established caller session and migrates the connection's
    /// active path to `target` once validated.
    ///
    /// No new admission or TLS handshake is performed, and if validation times out the existing
    /// path (e.g. relay) remains active and unaffected. Callers typically pass
    /// [`AdmissionSessionInfo::broker_direct_endpoint`].
    pub fn migrate_to_path(&self, target: SocketAddr, timeout: Duration) -> Result<()> {
        if self.info.role != AdmissionRole::Caller {
            return Err(Error::InvalidConfig(
                "only caller sessions can initiate QUIC path migration".into(),
            ));
        }
        if !target.is_ipv4() || target.ip().is_unspecified() || target.port() == 0 {
            return Err(Error::InvalidConfig(
                "migration target must be a valid non-unspecified IPv4 socket address".into(),
            ));
        }
        if self.is_closed() {
            return Err(Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "admission session is closed".into()),
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.device.enqueue_cmd(DeviceCmd::MigratePath {
            session_id: self.id,
            target,
            deadline: Instant::now() + timeout,
            reply: tx,
        })?;
        self.device.wake.wake()?;
        rx.recv().map_err(|_| {
            Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "device endpoint closed during path migration".into()),
            )
        })?
    }

    /// Returns the currently active QUIC `(local_addr, peer_addr)` tuple for this session.
    pub fn active_path(&self) -> Result<(SocketAddr, SocketAddr)> {
        if self.is_closed() {
            return Err(Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "admission session is closed".into()),
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.device.enqueue_cmd(DeviceCmd::ActivePath {
            session_id: self.id,
            reply: tx,
        })?;
        self.device.wake.wake()?;
        rx.recv().map_err(|_| {
            Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "device endpoint closed during active_path query".into()),
            )
        })?
    }

    /// Returns a live [`PathHealthSnapshot`] reflecting per-path authenticated QUIC data receipts
    /// over actual direct and relay UDP flows (never control-only pings or broker ACKs).
    pub fn path_health(&self) -> Result<PathHealthSnapshot> {
        if self.is_closed() {
            return Err(Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "admission session is closed".into()),
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.device.enqueue_cmd(DeviceCmd::PathHealth {
            session_id: self.id,
            reply: tx,
        })?;
        self.device.wake.wake()?;
        rx.recv().map_err(|_| {
            Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "device endpoint closed during path_health query".into()),
            )
        })?
    }

    /// Returns `true` if this admission session has closed.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Returns the close reason if this session has closed.
    pub fn close_reason(&self) -> Option<String> {
        lock_recover(&self.shared.close_reason).clone()
    }

    /// Closes the session and any dedicated endpoint created by [`connect`].
    /// A shared [`DeviceEndpoint`] remains available for other sessions.
    pub fn close(&self) -> Result<()> {
        if let Some(endpoint) = &self.owned_endpoint {
            return endpoint.close();
        }
        if !self.is_closed()
            && self
                .device
                .enqueue_cmd(DeviceCmd::CloseSession {
                    session_id: self.id,
                })
                .is_ok()
        {
            let _ = self.device.wake.wake();
        }
        Ok(())
    }
}

impl Drop for AdmissionSession {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// An HTTP/3 connection to another Tklink hostname at the configured edge.
/// Each authority has its own TLS handshake. The UDP port is shared with
/// simultaneous device connections using the same key and edge address.
pub struct HostConnection(DeviceEndpoint);

impl HostConnection {
    /// Use the configured identity if the server requests a client certificate.
    /// No device bind or origin registration is performed.
    pub fn connect(config: &DeviceConfig, hostname: &str) -> Result<Self> {
        let domain = config.validate()?;
        let base = domain
            .strip_prefix("relay.")
            .ok_or_else(|| Error::InvalidConfig("missing base domain".into()))?;
        let host = hostname.trim_end_matches('.').to_ascii_lowercase();
        if (host != base && !host.ends_with(&format!(".{base}")))
            || host.len() > 253
            || host.split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || s.starts_with('-')
                    || s.ends_with('-')
                    || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(Error::InvalidConfig(
                "expected a Tklink hostname under the configured base domain".into(),
            ));
        }
        let mut cfg = config.clone();
        cfg.broker_server_name = host;
        cfg.device_service_id.clear();
        DeviceEndpoint::start(cfg, domain, None, TransportPreference::Http3Only, None).map(Self)
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.0.local_addr()
    }
    pub fn monitor(&self) -> ConnectionMonitor {
        self.0.monitor()
    }
    /// Send an origin-form request on this authority. Responses are buffered up to 128 KiB.
    pub fn request(&self, request: http::Request<Vec<u8>>) -> Result<http::Response<Vec<u8>>> {
        self.0.http_request(request)
    }
    pub fn close(&self) -> Result<()> {
        self.0.close()
    }
}

/// Shared single-socket native QUIC admissions device endpoint supporting control, caller,
/// and origin roles simultaneously on one UDP port.
pub struct DeviceEndpoint {
    local_addr: SocketAddr,
    control_timeout: Duration,
    shared: Arc<DeviceShared>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for DeviceEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceEndpoint")
            .field("local_addr", &self.local_addr)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl DeviceEndpoint {
    /// Binds one UDP socket, connects the authenticated `devices.<base>` HTTP/3 control channel,
    /// verifies broker TLS and `SETTINGS_ENABLE_CONNECT_PROTOCOL`, and starts the single-socket
    /// multiplexed QUIC driver.
    pub fn connect(config: DeviceConfig) -> Result<Self> {
        Self::connect_with_session_ticket(config, None)
    }

    /// Connects like [`Self::connect`], optionally offering a previously captured
    /// [`ControlSessionTicket`] for TLS 1.3 ticket-based resumption on the `devices.<base>` control
    /// connection.
    ///
    /// Tickets whose hostname or client mTLS SPKI do not match `config` are ignored cleanly (full
    /// handshake). If the broker accepts resumption, the exact original authenticated server SPKI
    /// from the ticket's original full handshake is preserved and cross-checked against BoringSSL's
    /// restored session certificate; if the broker declines resumption (e.g. retired server key),
    /// TLS transparently completes a fresh full handshake using the broker's current certificate.
    /// With [`ControlSessionTicket::with_early_bind`], HTTP/3 setup and the bind may use 0-RTT.
    /// Application work waits for authentication and the broker's bound event.
    pub fn connect_with_session_ticket(
        config: DeviceConfig,
        session_ticket: Option<ControlSessionTicket>,
    ) -> Result<Self> {
        Self::connect_with_transport(config, None, TransportPreference::Auto, session_ticket)
    }

    /// Connects like [`Self::connect_with_session_ticket`], with explicit fallback transport
    /// configuration for UDP-blocked environments.
    pub fn connect_with_transport(
        config: DeviceConfig,
        carrier: Option<CarrierConfig>,
        preference: TransportPreference,
        session_ticket: Option<ControlSessionTicket>,
    ) -> Result<Self> {
        let mut config = config;
        config.device_service_id = normalize_service_id(&config.device_service_id)?;
        let relay_domain = config.validate()?;
        Self::start(config, relay_domain, carrier, preference, session_ticket)
    }
    fn start(
        config: DeviceConfig,
        relay_domain: String,
        carrier: Option<CarrierConfig>,
        preference: TransportPreference,
        session_ticket: Option<ControlSessionTicket>,
    ) -> Result<Self> {
        let control_timeout = config.timeouts.control_request;
        let poll = Poll::new()?;
        let wake = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN)?);
        let shared = DeviceShared::new(wake);

        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<SocketAddr>>(1);
        let driver_shared = shared.clone();
        let thread = thread::Builder::new()
            .name("tklink-device-endpoint".into())
            .spawn(move || {
                let mut driver = match DeviceDriver::new(
                    config,
                    relay_domain,
                    carrier,
                    preference,
                    session_ticket,
                    poll,
                    driver_shared.clone(),
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        let reason = e.to_string();
                        driver_shared.close_cmds(&reason);
                        driver_shared.mark_closed(reason);
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                driver.run(ready_tx);
            })?;

        match ready_rx.recv() {
            Ok(Ok(local_addr)) => Ok(Self {
                local_addr,
                control_timeout,
                shared,
                thread: Mutex::new(Some(thread)),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                Err(Error::Closed(
                    "device driver exited before completing control handshake".into(),
                ))
            }
        }
    }

    /// Send a management request alongside the device bind on the same HTTP/3 connection.
    /// Use a relative `/v1/...` URI. Responses are buffered up to 128 KiB.
    pub fn api_request(&self, request: http::Request<Vec<u8>>) -> Result<http::Response<Vec<u8>>> {
        if !request.uri().path().starts_with("/v1/") {
            return Err(Error::InvalidConfig("expected /v1/ management path".into()));
        }
        self.http_request(request)
    }
    fn http_request(&self, request: http::Request<Vec<u8>>) -> Result<http::Response<Vec<u8>>> {
        if request.uri().authority().is_some()
            || request.uri().scheme().is_some()
            || !request.uri().path().starts_with('/')
            || request.method() == http::Method::CONNECT
            || request.headers().keys().any(|name| {
                matches!(
                    name.as_str(),
                    "host"
                        | "content-length"
                        | "connection"
                        | "upgrade"
                        | "transfer-encoding"
                        | "proxy-connection"
                        | "keep-alive"
                )
            })
        {
            return Err(Error::InvalidConfig(
                "use an origin-form HTTP/3 request without authority or framing headers".into(),
            ));
        }
        let (reply, rx) = mpsc::sync_channel(1);
        self.shared.enqueue_cmd(DeviceCmd::Request {
            request: Box::new(request),
            reply,
            deadline: Instant::now() + self.control_timeout,
        })?;
        self.shared.wake.wake()?;
        rx.recv_timeout(self.control_timeout).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => Error::Timeout("HTTP/3 request"),
            mpsc::RecvTimeoutError::Disconnected => Error::Closed("HTTP/3 driver stopped".into()),
        })?
    }

    /// Observe the bound control QUIC connection. Counters restart if the
    /// control connection hands over from a carrier to native UDP.
    pub fn monitor(&self) -> ConnectionMonitor {
        ConnectionMonitor::new(&self.shared, None, &self.shared.monitor)
    }

    /// Returns the active broker control transport for the active device connection.
    pub fn control_transport(&self) -> ControlTransport {
        lock_recover(&self.shared.transport_stats).transport
    }

    /// Returns live measured transport counters proving which path carried control & data.
    pub fn transport_stats(&self) -> TransportStats {
        lock_recover(&self.shared.transport_stats).clone()
    }

    /// Returns the latest verified broker RFC 8489 STUN recovery signal observed while
    /// operating on the TCP/WSS fallback carrier, if any.
    pub fn udp_recovery_signal(&self) -> Option<UdpRecoverySignal> {
        lock_recover(&self.shared.udp_recovery_signal).clone()
    }

    /// Returns the bound local address of this endpoint's native UDP socket.
    pub fn local_udp_addr(&self) -> SocketAddr {
        self.local_addr
    }
    /// Returns the single bound UDP socket address shared by control, caller, and origin flows.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns `true` if this endpoint's live `devices.<base>` control connection negotiated
    /// TLS 1.3 session resumption.
    pub fn control_is_resumed(&self) -> bool {
        self.shared.control_is_resumed.load(Ordering::Acquire)
    }

    /// Whether TLS accepted the first-flight device bind on this connection.
    pub fn control_early_bind_accepted(&self) -> bool {
        self.shared.control_early_bind.load(Ordering::Acquire)
    }

    /// Returns the latest scoped TLS 1.3 [`ControlSessionTicket`] received from `devices.<base>`
    /// on this control connection, or `None` if no `NewSessionTicket` has been received yet.
    pub fn control_session_ticket(&self) -> Option<ControlSessionTicket> {
        lock_recover(&self.shared.control_session_ticket).clone()
    }

    /// Returns the SHA-256 SPKI fingerprint of the `devices.<base>` TLS server certificate
    /// independently authenticated on this endpoint's live control handshake.
    ///
    /// Inbound OAuth gateway sessions must prove possession
    /// of this exact public key; an admission-announced `gateway_spki` is treated strictly as a
    /// cross-check and never as an alternate trusted key.
    pub fn control_server_spki(&self) -> Option<[u8; 32]> {
        *lock_recover(&self.shared.control_server_spki)
    }

    /// Returns the leaf DER X.509 certificate authenticated as the TLS server on this endpoint's
    /// live `devices.<base>` control handshake.
    pub fn control_server_cert_der(&self) -> Option<Vec<u8>> {
        lock_recover(&self.shared.control_server_cert_der).clone()
    }

    /// Returns the broker-validated external origin endpoint most recently observed via
    /// [`Self::serve_service`], or `None` if no service is currently registered.
    ///
    /// After an external NAT rebind transparent to the local UDP socket, call
    /// [`Self::serve_service`] (idempotent) to refresh this endpoint from `devices.<base>`.
    pub fn observed_endpoint(&self) -> Option<SocketAddr> {
        *lock_recover(&self.shared.observed_endpoint)
    }

    /// Only the configured `device_service_id` can be served on this connection.
    /// Registers `service_id` on this origin (`PUT /services/<id>/relay`) and starts receiving
    /// that service's notices on the control stream.
    ///
    /// Registered services accept both peer E2E native QUIC admissions and OAuth HTTP/3 gateway
    /// sessions (authorized per membership by the broker) with no separate origin opt-in.
    pub fn serve_service(&self, service_id: &str) -> Result<AdmissionRegistration> {
        self.serve_service_with_capabilities(service_id, &[])
    }

    /// Advertise opaque capabilities for this connection. Empty means unrestricted.
    /// Repeating this call replaces the current list.
    pub fn serve_service_with_capabilities(
        &self,
        service_id: &str,
        capabilities: &[&str],
    ) -> Result<AdmissionRegistration> {
        let service_id = normalize_service_id(service_id)?;
        let (tx, rx) = mpsc::sync_channel(1);
        self.shared.enqueue_cmd(DeviceCmd::ServeService {
            service_id,
            capabilities: unique_capabilities(capabilities),
            reply: tx,
        })?;
        self.shared.wake.wake()?;
        rx.recv_timeout(self.control_timeout).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => Error::Timeout("PUT /services/<id>/relay"),
            mpsc::RecvTimeoutError::Disconnected => Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "device endpoint closed during serve_service".into()),
            ),
        })?
    }

    /// Attaches a local service-scoped HTTP/3 request listener for an already-registered
    /// `service_id` on this same [`DeviceEndpoint`] and UDP socket (no extra registration or
    /// network calls).
    ///
    /// Receives all negotiated HTTP/3 traffic for this service. Use the authenticated
    /// request context to distinguish native callers from delegated OAuth users.
    pub fn listen_http3(&self, service_id: &str) -> Result<H3ServiceListener> {
        let service_id = normalize_service_id(service_id)?;
        let shared = self.shared.attach_h3_listener(&service_id)?;
        Ok(H3ServiceListener {
            shared,
            device: self.shared.clone(),
        })
    }

    /// Withdraws `service_id` from this endpoint (`DELETE /services/<id>/relay`).
    pub fn unserve_service(&self, service_id: &str) -> Result<()> {
        let service_id = normalize_service_id(service_id)?;
        let (tx, rx) = mpsc::sync_channel(1);
        self.shared.enqueue_cmd(DeviceCmd::UnserveService {
            service_id,
            reply: tx,
        })?;
        self.shared.wake.wake()?;
        rx.recv_timeout(self.control_timeout).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => Error::Timeout("DELETE /services/<id>/relay"),
            mpsc::RecvTimeoutError::Disconnected => Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "device endpoint closed during unserve_service".into()),
            ),
        })?
    }

    /// Begin a route request. Read waiting updates or drop the handle to cancel.
    pub fn request_admission(&self, service_id: &str) -> Result<AdmissionRequest> {
        self.request_admission_with_capabilities(service_id, &[])
    }

    /// Require every listed capability on the same origin. The request remains
    /// cancellable while offline. See [`Error::CapabilitiesUnavailable`].
    pub fn request_admission_with_capabilities(
        &self,
        service_id: &str,
        required: &[&str],
    ) -> Result<AdmissionRequest> {
        self.start_admission(service_id, None, unique_capabilities(required))
    }

    /// Redeems a single-use certificate ticket on this bound connection.
    /// Use the same principal that obtained the ticket from the management API.
    pub fn attach_admission(&self, service_id: &str, ticket: &str) -> Result<Admission> {
        self.request_attached_admission(service_id, ticket)?.wait()
    }

    /// Like request_admission, using a single-use attach ticket.
    pub fn request_attached_admission(
        &self,
        service_id: &str,
        ticket: &str,
    ) -> Result<AdmissionRequest> {
        self.request_attached_admission_with_capabilities(service_id, ticket, &[])
    }

    /// Request a capability-constrained route using a single-use ticket.
    pub fn request_attached_admission_with_capabilities(
        &self,
        service_id: &str,
        ticket: &str,
        required: &[&str],
    ) -> Result<AdmissionRequest> {
        self.start_admission(service_id, Some(ticket), unique_capabilities(required))
    }

    fn start_admission(
        &self,
        service_id: &str,
        ticket: Option<&str>,
        required: Vec<String>,
    ) -> Result<AdmissionRequest> {
        let service_id = normalize_service_id(service_id)?;
        let body = match (ticket, required.is_empty()) {
            (None, true) => None,
            (None, false) => Some(serde_json::json!({"required_capabilities": required})),
            (Some(ticket), true) => Some(serde_json::json!({"attach_ticket": ticket})),
            (Some(ticket), false) => Some(serde_json::json!({
                "attach_ticket": ticket, "required_capabilities": required
            })),
        }
        .map(|params| params.to_string().into_bytes());
        let (request, reply) = AdmissionRequest::new(self.shared.wake.clone());
        self.shared.enqueue_cmd(DeviceCmd::Admit {
            service_id,
            required,
            body,
            reply,
        })?;
        self.shared.wake.wake()?;
        Ok(request)
    }

    /// Cancels an admission owned by this origin (`DELETE /relay/admissions/<id>`), dropping any
    /// held attempts and closing active sessions for it.
    pub fn cancel_admission(&self, admission_id: &str) -> Result<()> {
        let admission_id = normalize_admission_id(admission_id)?;
        let (tx, rx) = mpsc::sync_channel(1);
        self.shared.enqueue_cmd(DeviceCmd::CancelAdmission {
            admission_id,
            reply: tx,
        })?;
        self.shared.wake.wake()?;
        rx.recv_timeout(self.control_timeout).map_err(|e| match e {
            mpsc::RecvTimeoutError::Timeout => Error::Timeout("DELETE /relay/admissions/<id>"),
            mpsc::RecvTimeoutError::Disconnected => Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "device endpoint closed during cancel_admission".into()),
            ),
        })?
    }

    /// Dials a previously issued [`Admission`] over this endpoint's shared UDP socket using
    /// direct-first with fresh relayed fallback.
    ///
    /// May be called multiple times concurrently on the same `Admission` and again after earlier
    /// sessions close while the device routes remain live.
    pub fn dial(&self, admission: &Admission, alpn: &[u8]) -> Result<AdmissionSession> {
        self.dial_with_options(admission, alpn, DialOptions::default())
    }

    /// Dials a previously issued [`Admission`] with explicit [`DialOptions`].
    pub fn dial_with_options(
        &self,
        admission: &Admission,
        alpn: &[u8],
        options: DialOptions,
    ) -> Result<AdmissionSession> {
        self.dial_plan(admission, alpn, options.into())
    }

    fn dial_plan(
        &self,
        admission: &Admission,
        alpn: &[u8],
        options: DialPlan,
    ) -> Result<AdmissionSession> {
        if alpn.is_empty() {
            return Err(Error::InvalidConfig(
                "dial requires a non-empty ALPN protocol".into(),
            ));
        }
        if options.strategy == DialStrategy::DirectOnly && admission.direct_endpoint.is_none() {
            return Err(Error::InvalidConfig(
                "DialStrategy::DirectOnly requested but admission has no direct_endpoint".into(),
            ));
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.shared.enqueue_cmd(DeviceCmd::Dial {
            admission: Box::new(admission.clone()),
            alpn: alpn.to_vec(),
            options,
            reply: tx,
        })?;
        self.shared.wake.wake()?;
        rx.recv().map_err(|_| {
            Error::Closed(
                self.close_reason()
                    .unwrap_or_else(|| "device endpoint closed during dial".into()),
            )
        })?
    }

    /// Convenience helper combining [`DeviceEndpoint::request_admission`] and [`DeviceEndpoint::dial`].
    pub fn admit_and_dial(
        &self,
        service_id: &str,
        alpn: &[u8],
    ) -> Result<(Admission, AdmissionSession)> {
        self.admit_and_dial_with_capabilities(service_id, alpn, &[])
    }

    /// Wait for an origin matching all requirements and dial its admitted routes.
    pub fn admit_and_dial_with_capabilities(
        &self,
        service_id: &str,
        alpn: &[u8],
        required: &[&str],
    ) -> Result<(Admission, AdmissionSession)> {
        let admission = self
            .request_admission_with_capabilities(service_id, required)?
            .wait()?;
        let session = self.dial(&admission, alpn)?;
        Ok((admission, session))
    }

    /// Allow raw peer sessions with readable 0-RTT data to reach accept_session
    /// before TLS Finished. Set before serving.
    /// The certificate and identity come from the ticket and fresh admission.
    /// The sender has not yet proved liveness. Early work must tolerate replay
    /// and failed confirmation. HTTP/3 continues to require confirmation.
    pub fn set_early_session_delivery(&self, enabled: bool) {
        self.shared.deliver_early.store(enabled, Ordering::Release);
    }

    /// Waits for the next inbound origin session. By default sessions are confirmed.
    /// See [`Self::set_early_session_delivery`] for replayable 0-RTT streams.
    ///
    /// Returns `Ok(None)` when the endpoint has closed.
    pub fn accept_session(&self) -> Result<Option<AdmissionSession>> {
        let mut queue = lock_recover(&self.shared.incoming_sessions);
        loop {
            if let Some(queued) = queue.pop_front() {
                return Ok(Some(AdmissionSession {
                    owned_endpoint: None,
                    id: SessionHandleId::Origin(queued.id),
                    info: queued.info,
                    device: self.shared.clone(),
                    shared: queued.shared,
                }));
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            queue = wait_recover(&self.shared.sessions_cv, queue);
        }
    }

    /// Waits up to `timeout` for the next inbound origin [`AdmissionSession`].
    pub fn accept_session_timeout(&self, timeout: Duration) -> Result<Option<AdmissionSession>> {
        let deadline = Instant::now() + timeout;
        let mut queue = lock_recover(&self.shared.incoming_sessions);
        loop {
            if let Some(queued) = queue.pop_front() {
                return Ok(Some(AdmissionSession {
                    owned_endpoint: None,
                    id: SessionHandleId::Origin(queued.id),
                    info: queued.info,
                    device: self.shared.clone(),
                    shared: queued.shared,
                }));
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout("origin admission session"));
            }
            let (guard, _) = self
                .shared
                .sessions_cv
                .wait_timeout(queue, remaining)
                .unwrap_or_else(|p| p.into_inner());
            queue = guard;
        }
    }

    /// Waits up to `timeout` for the next authenticated control notice delivered on
    /// the control stream (the open bind response). Known types are typed and carry unrecognised fields in
    /// `extra`; a type newer than this SDK arrives as [`AdmissionNotice::Unknown`] with its
    /// whole JSON object, so match with a wildcard arm.
    pub fn accept_notice_timeout(&self, timeout: Duration) -> Result<Option<AdmissionNotice>> {
        let deadline = Instant::now() + timeout;
        let mut queue = lock_recover(&self.shared.incoming_notices);
        loop {
            if let Some(notice) = queue.pop_front() {
                return Ok(Some(notice));
            }
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout("origin admission notice"));
            }
            let (guard, _) = self
                .shared
                .notices_cv
                .wait_timeout(queue, remaining)
                .unwrap_or_else(|p| p.into_inner());
            queue = guard;
        }
    }

    /// Returns `true` if this device endpoint has closed.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Returns the close reason if this endpoint has closed.
    pub fn close_reason(&self) -> Option<String> {
        lock_recover(&self.shared.close_reason).clone()
    }

    /// Cleanly closes all active caller and origin sessions, reports terminal lifecycle events,
    /// closes the `devices.<base>` HTTP/3 control connection, and stops the background driver.
    pub fn close(&self) -> Result<()> {
        self.shared.close_requested.store(true, Ordering::Release);
        let _ = self.shared.wake.wake();
        if let Some(handle) = lock_recover(&self.thread).take() {
            let _ = handle.join();
        }
        Ok(())
    }
}

impl Drop for DeviceEndpoint {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

// ============================================================================
// Single-Socket Multiplexed Device Driver
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
enum ControlPhase {
    OuterHandshake,
    AwaitH3Settings,
    BindingDevice,
    Ready,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteTarget {
    Outer,
    ShadowOuter,
    Outbound(u64),
    Origin(u64),
}

struct ShadowUdpControl {
    bind_request: Option<u64>,
    bind_body: Vec<u8>,
    binding: Option<u32>,
    outer: quiche::Connection,
    h3: Option<h3::Connection>,
    scid: Vec<u8>,
    server_spki: Option<[u8; 32]>,
    server_cert_der: Option<Vec<u8>>,
    deadline: Instant,
}

impl ShadowUdpControl {
    fn poll_binding(&mut self, host: &str, service: &str) -> Result<()> {
        let Some(h3) = self.h3.as_mut() else {
            return Ok(());
        };
        loop {
            match h3.poll(&mut self.outer) {
                Ok((id, h3::Event::Headers { list, .. })) if self.bind_request == Some(id) => {
                    if !list
                        .iter()
                        .any(|h| h.name() == b":status" && h.value() == b"200")
                    {
                        return Err(Error::Protocol(
                            "device registration rejected on new path".into(),
                        ));
                    }
                }
                Ok((id, h3::Event::Data)) if self.bind_request == Some(id) => {
                    let mut buf = [0; 1024];
                    loop {
                        match h3.recv_body(&mut self.outer, id, &mut buf) {
                            Ok(n) if self.bind_body.len() + n <= MAX_CONTROL_BODY => self
                                .bind_body
                                .extend_from_slice(buf.get(..n).ok_or_else(|| {
                                    Error::Protocol("oversized binding chunk".into())
                                })?),
                            Err(h3::Error::Done) => break,
                            _ => {
                                return Err(Error::Protocol(
                                    "invalid device registration response".into(),
                                ));
                            }
                        }
                    }
                    // The response stays open as the control stream. Its first event is the
                    // binding; anything after it is kept for the driver that adopts this path.
                    if self.binding.is_none() {
                        if let Some(end) = find_event_end(&self.bind_body) {
                            let first: Vec<u8> = self.bind_body.drain(..end).collect();
                            let (name, data) = parse_sse_event(&first);
                            if name != "bound" {
                                return Err(Error::Protocol(
                                    "control stream did not begin with the binding".into(),
                                ));
                            }
                            self.binding =
                                Some(wire::validate_device_binding(data.as_bytes(), service)?);
                        }
                    }
                }
                Ok((id, h3::Event::Finished)) if self.bind_request == Some(id) => {
                    return Err(Error::Closed("control stream ended on new path".into()));
                }
                Ok((_, h3::Event::Reset(_) | h3::Event::GoAway)) => {
                    return Err(Error::Closed("device registration interrupted".into()));
                }
                Ok(_) => {}
                Err(h3::Error::Done) => break,
                Err(e) => return Err(Error::Http3(e.to_string())),
            }
        }
        if self.bind_request.is_none() && h3.peer_settings_raw().is_some() {
            let path = format!("/relay/device/{service}");
            let headers = [
                h3::Header::new(b":method", b"PUT"),
                h3::Header::new(b":scheme", b"https"),
                h3::Header::new(b":authority", host.as_bytes()),
                h3::Header::new(b":path", path.as_bytes()),
                h3::Header::new(INVITE_REDEEMED_HEADER.0, INVITE_REDEEMED_HEADER.1),
            ];
            self.bind_request = Some(
                h3.send_request(&mut self.outer, &headers, true)
                    .map_err(|e| Error::Http3(e.to_string()))?,
            );
        }
        Ok(())
    }
}

enum ControlRequestKind {
    Request {
        reply: HttpReply,
        headers: http::HeaderMap,
        deadline: Instant,
    },
    BindDevice,
    ServeService {
        service_id: String,
        capabilities: Vec<String>,
        reply: mpsc::SyncSender<Result<AdmissionRegistration>>,
    },
    UnserveService {
        service_id: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    Admit {
        service_id: String,
        required: Vec<String>,
        reply: AdmissionReply,
        ndjson: bool,
    },
    CancelAdmission {
        admission_id: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    LookupAdmission(String),
    HandshakeStarted {
        held_key: HeldKey,
        admission_id: String,
        connection_ref: String,
        path: AdmissionPath,
    },
    HandshakeEstablished {
        origin_session_id: u64,
    },
    ShutdownUnserve {
        service_id: String,
    },
    HandshakeTerminal,
    DiscoveryReport,
}

struct ControlRequest {
    kind: ControlRequestKind,
    pending_body: VecDeque<u8>,
    body_fin_sent: bool,
    status: Option<u16>,
    error_code: Option<String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum HeldKey {
    Direct {
        client_addr: SocketAddr,
        initial_dcid: Vec<u8>,
    },
}

struct HeldAttempt {
    path: AdmissionPath,
    client_addr: SocketAddr,
    initial_dcid: Vec<u8>,
    initial_scid: Vec<u8>,
    created_at: Instant,
    frames: Vec<Vec<u8>>,
    probe: Option<AdmissionProbe>,
    extracted_admission_id: Option<String>,
    extracted_sni: Option<String>,
    connection_ref: String,
    started_sent: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OriginConnState {
    Handshaking,
    AwaitingEstablishedAck,
    Established,
}

struct TrackedStream {
    inner: Arc<StreamInner>,
}

struct OriginAdmissionConn {
    conn: quiche::Connection,
    h3: Option<h3::Connection>,
    auth: AttemptAuthorization,
    initial_dcid: Vec<u8>,
    local_scids: Vec<Vec<u8>>,
    spare_cids: VecDeque<SuppliedCid>,
    peer_key_rejected: Arc<AtomicBool>,
    /// What this endpoint's handshake verifier decided, once it has refused the peer.
    local_verdict: Arc<OnceLock<HandshakeVerdict>>,
    verified_peer_cert_der: Option<Vec<u8>>,
    state: OriginConnState,
    handshake_deadline: Instant,
    terminal_reported: bool,
    last_direct_quic_recv: Option<Instant>,
    last_relay_quic_recv: Option<Instant>,
    session_shared: Arc<AdmissionSessionShared>,
    next_server_stream_id: u64,
    streams: HashMap<u64, TrackedStream>,
    h3_streams: HashMap<u64, Arc<H3OriginStreamInner>>,
    dispatched_to_service_listener: bool,
    pending_offer_info: Option<AdmissionSessionInfo>,
}

struct PreDialDiscovery {
    hint_target: SocketAddr,
    probes_sent: u8,
    next_probe_at: Instant,
    discovery_deadline: Instant,
    total_direct_deadline: Instant,
    sent_nonces: HashMap<[u8; DISCOVERY_NONCE_LEN], SocketAddr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundState {
    Discovering,
    Handshaking,
    Established,
}

struct PendingMigration {
    target: SocketAddr,
    deadline: Instant,
    reply: mpsc::SyncSender<Result<()>>,
}

struct PathProbe {
    target: SocketAddr,
    recv_before: u64,
    deadline: Instant,
}

/// Tailscale `addrForSendLocked`-adapted per-session send-path health controller for automatic
/// `DialStrategy::DirectFirstThenRelay` QUIC sessions.
///
/// Adaptation for RFC 9000 QUIC safety: rather than duplicating path-bound `quiche` UDP packets
/// across both paths, application data rides the validated direct path alone when trusted
/// (Case 1) and rides the validated actual UDP relay flow immediately when no direct candidate is
/// known (Case 2) or while a direct candidate is stale/untrusted (Case 3), running bounded
/// `TKD1` discovery + native `quiche::probe_path` (`PATH_CHALLENGE`/`PATH_RESPONSE`) concurrently
/// until `quiche` validates the candidate before migrating.
struct PathHealth {
    auto_enabled: bool,
    best_direct: Option<SocketAddr>,
    trust_best_direct_until: Option<Instant>,
    last_direct_quic_recv: Option<Instant>,
    last_relay_quic_recv: Option<Instant>,
    last_app_activity: Instant,
    direct_liveness_probe: Option<PathProbe>,
    consecutive_direct_misses: u8,
    relay_probe: Option<PathProbe>,
    direct_upgrade_probe: Option<PathProbe>,
    pending_relay_fallback: bool,
    failed_candidates: HashMap<SocketAddr, Instant>,
    upgrade_backoff_level: u8,
    upgrade_cooldown_until: Instant,
    next_relay_check_at: Instant,
    next_direct_check_at: Instant,
    bg_discovery_sent: u8,
    next_bg_discovery_at: Option<Instant>,
}

impl PathHealth {
    fn new(now: Instant, strategy: DialStrategy) -> Self {
        Self {
            auto_enabled: strategy == DialStrategy::DirectFirstThenRelay,
            best_direct: None,
            trust_best_direct_until: None,
            last_direct_quic_recv: None,
            last_relay_quic_recv: None,
            last_app_activity: now,
            direct_liveness_probe: None,
            consecutive_direct_misses: 0,
            relay_probe: None,
            direct_upgrade_probe: None,
            pending_relay_fallback: false,
            failed_candidates: HashMap::new(),
            upgrade_backoff_level: 0,
            upgrade_cooldown_until: now,
            next_relay_check_at: now + Duration::from_millis(300),
            next_direct_check_at: now + DIRECT_LIVENESS_PROBE_INTERVAL,
            bg_discovery_sent: 0,
            next_bg_discovery_at: None,
        }
    }
}

struct HeldDiscoveryPing {
    from: SocketAddr,
    packet: DiscoveryPacket,
    received_at: Instant,
}

struct SentDiscoveryPing {
    target: SocketAddr,
    sent_at: Instant,
    outbound_id: Option<u64>,
}

struct OriginAdmissionDiscovery {
    service_id: String,
    expires_at: Option<u64>,
    secret: DiscoverySecret,
    proactive_targets: Vec<SocketAddr>,
    proactive_sent: u8,
    next_proactive_at: Option<Instant>,
    peer_reached: bool,
    sent_pings: HashMap<[u8; DISCOVERY_NONCE_LEN], SentDiscoveryPing>,
    seen_caller_nonces: HashSet<[u8; DISCOVERY_NONCE_LEN]>,
    control_reports_sent: u8,
    last_control_report_at: Option<Instant>,
    last_reported_source: Option<SocketAddr>,
}

struct CallerAdmissionDiscovery {
    expires_at: Option<u64>,
    secret: DiscoverySecret,
    relay_endpoint: SocketAddr,
    direct_eligible: bool,
    sent_pings: HashMap<[u8; DISCOVERY_NONCE_LEN], SentDiscoveryPing>,
    seen_origin_nonces: HashSet<[u8; DISCOVERY_NONCE_LEN]>,
    control_reports_sent: u8,
    last_control_report_at: Option<Instant>,
    last_reported_source: Option<SocketAddr>,
}

struct OutboundAdmissionConn {
    admission: Admission,
    alpn: Vec<u8>,
    options: DialPlan,
    path: AdmissionPath,
    target_addr: SocketAddr,
    local_scids: Vec<Vec<u8>>,
    initial_dcid: Vec<u8>,
    conn: Option<quiche::Connection>,
    predial: Option<PreDialDiscovery>,
    confirmed_1rtt: bool,
    fallback_to_relay: bool,
    /// What this endpoint's handshake verifier decided, once it has refused the peer.
    local_verdict: Arc<OnceLock<HandshakeVerdict>>,
    attempt_deadline: Instant,
    state: OutboundState,
    reply: Option<mpsc::SyncSender<Result<AdmissionSession>>>,
    pending_migration: Option<PendingMigration>,
    path_health: PathHealth,
    session_shared: Arc<AdmissionSessionShared>,
    next_client_stream_id: u64,
    streams: HashMap<u64, TrackedStream>,
}

struct DeviceDriver {
    config: DeviceConfig,
    relay_domain: String,
    poll: Poll,
    socket: UdpLane,
    local_addr: SocketAddr,
    shared: Arc<DeviceShared>,

    carrier_config: CarrierConfig,
    fallback_choices: VecDeque<ControlTransport>,
    carrier: Option<Carrier>,
    udp_fallback_deadline: Option<Instant>,
    udp_packets_sent: u64,
    udp_packets_received: u64,
    stun_prober: Option<BrokerStunProber>,
    pending_meaningful_tx_probe: bool,
    udp_handover: Option<ShadowUdpControl>,
    shadow_handover_cooldown_until: Option<Instant>,
    native_udp_handovers_completed: u64,
    outer_session_ticket: Option<ControlSessionTicket>,
    outer_scid: Vec<u8>,

    outer: quiche::Connection,
    outer_client_spki: [u8; 32],
    offered_ticket_server_spki: Option<[u8; 32]>,
    local_device_id: Option<u32>,
    outer_server_spki: Option<[u8; 32]>,
    h3: Option<h3::Connection>,
    phase: ControlPhase,
    outer_deadline: Instant,
    next_keepalive: Instant,

    registered_services: HashSet<String>,
    control_requests: HashMap<u64, ControlRequest>,
    /// The bind request's stream. Its response never finishes: the first event is the
    /// binding and every later one is a control notice.
    control_stream_sid: Option<u64>,

    known_admissions: HashMap<String, AdmittedNotice>,
    cancelled_admissions: HashMap<String, Instant>,
    origin_discovery: HashMap<String, OriginAdmissionDiscovery>,
    caller_discovery: HashMap<String, CallerAdmissionDiscovery>,
    held_discovery_pings: VecDeque<HeldDiscoveryPing>,

    held_attempts: HashMap<HeldKey, HeldAttempt>,
    next_session_id: u64,

    /// Short-header + long-header local CID demux table across outer control, outbound callers,
    /// and direct origin servers sharing this single UDP socket.
    cid_routes: HashMap<Vec<u8>, RouteTarget>,
    /// Distinct CID byte lengths currently present in `cid_routes` (typically 16 and 17).
    cid_lens: Vec<usize>,
    /// Direct origin initial-DCID lookup for client Initial retransmissions prior to SCID switch.
    direct_origin_by_initial: HashMap<(SocketAddr, Vec<u8>), u64>,
    origin_sessions: HashMap<u64, OriginAdmissionConn>,
    outbound_sessions: HashMap<u64, OutboundAdmissionConn>,
    pending_udp: VecDeque<(SocketAddr, Vec<u8>)>,
}

impl DeviceDriver {
    #[allow(clippy::too_many_arguments)]
    fn new(
        config: DeviceConfig,
        relay_domain: String,
        carrier_config: Option<CarrierConfig>,
        transport_preference: TransportPreference,
        session_ticket: Option<ControlSessionTicket>,
        poll: Poll,
        shared: Arc<DeviceShared>,
    ) -> Result<Self> {
        let idle_ms = config.timeouts.idle_timeout.as_millis() as u64;
        let outer_client_spki = config.device_identity.spki_sha256()?;
        let mut outer_config = build_client_quic_config(
            &config.broker_trust,
            Some(&config.device_identity),
            &[HTTP3_ALPN],
            idle_ms,
            4,
            128,
            32,
        )?;

        if session_ticket
            .as_ref()
            .is_some_and(|ticket| ticket.early_bind)
            && !config.device_service_id.is_empty()
        {
            outer_config.enable_early_data();
        }
        let socket = UdpLane::open(
            outer_client_spki,
            config.broker_addr,
            Some(shared.wake.clone()),
            !config.device_service_id.is_empty(),
        )?;
        let local_addr = socket.local_addr()?;

        let fallback_cfg = carrier_config.unwrap_or_default();
        let carrier = if let Some(transport) = transport_preference.pinned_carrier() {
            Some(Carrier::open(
                &config,
                &fallback_cfg,
                transport,
                shared.wake.clone(),
            )?)
        } else {
            None
        };

        let outer_scid = control_scid()?;
        let mut outer = quiche::connect(
            Some(&config.broker_server_name),
            &quiche::ConnectionId::from_ref(&outer_scid),
            local_addr,
            config.broker_addr,
            &mut outer_config,
        )
        .map_err(|e| Error::Quic(format!("failed to create device outer QUIC client: {e}")))?;

        let mut offered_ticket_server_spki = None;
        if let Some(ref ticket) = session_ticket {
            if ticket.matches_scope(&config.broker_server_name, &outer_client_spki)
                && outer.set_session(&ticket.session_bytes).is_ok()
            {
                offered_ticket_server_spki = Some(ticket.server_spki);
            }
        }

        let now = Instant::now();
        let outer_deadline = now + config.timeouts.outer_handshake;
        let next_keepalive = now + config.timeouts.keepalive_interval;
        let udp_fallback_deadline = (transport_preference == TransportPreference::Auto).then_some(
            now + fallback_cfg
                .udp_fallback_timeout
                .min(config.timeouts.outer_handshake),
        );
        if let Some(ref carrier) = carrier {
            shared.set_transport_stats(carrier.stats_snapshot());
        }
        let stun_prober = fallback_cfg
            .enable_udp_recovery_probe
            .unwrap_or(transport_preference == TransportPreference::Auto)
            .then(|| BrokerStunProber::new(fallback_cfg.stun_probe_min_interval));

        let mut driver = Self {
            config,
            relay_domain,
            poll,
            socket,
            local_addr,
            shared,
            carrier_config: fallback_cfg,
            fallback_choices: if transport_preference == TransportPreference::Auto {
                crate::carrier::FALLBACKS.into()
            } else {
                VecDeque::new()
            },
            carrier,
            udp_fallback_deadline,
            udp_packets_sent: 0,
            udp_packets_received: 0,
            stun_prober,
            pending_meaningful_tx_probe: false,
            udp_handover: None,
            shadow_handover_cooldown_until: None,
            native_udp_handovers_completed: 0,
            outer_session_ticket: session_ticket,
            outer_scid: outer_scid.to_vec(),
            outer,
            outer_client_spki,
            offered_ticket_server_spki,
            local_device_id: None,
            outer_server_spki: None,
            h3: None,
            phase: ControlPhase::OuterHandshake,
            outer_deadline,
            next_keepalive,
            registered_services: HashSet::new(),
            control_requests: HashMap::new(),
            control_stream_sid: None,
            known_admissions: HashMap::new(),
            cancelled_admissions: HashMap::new(),
            origin_discovery: HashMap::new(),
            caller_discovery: HashMap::new(),
            held_discovery_pings: VecDeque::new(),
            held_attempts: HashMap::new(),
            next_session_id: 1,
            cid_routes: HashMap::new(),
            cid_lens: Vec::new(),
            direct_origin_by_initial: HashMap::new(),
            origin_sessions: HashMap::new(),
            outbound_sessions: HashMap::new(),
            pending_udp: VecDeque::new(),
        };
        driver.register_cid_route(outer_scid.to_vec(), RouteTarget::Outer);
        Ok(driver)
    }

    fn alloc_session_id(&mut self) -> u64 {
        let id = self.next_session_id;
        self.next_session_id = self.next_session_id.saturating_add(1);
        id
    }

    fn register_cid_route(&mut self, cid: Vec<u8>, target: RouteTarget) {
        let len = cid.len();
        if matches!(target, RouteTarget::Outer | RouteTarget::ShadowOuter) {
            self.socket.register(&cid);
        }
        self.cid_routes.insert(cid, target);
        if !self.cid_lens.contains(&len) {
            self.cid_lens.push(len);
        }
    }

    fn unregister_cid_route(&mut self, cid: &[u8]) {
        if matches!(
            self.cid_routes.remove(cid),
            Some(RouteTarget::Outer | RouteTarget::ShadowOuter)
        ) {
            self.socket.unregister(cid);
        }
    }

    fn lookup_cid_route(&self, datagram: &[u8]) -> Option<RouteTarget> {
        let first = *datagram.first()?;
        if (first & 0x80) != 0 {
            let hdr = wire::parse_quic_header(datagram, 0).ok()?;
            self.cid_routes.get(&hdr.dcid).copied()
        } else {
            for &len in &self.cid_lens {
                if let Some(dcid) = datagram.get(1..1 + len) {
                    if let Some(&target) = self.cid_routes.get(dcid) {
                        return Some(target);
                    }
                }
            }
            None
        }
    }

    fn run(&mut self, ready_tx: mpsc::SyncSender<Result<SocketAddr>>) {
        let mut ready_tx = Some(ready_tx);
        let outcome = loop {
            let outcome = self.event_loop(&mut ready_tx);
            if ready_tx.is_none()
                || self.phase != ControlPhase::OuterHandshake
                || self.fallback_choices.is_empty()
                || !matches!(
                    outcome,
                    Err(Error::Timeout(_)
                        | Error::Closed(_)
                        | Error::Io(_)
                        | Error::Http3(_)
                        | Error::Quic(_)
                        | Error::Protocol(_))
                )
            {
                break outcome;
            }
            if let Err(e) = self.switch_to_carrier_fallback() {
                break Err(e);
            }
        };
        let reason = match &outcome {
            Ok(()) => "device endpoint closed cleanly".to_owned(),
            Err(e) => e.to_string(),
        };

        self.shared.close_cmds(&reason);
        self.fail_pending_requests(&reason);
        self.graceful_shutdown(&reason);
        self.shared.monitor.finish(&mut self.outer);
        self.shared.mark_closed(reason);

        if let Some(tx) = ready_tx.take() {
            let err = match outcome {
                Ok(()) => Error::Closed("device endpoint closed before control ready".into()),
                Err(e) => e,
            };
            let _ = tx.send(Err(err));
        }
    }

    // Only peer data is driven here. Never poll, send or accept control QUIC.
    fn member_loop(&mut self) -> Result<()> {
        let mut events = Events::with_capacity(8);
        while !self.shared.close_requested.load(Ordering::Acquire) {
            self.process_commands();
            for _ in 0..256 {
                let Some(carrier) = &self.carrier else {
                    return Err(Error::Closed("missing carrier".into()));
                };
                let Some((CarrierLane::Data, mut bytes)) = carrier.next_received()? else {
                    break;
                };
                if let Some(RouteTarget::Outbound(id)) = self.lookup_cid_route(&bytes) {
                    self.receive_outbound_datagram(id, self.config.broker_addr, &mut bytes);
                }
            }
            let now = Instant::now();
            self.handle_timeouts(now)?;
            self.pump_outbound_sessions(now);
            self.drain_outbound(&mut [0; 1500])?;
            self.sync_transport_stats();
            self.next_keepalive = now + Duration::from_secs(1);
            let wait = self
                .next_deadline()
                .saturating_duration_since(Instant::now());
            self.poll.poll(&mut events, Some(wait))?;
        }
        Ok(())
    }

    fn event_loop(
        &mut self,
        ready_tx: &mut Option<mpsc::SyncSender<Result<SocketAddr>>>,
    ) -> Result<()> {
        let mut events = Events::with_capacity(32);
        let mut recv_buf = [0u8; 65536];

        loop {
            if self.shared.close_requested.load(Ordering::Acquire) {
                return Ok(());
            }

            let now = Instant::now();
            self.handle_timeouts(now)?;
            self.advance_control_phase(now, ready_tx)?;
            let binding_replacement = self
                .udp_handover
                .as_ref()
                .is_some_and(|s| s.bind_request.is_some());
            if !(binding_replacement && (self.outer.is_draining() || self.outer.is_closed())) {
                self.poll_h3()?;
            }
            self.advance_control_phase(Instant::now(), ready_tx)?;

            if self.phase == ControlPhase::Ready {
                self.shared.monitor.collect_events(&mut self.outer);
                self.capture_control_session_ticket();
                if self.udp_handover.as_ref().is_none_or(|s| s.h3.is_none()) {
                    self.process_commands();
                }
                self.pump_discovery(Instant::now());
                self.flush_control_bodies()?;
                self.pump_outbound_sessions(Instant::now());
                self.pump_origin_sessions(Instant::now());
                self.flush_control_bodies()?;
                self.pump_shadow_udp_handover(Instant::now());
                // An adopted path may already hold notices behind its binding.
                self.drain_control_stream()?;

                if Instant::now() >= self.next_keepalive {
                    let _ = self.outer.send_ack_eliciting();
                    self.next_keepalive = Instant::now() + self.config.timeouts.keepalive_interval;
                }
            }

            if (self.outer.is_closed() || self.outer.is_draining())
                && self
                    .udp_handover
                    .as_ref()
                    .is_none_or(|s| s.bind_request.is_none())
            {
                return Err(classify_quic_close(
                    "device outer broker connection",
                    &self.outer,
                ));
            }

            let budget_full = self.drain_egress()?;
            self.flush_udp()?;
            self.pump_carrier()?;
            self.sync_transport_stats();

            if budget_full && self.pending_udp.is_empty() {
                let _ = self.shared.wake.wake();
            }

            let wait = self
                .next_deadline()
                .saturating_duration_since(Instant::now());
            match self.poll.poll(&mut events, Some(wait)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::Io(e)),
            }

            self.pump_carrier()?;

            if self.carrier.is_none() {
                for received in 0..256 {
                    match self.socket.recv_from(&mut recv_buf) {
                        Ok((n, from)) => {
                            self.udp_packets_received = self.udp_packets_received.saturating_add(1);
                            if let Some(datagram) = recv_buf.get_mut(..n) {
                                self.receive_datagram(from, datagram);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(Error::Io(e)),
                    }
                    if self.shared.close_requested.load(Ordering::Acquire) {
                        break;
                    }
                    if received == 255 {
                        let _ = self.shared.wake.wake();
                    }
                }
            } else if self.stun_prober.is_some() || self.udp_handover.is_some() {
                // While on TCP/WSS fallback, read the native UDP socket ONLY for broker RFC 8489
                // STUN replies and active shadow native UDP QUIC control handovers. Never feed
                // peer TKD1 discovery or regular QUIC sessions from this path.
                for received in 0..256 {
                    match self.socket.recv_from(&mut recv_buf) {
                        Ok((n, from)) => {
                            self.udp_packets_received = self.udp_packets_received.saturating_add(1);
                            if let Some(datagram) = recv_buf.get_mut(..n) {
                                self.receive_fallback_udp_datagram(from, datagram);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(Error::Io(e)),
                    }
                    if self.shared.close_requested.load(Ordering::Acquire) {
                        break;
                    }
                    if received == 255 {
                        let _ = self.shared.wake.wake();
                    }
                }
            }
            self.sync_transport_stats();
        }
    }

    fn sync_transport_stats(&self) {
        let mut stats = match &self.carrier {
            Some(d) => d.stats_snapshot(),
            None => TransportStats {
                transport: ControlTransport::Http3,
                ..TransportStats::default()
            },
        };
        stats.udp_packets_sent = self.udp_packets_sent;
        stats.udp_packets_received = self.udp_packets_received;
        if let Some(ref prober) = self.stun_prober {
            stats.stun_probes_sent = prober.probes_sent();
            stats.stun_replies_valid = prober.valid_replies();
            stats.stun_replies_ignored = prober.ignored_replies();
            stats.stun_observed_udp_endpoint =
                prober.latest_signal().map(|sig| sig.observed_endpoint);
            stats.native_udp_recovery_signaled = prober.valid_replies();
        }
        stats.native_udp_handovers_completed = self.native_udp_handovers_completed;
        self.shared.set_transport_stats(stats);
    }

    /// Marks that meaningful application payload/RPC data was queued onto TCP/WSS and
    /// should trigger a rate-limited broker STUN probe once the underlying TCP write succeeds.
    fn mark_meaningful_tcp_tx(&mut self) {
        if self.carrier.is_some() && self.phase == ControlPhase::Ready && self.stun_prober.is_some()
        {
            self.pending_meaningful_tx_probe = true;
        }
    }

    /// Sends a single 20-byte RFC 8489 STUN Binding Request from the native UDP socket to
    /// `broker_addr` if the per-device activity rate limit allows it.
    fn trigger_broker_stun_probe(&mut self, now: Instant) {
        if self.carrier.is_none() || self.phase != ControlPhase::Ready {
            return;
        }
        let Some(ref mut prober) = self.stun_prober else {
            return;
        };
        let Ok(Some(req)) = prober.on_meaningful_activity(now) else {
            return;
        };
        if self.socket.send_to(&req, self.config.broker_addr).is_ok() {
            self.udp_packets_sent = self.udp_packets_sent.saturating_add(1);
        }
    }

    /// Handles a UDP datagram arriving on the native UDP socket while on TCP/WSS fallback.
    /// Accepts ONLY shadow native UDP QUIC control packets (by SCID from `broker_addr`) and
    /// RFC 8489 STUN Binding Success responses from `broker_addr`; strictly separate from TKD1.
    fn receive_fallback_udp_datagram(&mut self, from: SocketAddr, datagram: &mut [u8]) {
        if from == self.config.broker_addr
            && self.lookup_cid_route(datagram) == Some(RouteTarget::ShadowOuter)
        {
            if let Some(ref mut shadow) = self.udp_handover {
                let _ = shadow.outer.recv(
                    datagram,
                    quiche::RecvInfo {
                        from,
                        to: self.local_addr,
                    },
                );
            }
            return;
        }
        let now = Instant::now();
        if let Some(prober) = &mut self.stun_prober {
            if prober
                .on_udp_packet(from, self.config.broker_addr, datagram, now)
                .is_some()
            {
                let signal = prober.latest_signal().cloned();
                // Readers seeing the new signal must see its validated-packet counters too.
                self.sync_transport_stats();
                self.shared.set_udp_recovery_signal(signal);
                self.maybe_start_shadow_udp_handover(now);
            }
        }
    }

    /// Control handover from TCP/WSS back to native UDP QUIC is safe only when no broker-side
    /// service registrations (`h3relay/<service>/<ctl_id>`) or active sessions bound to the
    /// existing TCP control connection process would be cancelled when the TCP carrier closes.
    fn can_safely_handover_control_to_udp(&self) -> bool {
        self.registered_services.is_empty()
            && self.origin_sessions.is_empty()
            && self.outbound_sessions.is_empty()
    }

    fn maybe_start_shadow_udp_handover(&mut self, now: Instant) {
        if self.carrier.is_none()
            || self.phase != ControlPhase::Ready
            || self.udp_handover.is_some()
            || !self.can_safely_handover_control_to_udp()
            || self
                .shadow_handover_cooldown_until
                .is_some_and(|until| now < until)
        {
            return;
        }
        let Ok(scid_arr) = control_scid() else {
            return;
        };
        let scid = scid_arr.to_vec();
        if self.cid_routes.contains_key(&scid) {
            return;
        }
        let idle_ms = self.config.timeouts.idle_timeout.as_millis() as u64;
        let Ok(mut outer_config) = build_client_quic_config(
            &self.config.broker_trust,
            Some(&self.config.device_identity),
            &[HTTP3_ALPN],
            idle_ms,
            4,
            128,
            32,
        ) else {
            return;
        };
        let Ok(outer) = quiche::connect(
            Some(&self.config.broker_server_name),
            &quiche::ConnectionId::from_ref(&scid),
            self.local_addr,
            self.config.broker_addr,
            &mut outer_config,
        ) else {
            return;
        };
        self.register_cid_route(scid.clone(), RouteTarget::ShadowOuter);
        let deadline = now
            + self
                .config
                .timeouts
                .outer_handshake
                .min(Duration::from_secs(5));
        self.udp_handover = Some(ShadowUdpControl {
            bind_request: None,
            bind_body: Vec::new(),
            binding: None,
            outer,
            h3: None,
            scid,
            server_spki: None,
            server_cert_der: None,
            deadline,
        });
    }

    fn abort_shadow_udp_handover(&mut self, now: Instant) {
        if let Some(mut shadow) = self.udp_handover.take() {
            let _ = shadow.outer.close(true, 0, b"handover_aborted");
            self.unregister_cid_route(&shadow.scid);
            self.shadow_handover_cooldown_until = Some(now + Duration::from_secs(2));
        }
    }

    fn pump_shadow_udp_handover(&mut self, now: Instant) {
        if self.carrier.is_none() {
            self.abort_shadow_udp_handover(now);
            return;
        }
        let Some(mut shadow) = self.udp_handover.take() else {
            return;
        };
        if shadow.outer.timeout_instant().is_some_and(|t| t <= now) {
            shadow.outer.on_timeout();
        }
        if shadow.outer.is_closed()
            || shadow.outer.is_draining()
            || now >= shadow.deadline
            || !self.can_safely_handover_control_to_udp()
        {
            let _ = shadow.outer.close(true, 0, b"handover_timeout");
            self.unregister_cid_route(&shadow.scid);
            self.shadow_handover_cooldown_until = Some(now + Duration::from_secs(2));
            return;
        }
        if shadow.outer.is_established() && shadow.h3.is_none() {
            if shadow.outer.application_proto() != HTTP3_ALPN {
                self.unregister_cid_route(&shadow.scid);
                self.shadow_handover_cooldown_until = Some(now + Duration::from_secs(2));
                return;
            }
            let Some(cert_der) = shadow.outer.peer_cert().map(|c| c.to_vec()) else {
                self.unregister_cid_route(&shadow.scid);
                self.shadow_handover_cooldown_until = Some(now + Duration::from_secs(2));
                return;
            };
            let Ok(spki) = spki_sha256(&cert_der) else {
                self.unregister_cid_route(&shadow.scid);
                self.shadow_handover_cooldown_until = Some(now + Duration::from_secs(2));
                return;
            };
            let Ok(h3_cfg) = h3::Config::new() else {
                self.unregister_cid_route(&shadow.scid);
                self.shadow_handover_cooldown_until = Some(now + Duration::from_secs(2));
                return;
            };
            let Ok(h3_conn) = h3::Connection::with_transport(&mut shadow.outer, &h3_cfg) else {
                self.unregister_cid_route(&shadow.scid);
                self.shadow_handover_cooldown_until = Some(now + Duration::from_secs(2));
                return;
            };
            shadow.server_spki = Some(spki);
            shadow.server_cert_der = Some(cert_der);
            shadow.h3 = Some(h3_conn);
        }
        // A new binding withdraws the old control connection. Finish active RPCs first.
        // The control stream is connection-scoped: the new binding's response replaces it.
        let pending_rpc = self
            .control_requests
            .keys()
            .any(|sid| Some(*sid) != self.control_stream_sid);
        if shadow.h3.is_some() && shadow.bind_request.is_none() && pending_rpc {
            self.udp_handover = Some(shadow);
            return;
        }
        if shadow
            .poll_binding(
                &self.config.broker_server_name,
                &self.config.device_service_id,
            )
            .is_err()
        {
            self.unregister_cid_route(&shadow.scid);
            self.shadow_handover_cooldown_until = Some(now + Duration::from_secs(2));
            return;
        }
        if let Some(device_id) = shadow.binding.filter(|_| !pending_rpc) {
            // The new path's bind response is now the control stream.
            if let Some(sid) = self.control_stream_sid.take() {
                self.control_requests.remove(&sid);
            }
            if let Some(sid) = shadow.bind_request {
                self.control_requests.insert(
                    sid,
                    ControlRequest {
                        kind: ControlRequestKind::BindDevice,
                        pending_body: VecDeque::new(),
                        body_fin_sent: true,
                        status: Some(200),
                        error_code: None,
                        body: std::mem::take(&mut shadow.bind_body),
                    },
                );
                self.control_stream_sid = Some(sid);
            }
            self.socket.bind_route(device_id);
            self.local_device_id = Some(device_id);
            let old_scid = self.outer_scid.clone();
            let _ = self.outer.close(true, 0, b"udp_handover");
            self.unregister_cid_route(&old_scid);
            self.carrier.take();
            self.unregister_cid_route(&shadow.scid);
            self.outer = shadow.outer;
            self.h3 = shadow.h3;
            self.outer_scid = shadow.scid;
            self.register_cid_route(self.outer_scid.clone(), RouteTarget::Outer);
            self.outer_server_spki = shadow.server_spki;
            self.shared
                .control_is_resumed
                .store(false, Ordering::Release);
            self.shared
                .control_early_bind
                .store(false, Ordering::Release);
            *lock_recover(&self.shared.control_server_spki) = shadow.server_spki;
            *lock_recover(&self.shared.control_server_cert_der) = shadow.server_cert_der;
            self.next_keepalive = now + self.config.timeouts.keepalive_interval;
            self.pending_meaningful_tx_probe = false;
            if let Some(ref mut prober) = self.stun_prober {
                prober.clear_outstanding();
            }
            self.native_udp_handovers_completed =
                self.native_udp_handovers_completed.saturating_add(1);
            return;
        }
        self.udp_handover = Some(shadow);
    }

    fn switch_to_carrier_fallback(&mut self) -> Result<()> {
        self.carrier.take();
        let mut last = Error::Timeout("device carrier negotiation");
        let transport = loop {
            let Some(pref) = self.fallback_choices.pop_front() else {
                return Err(last);
            };
            match Carrier::open(
                &self.config,
                &self.carrier_config,
                pref,
                self.shared.wake.clone(),
            ) {
                Ok(transport) => break transport,
                Err(e) => last = e,
            }
        };
        self.outer_deadline = Instant::now()
            + if self.fallback_choices.is_empty() {
                self.config.timeouts.outer_handshake
            } else {
                self.config
                    .timeouts
                    .outer_handshake
                    .min(self.carrier_config.connect_timeout)
            };
        self.pending_udp.clear();
        // Reset outer QUIC client with a fresh SCID so the full devices.<base> TLS 1.3 mTLS +
        // HTTP/3 SETTINGS handshake completes cleanly end-to-end through the fallback carrier.
        let old_scid = self.outer_scid.clone();
        self.unregister_cid_route(&old_scid);
        let idle_ms = self.config.timeouts.idle_timeout.as_millis() as u64;
        let mut outer_config = build_client_quic_config(
            &self.config.broker_trust,
            Some(&self.config.device_identity),
            &[HTTP3_ALPN],
            idle_ms,
            4,
            128,
            32,
        )?;
        let new_scid = control_scid()?;
        let mut fresh_outer = quiche::connect(
            Some(&self.config.broker_server_name),
            &quiche::ConnectionId::from_ref(&new_scid),
            self.local_addr,
            self.config.broker_addr,
            &mut outer_config,
        )
        .map_err(|e| {
            Error::Quic(format!(
                "failed to rebuild outer QUIC client for carrier: {e}"
            ))
        })?;

        self.offered_ticket_server_spki = None;
        if let Some(ref ticket) = self.outer_session_ticket {
            if ticket.matches_scope(&self.config.broker_server_name, &self.outer_client_spki)
                && fresh_outer.set_session(&ticket.session_bytes).is_ok()
            {
                self.offered_ticket_server_spki = Some(ticket.server_spki);
            }
        }
        if let Some(sid) = self.control_stream_sid.take() {
            self.control_requests.remove(&sid);
        }
        self.outer = fresh_outer;
        self.outer_scid = new_scid.to_vec();
        self.register_cid_route(self.outer_scid.clone(), RouteTarget::Outer);
        self.h3 = None;
        self.phase = ControlPhase::OuterHandshake;
        self.udp_fallback_deadline = None;
        self.carrier = Some(transport);
        self.sync_transport_stats();
        Ok(())
    }

    fn pump_carrier(&mut self) -> Result<()> {
        for _ in 0..256 {
            let Some(carrier) = self.carrier.as_ref() else {
                break;
            };
            let Some((lane, mut bytes)) = carrier.next_received()? else {
                break;
            };
            match lane {
                CarrierLane::Control => {
                    let _ = self.outer.recv(
                        &mut bytes,
                        quiche::RecvInfo {
                            from: self.config.broker_addr,
                            to: self.local_addr,
                        },
                    );
                }
                CarrierLane::Data => self.receive_carrier_data_datagram(&mut bytes),
            }
        }
        if self.carrier.as_ref().is_some_and(Carrier::take_tx_progress)
            && self.pending_meaningful_tx_probe
        {
            self.pending_meaningful_tx_probe = false;
            self.trigger_broker_stun_probe(Instant::now());
        }
        Ok(())
    }

    fn receive_carrier_data_datagram(&mut self, datagram: &mut [u8]) {
        if datagram.is_empty() {
            return;
        }
        match self.lookup_cid_route(datagram) {
            Some(RouteTarget::Outbound(id)) => {
                let Some(from) = self
                    .outbound_sessions
                    .get(&id)
                    .map(|sess| sess.admission.relay_endpoint)
                else {
                    return;
                };
                self.receive_outbound_datagram(id, from, datagram);
            }
            Some(RouteTarget::Origin(id)) => {
                self.receive_direct_origin_existing(id, self.config.broker_addr, datagram);
            }
            None => self.receive_unrouted_initial(self.config.broker_addr, datagram),
            _ => {}
        }
    }

    fn handle_timeouts(&mut self, now: Instant) -> Result<()> {
        if self.carrier.is_none()
            && self.phase == ControlPhase::OuterHandshake
            && self.udp_fallback_deadline.is_some_and(|d| now >= d)
        {
            self.switch_to_carrier_fallback()?;
        }

        if self.outer.timeout_instant().is_some_and(|t| t <= now) {
            self.outer.on_timeout();
        }
        for sess in self.outbound_sessions.values_mut() {
            if let Some(ref mut conn) = sess.conn {
                if conn.timeout_instant().is_some_and(|t| t <= now) {
                    conn.on_timeout();
                }
            }
        }
        for sess in self.origin_sessions.values_mut() {
            if sess.conn.timeout_instant().is_some_and(|t| t <= now) {
                sess.conn.on_timeout();
            }
        }

        self.control_requests.retain(|sid, req| {
            if let ControlRequestKind::Admit { reply, .. } = &req.kind {
                if reply.cancelled() {
                    let _ = self
                        .outer
                        .stream_shutdown(*sid, quiche::Shutdown::Read, 0x10c);
                    let _ = self
                        .outer
                        .stream_shutdown(*sid, quiche::Shutdown::Write, 0x10c);
                    return false;
                }
            }
            if let ControlRequestKind::Request {
                deadline, reply, ..
            } = &req.kind
            {
                if now >= *deadline {
                    let _ = self
                        .outer
                        .stream_shutdown(*sid, quiche::Shutdown::Read, 0x10c);
                    let _ = self
                        .outer
                        .stream_shutdown(*sid, quiche::Shutdown::Write, 0x10c);
                    let _ = reply.send(Err(Error::Timeout("HTTP/3 request")));
                    return false;
                }
            }
            true
        });
        // Expire held Initial attempts silently.
        let hold_ttl = self.config.timeouts.pending_hold_ttl;
        self.held_attempts
            .retain(|_, held| now.saturating_duration_since(held.created_at) < hold_ttl);

        // Expire held peer-first discovery pings silently.
        self.held_discovery_pings
            .retain(|h| now.saturating_duration_since(h.received_at) < DISCOVERY_HOLD_TTL);

        // Prune naturally expired known admissions and discovery state (established sessions continue).
        let now_unix = now_unix_secs();
        self.known_admissions
            .retain(|_, adm| adm.expires_at.is_none_or(|exp| exp > now_unix));
        self.origin_discovery
            .retain(|_, d| d.expires_at.is_none_or(|exp| exp > now_unix));
        self.caller_discovery
            .retain(|_, d| d.expires_at.is_none_or(|exp| exp > now_unix));
        for d in self.origin_discovery.values_mut() {
            d.sent_pings
                .retain(|_, p| now.saturating_duration_since(p.sent_at) < DISCOVERY_SENT_NONCE_TTL);
        }
        for d in self.caller_discovery.values_mut() {
            d.sent_pings
                .retain(|_, p| now.saturating_duration_since(p.sent_at) < DISCOVERY_SENT_NONCE_TTL);
        }

        // Prune old cancelled admission tombstones.
        if self.cancelled_admissions.len() > MAX_CANCELLED_CACHE {
            self.cancelled_admissions
                .retain(|_, ts| now.saturating_duration_since(*ts) < CANCELLED_RETENTION);
        }

        if self.phase != ControlPhase::Ready && now >= self.outer_deadline {
            return Err(Error::Timeout("device outer HTTP/3 control handshake"));
        }
        Ok(())
    }

    fn start_control_h3(&mut self) -> Result<()> {
        let h3_cfg = h3::Config::new()
            .map_err(|e| Error::Http3(format!("failed to create H3 config: {e}")))?;
        let h3_conn = h3::Connection::with_transport(&mut self.outer, &h3_cfg)
            .map_err(|e| Error::Http3(format!("failed to create H3 connection: {e}")))?;
        self.h3 = Some(h3_conn);
        Ok(())
    }

    fn queue_device_bind(&mut self) -> Result<()> {
        // The same stream carries the bind through packet loss or TLS
        // rejection. Never issue a second PUT on the same connection.
        if self.control_stream_sid.is_none() {
            let path = format!("/relay/device/{}", self.config.device_service_id);
            let sid = self.send_control_request(
                b"PUT",
                &path,
                &[INVITE_REDEEMED_HEADER],
                None,
                ControlRequestKind::BindDevice,
            )?;
            self.control_stream_sid = Some(sid);
        }
        Ok(())
    }

    fn advance_control_phase(
        &mut self,
        now: Instant,
        ready_tx: &mut Option<mpsc::SyncSender<Result<SocketAddr>>>,
    ) -> Result<()> {
        if self.phase == ControlPhase::OuterHandshake && self.outer.is_established() {
            if self.outer.application_proto() != HTTP3_ALPN {
                return Err(Error::Tls(format!(
                    "unexpected outer ALPN: {:?}",
                    String::from_utf8_lossy(self.outer.application_proto())
                )));
            }
            // Snapshot the exact TLS server SPKI proven by this live `devices.<base>` handshake.
            // On a full handshake, BoringSSL proved the server's current certificate directly; on a
            // TLS 1.3 ticket resumption, BoringSSL restores the original verified SSL_SESSION leaf
            // certificate in `peer_cert()`, which we cross-check against our scoped offered ticket.
            let resumed = self.outer.is_resumed();
            let server_cert_der = self
                .outer
                .peer_cert()
                .ok_or_else(|| Error::Tls("missing verified broker TLS server certificate".into()))?
                .to_vec();
            let server_spki = spki_sha256(&server_cert_der)?;
            if resumed {
                let Some(expected_ticket_spki) = self.offered_ticket_server_spki else {
                    return Err(Error::Tls(
                        "unexpected TLS resumption without a scoped session ticket".into(),
                    ));
                };
                if !constant_time_eq_32(&server_spki, &expected_ticket_spki) {
                    return Err(Error::Tls(
                        "resumed broker session certificate SPKI did not match original ticket"
                            .into(),
                    ));
                }
            }
            self.outer_server_spki = Some(server_spki);
            self.shared
                .control_is_resumed
                .store(resumed, Ordering::Release);
            *lock_recover(&self.shared.control_server_spki) = Some(server_spki);
            *lock_recover(&self.shared.control_server_cert_der) = Some(server_cert_der);
            if self.h3.is_none() {
                self.start_control_h3()?;
            }
            // BoringSSL ssl_early_data_accepted. A resumed handshake alone is
            // insufficient evidence that the server accepted the early flight.
            if self.control_stream_sid.is_some()
                && self.outer.early_data_reason() == SSL_EARLY_DATA_ACCEPTED
            {
                self.shared
                    .control_early_bind
                    .store(true, Ordering::Release);
            }
            if self.control_stream_sid.is_some() {
                self.phase = ControlPhase::BindingDevice;
                self.outer_deadline = now + self.config.timeouts.control_request;
            } else {
                self.phase = ControlPhase::AwaitH3Settings;
            }
        }

        if self.phase == ControlPhase::AwaitH3Settings
            && self
                .h3
                .as_ref()
                .is_some_and(|h3| h3.peer_settings_raw().is_some())
        {
            if self.config.device_service_id.is_empty() {
                self.phase = ControlPhase::Ready;
            } else {
                self.queue_device_bind()?;
                self.phase = ControlPhase::BindingDevice;
                self.outer_deadline = now + self.config.timeouts.control_request;
            }
        }
        if self.phase == ControlPhase::Ready {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Ok(self.local_addr));
            }
        }
        Ok(())
    }

    fn capture_control_session_ticket(&self) {
        let Some(server_spki) = self.outer_server_spki else {
            return;
        };
        let Some(raw) = self.outer.session() else {
            return;
        };
        if raw.is_empty() {
            return;
        }
        let mut slot = lock_recover(&self.shared.control_session_ticket);
        if slot
            .as_ref()
            .is_some_and(|existing| existing.session_bytes.as_slice() == raw)
        {
            return;
        }
        *slot = Some(ControlSessionTicket {
            broker_server_name: normalize_sni_host(&self.config.broker_server_name),
            client_spki: self.outer_client_spki,
            server_spki,
            early_bind: false,
            session_bytes: Zeroizing::new(raw.to_vec()),
        });
    }

    // ------------------------------------------------------------------------
    // Inbound UDP Demultiplexing
    // ------------------------------------------------------------------------

    fn receive_datagram(&mut self, from: SocketAddr, datagram: &mut [u8]) {
        if datagram.is_empty() {
            return;
        }

        // 1b. Authenticated admission-bound peer discovery (`0x00 "TKD1"`) is strictly direct
        //     peer-to-peer and never accepted from the broker relay address.
        if wire::is_discovery(datagram) {
            if from != self.config.broker_addr && from != self.local_addr {
                self.receive_discovery_datagram(from, datagram);
            }
            return;
        }

        // 2. Match known local CIDs (outer control, outbound caller calls, or direct origin servers).
        if let Some(target) = self.lookup_cid_route(datagram) {
            match target {
                RouteTarget::Outer => {
                    if from == self.config.broker_addr {
                        let _ = self.outer.recv(
                            datagram,
                            quiche::RecvInfo {
                                from,
                                to: self.local_addr,
                            },
                        );
                    }
                }
                RouteTarget::ShadowOuter => {}
                RouteTarget::Outbound(id) => {
                    self.receive_outbound_datagram(id, from, datagram);
                }
                RouteTarget::Origin(id) => {
                    self.receive_direct_origin_existing(id, from, datagram);
                }
            }
            return;
        }

        self.receive_unrouted_initial(from, datagram);
    }

    fn receive_unrouted_initial(&mut self, from: SocketAddr, datagram: &mut [u8]) {
        // A separate early packet can only follow an existing Initial.
        // It never creates admission state or extends its deadline.
        if datagram.first().is_some_and(|b| b & 0xf0 == 0xd0) {
            let Ok(header) = wire::parse_quic_header(datagram, 0) else {
                return;
            };
            if header.version != Some(1) || datagram.len() > wire::MAX_RELAY_DATAGRAM_LEN {
                return;
            }
            if let Some(&id) = self
                .direct_origin_by_initial
                .get(&(from, header.dcid.clone()))
            {
                self.receive_direct_origin_existing(id, from, datagram);
            } else if let Some(held) = self.held_attempts.get_mut(&HeldKey::Direct {
                client_addr: from,
                initial_dcid: header.dcid,
            }) {
                if held.frames.len() < MAX_FIRST_FLIGHT_DATAGRAMS
                    && header.scid.as_ref() == Some(&held.initial_scid)
                {
                    held.frames.push(datagram.to_vec());
                }
            }
            return;
        }
        if let Ok(hdr) = wire::validate_first_flight_initial(datagram) {
            if let Some(&existing_id) = self.direct_origin_by_initial.get(&(from, hdr.dcid.clone()))
            {
                self.receive_direct_origin_existing(existing_id, from, datagram);
                return;
            }
            if !self.registered_services.is_empty() {
                let path = if from == self.config.broker_addr {
                    AdmissionPath::Relay
                } else {
                    AdmissionPath::Direct
                };
                self.receive_new_or_held_initial(path, from, hdr, datagram.to_vec());
            }
        }
        // Unknown non-Initial or unserved packet: silently drop (zero wire noise).
    }

    fn receive_outbound_datagram(&mut self, id: u64, from: SocketAddr, datagram: &mut [u8]) {
        let Some(sess) = self.outbound_sessions.get_mut(&id) else {
            return;
        };
        let Some(ref mut conn) = sess.conn else {
            return;
        };
        let is_short = (datagram.first().copied().unwrap_or(0x80) & 0x80) == 0;
        let res = conn.recv(
            datagram,
            quiche::RecvInfo {
                from,
                to: self.local_addr,
            },
        );
        if res.is_ok() {
            let now = Instant::now();
            if is_short && conn.is_established() {
                sess.confirmed_1rtt = true;
            }
            if from == sess.admission.relay_endpoint {
                sess.path_health.last_relay_quic_recv = Some(now);
            } else if from != self.config.broker_addr {
                sess.path_health.last_direct_quic_recv = Some(now);
                if sess.path_health.best_direct == Some(from) {
                    sess.path_health.trust_best_direct_until = Some(now + TRUST_UDP_ADDR_DURATION);
                    sess.path_health.consecutive_direct_misses = 0;
                }
            }
        }
    }

    fn receive_direct_origin_existing(&mut self, id: u64, from: SocketAddr, datagram: &mut [u8]) {
        let Some(sess) = self.origin_sessions.get_mut(&id) else {
            return;
        };
        let via_relay = from == self.config.broker_addr;
        // Keep the inner QUIC path tuple stable across relayed packets.
        let path = if via_relay {
            quiche::RecvInfo {
                from: sess.auth.client_addr,
                to: self.config.broker_addr,
            }
        } else {
            quiche::RecvInfo {
                from,
                to: self.local_addr,
            }
        };
        if sess.conn.recv(datagram, path).is_ok() {
            if via_relay {
                sess.last_relay_quic_recv = Some(Instant::now());
            } else {
                sess.last_direct_quic_recv = Some(Instant::now());
            }
        }
        if sess.peer_key_rejected.load(Ordering::Acquire) {
            self.drop_origin_session_silently(id, "peer_key_mismatch");
        }
    }

    fn receive_new_or_held_initial(
        &mut self,
        path: AdmissionPath,
        client_addr: SocketAddr,
        hdr: wire::QuicHeaderInfo,
        raw_datagram: Vec<u8>,
    ) {
        let held_key = HeldKey::Direct {
            client_addr,
            initial_dcid: hdr.dcid.clone(),
        };

        if let Some(held) = self.held_attempts.get_mut(&held_key) {
            if held.frames.len() < MAX_FIRST_FLIGHT_DATAGRAMS {
                held.frames.push(raw_datagram.clone());
            }
            let local_to = match path {
                AdmissionPath::Direct => self.local_addr,
                AdmissionPath::Relay => self.config.broker_addr,
            };
            let mut extracted: Option<Result<Option<String>>> = None;
            if let Some(probe) = held.probe.as_mut() {
                let mut copy = raw_datagram;
                let _ = probe.recv(
                    &mut copy,
                    quiche::RecvInfo {
                        from: client_addr,
                        to: local_to,
                    },
                );
                extracted = probe.take_client_hello_sni();
            }
            if let Some(sni_res) = extracted {
                held.probe = None;
                self.finish_held_sni_extraction(held_key, sni_res);
            }
            return;
        }

        if self.phase != ControlPhase::Ready
            || self.held_attempts.len() >= self.config.max_pending_attempts
            || self.origin_sessions.len() >= self.config.max_sessions
        {
            return;
        }

        let alpn_refs = { self.config.origin_alpns() };
        let Ok(probe_scid) = random_bytes::<LOCAL_CID_LEN>() else {
            return;
        };
        let local_to = match path {
            AdmissionPath::Direct => self.local_addr,
            AdmissionPath::Relay => self.config.broker_addr,
        };
        let Ok(mut probe) = AdmissionProbe::accept(
            self.config.effective_serving_identity(),
            &alpn_refs,
            self.config.timeouts.pending_hold_ttl.as_millis() as u64,
            &probe_scid,
            local_to,
            client_addr,
        ) else {
            return;
        };

        let mut copy = raw_datagram.clone();
        let _ = probe.recv(
            &mut copy,
            quiche::RecvInfo {
                from: client_addr,
                to: local_to,
            },
        );
        let initial_sni_res = probe.take_client_hello_sni();

        let initial_scid = hdr.scid.unwrap_or_default();
        let connection_ref = make_connection_ref(path, client_addr, &hdr.dcid);
        let keep_probe = if initial_sni_res.is_some() {
            None
        } else {
            Some(probe)
        };

        self.held_attempts.insert(
            held_key.clone(),
            HeldAttempt {
                path,
                client_addr,
                initial_dcid: hdr.dcid,
                initial_scid,
                created_at: Instant::now(),
                frames: vec![raw_datagram],
                probe: keep_probe,
                extracted_admission_id: None,
                extracted_sni: None,
                connection_ref,
                started_sent: false,
            },
        );

        if let Some(sni_res) = initial_sni_res {
            self.finish_held_sni_extraction(held_key, sni_res);
        }
    }

    fn finish_held_sni_extraction(&mut self, held_key: HeldKey, sni_res: Result<Option<String>>) {
        let Ok(Some(sni)) = sni_res else {
            // Missing or malformed ClientHello SNI: silently drop before reply.
            self.held_attempts.remove(&held_key);
            return;
        };
        // Membership notices can race the first packet. Leave the Initial
        // buffered until its authenticated control event arrives.
        let sni = normalize_sni_host(&sni);
        if sni.ends_with(&format!(".{}", self.relay_domain))
            && wire::parse_admission_hostname(&sni, &self.relay_domain).is_none()
        {
            if let Some(held) = self.held_attempts.get_mut(&held_key) {
                held.extracted_sni = Some(sni);
            }
            self.try_start_held_attempt(&held_key);
            return;
        }
        let Some(adm_id) = wire::parse_admission_hostname(&sni, &self.relay_domain) else {
            // Unknown / non-admission SNI: silently drop before reply.
            self.held_attempts.remove(&held_key);
            return;
        };
        if self.cancelled_admissions.contains_key(&adm_id) {
            self.held_attempts.remove(&held_key);
            return;
        }
        if let Some(held) = self.held_attempts.get_mut(&held_key) {
            held.extracted_admission_id = Some(adm_id);
            held.extracted_sni = Some(sni);
        }
        self.try_start_held_attempt(&held_key);
    }

    fn try_start_held_attempt(&mut self, held_key: &HeldKey) {
        let Some(held) = self.held_attempts.get(held_key) else {
            return;
        };
        if held.started_sent {
            return;
        }
        let Some(sni) = held.extracted_sni.clone() else {
            return;
        };
        let adm_id = if let Some(id) = held.extracted_admission_id.clone() {
            id
        } else {
            let Some(route) = self.known_admissions.values().find(|n| {
                if n.hostname != sni || n.expires_at.is_some() {
                    return false;
                }
                match n.auth_context.auth_method {
                    wire::AuthMethod::Oauth => {
                        held.path == AdmissionPath::Relay && n.protocol.as_deref() == Some("h3")
                    }
                    wire::AuthMethod::Mtls => {
                        let Some(caller) = n.caller_device_service_id else {
                            return false;
                        };
                        // A direct Initial can reach another live registration
                        // on the shared port after the preferred one exits.
                        // The relay-specific target check follows below.
                        held.initial_scid.first() == Some(&0xe1)
                            && held.initial_scid.get(1..5) == Some(caller.to_be_bytes().as_slice())
                    }
                }
            }) else {
                return;
            };
            route.admission_id.clone()
        };

        let Some(notice) = self.known_admissions.get(&adm_id).cloned() else {
            // SSE is an optimization. A held Initial can recover the authenticated
            // hint over this origin's control channel, preserving the application authorizer.
            if !self.control_requests.values().any(|req| {
                matches!(&req.kind,
                ControlRequestKind::LookupAdmission(id) if id == &adm_id)
            }) && self.control_requests.len() < self.config.max_pending_attempts
            {
                let _ = self.send_control_request(
                    b"GET",
                    &format!("/relay/admissions/{adm_id}"),
                    &[],
                    None,
                    ControlRequestKind::LookupAdmission(adm_id),
                );
            }
            return;
        };

        if !self.registered_services.contains(&notice.service_id)
            || notice.expires_at.is_some_and(|exp| exp <= now_unix_secs())
            || !notice.hostname.eq_ignore_ascii_case(&sni)
            || self.cancelled_admissions.contains_key(&adm_id)
        {
            self.held_attempts.remove(held_key);
            return;
        }

        // A raw datagram delivered by the relay carries the relay's UDP source.
        // The authenticated admission supplies the peer's address to the inner QUIC path.
        let raw_relay = held.path == AdmissionPath::Relay;
        if raw_relay && notice.auth_context.auth_method == wire::AuthMethod::Mtls {
            let origin_id = self.local_device_id.map(u32::to_be_bytes);
            if held.initial_scid.first() != Some(&0xe1)
                || held.initial_scid.get(5..9) != origin_id.as_ref().map(<[u8; 4]>::as_slice)
            {
                self.held_attempts.remove(held_key);
                return;
            }
        }

        // Gateway H3 sessions MUST match the exact TLS server SPKI authenticated on this live
        // `devices.<base>` control connection; an announced `gateway_spki` is a cross-check only.
        if resolve_expected_origin_peer_spki(
            notice.auth_context.auth_method,
            notice.transport_spki,
            self.outer_server_spki,
        )
        .is_err()
        {
            self.held_attempts.remove(held_key);
            return;
        }

        if self
            .config
            .authorizer
            .as_ref()
            .is_some_and(|auth| !auth(&notice))
        {
            self.held_attempts.remove(held_key);
            return;
        }

        // Dedup active attempts by (admission_id, connection_ref).
        let duplicate = self
            .origin_sessions
            .values()
            .any(|s| s.auth.admission_id == adm_id && s.auth.connection_ref == held.connection_ref);
        if duplicate {
            self.held_attempts.remove(held_key);
            return;
        }

        if notice.expires_at.is_none() {
            let (Ok(cid), Ok(flow)) = (device_cid(self.local_device_id), random_bytes::<11>())
            else {
                self.held_attempts.remove(held_key);
                return;
            };
            let auth = AttemptAuthorization {
                session_mode: notice.session_mode,
                listener_kind: notice.listener_kind,
                protocol: notice.protocol,
                admission_id: adm_id,
                hostname: sni,
                service_id: notice.service_id,
                membership_id: notice.membership_id,
                owner_principal_id: notice.owner_principal_id,
                expires_at: notice.expires_at,
                subject: notice.subject,
                auth_context: notice.auth_context,
                peer_spki: notice.peer_spki,
                gateway_spki: notice.gateway_spki,
                transport_spki: notice.transport_spki,
                identity_tlv: notice.identity_tlv,
                caller_identity: notice.caller_identity,
                connection_ref: held.connection_ref.clone(),
                path: held.path,
                client_addr: if raw_relay {
                    notice.client_endpoint.unwrap_or(held.client_addr)
                } else {
                    held.client_addr
                },
                flow,
                cids: vec![cid],
                attempt_expires_in_ms: 10_000,
            };
            self.accept_attempt(held_key.clone(), auth);
            return;
        }

        let report = HandshakeReportRequest {
            event: HandshakeEvent::Started,
            connection_ref: held.connection_ref.clone(),
            path: held.path,
            client_addr: if raw_relay {
                notice.client_endpoint
            } else {
                Some(held.client_addr)
            }
            .map(|addr| addr.to_string()),
            flow: None,
            client_dcid: Some(hex::encode(&held.initial_dcid)),
            client_scid: Some(hex::encode(&held.initial_scid)),
            peer_spki: None,
            reason: None,
        };
        let path_url = format!("/relay/admissions/{adm_id}/handshakes");
        let connection_ref = held.connection_ref.clone();
        let path = held.path;

        if let Some(h) = self.held_attempts.get_mut(held_key) {
            h.started_sent = true;
        }

        let Ok(body) = serde_json::to_vec(&report) else {
            self.held_attempts.remove(held_key);
            return;
        };
        if self
            .send_control_request(
                b"POST",
                &path_url,
                &[],
                Some(body),
                ControlRequestKind::HandshakeStarted {
                    held_key: held_key.clone(),
                    admission_id: adm_id,
                    connection_ref,
                    path,
                },
            )
            .is_err()
        {
            self.held_attempts.remove(held_key);
        }
    }

    fn promote_matching_held_attempts(&mut self, admission_id: &str) {
        let matching: Vec<HeldKey> = self
            .held_attempts
            .iter()
            .filter_map(|(k, v)| {
                if !v.started_sent
                    && (v.extracted_admission_id.as_deref() == Some(admission_id)
                        || self
                            .known_admissions
                            .get(admission_id)
                            .is_some_and(|n| v.extracted_sni.as_ref() == Some(&n.hostname)))
                {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        for key in matching {
            self.try_start_held_attempt(&key);
        }
    }

    // ------------------------------------------------------------------------
    // HTTP/3 Control Requests & Notice Polling
    // ------------------------------------------------------------------------

    fn send_control_request(
        &mut self,
        method: &[u8],
        path: &str,
        extra_headers: &[(&[u8], &[u8])],
        body: Option<Vec<u8>>,
        kind: ControlRequestKind,
    ) -> Result<u64> {
        let h3 = self
            .h3
            .as_mut()
            .ok_or_else(|| Error::Http3("control HTTP/3 connection not established".into()))?;
        let mut headers = Vec::with_capacity(6 + extra_headers.len());
        headers.push(h3::Header::new(b":method", method));
        headers.push(h3::Header::new(b":scheme", b"https"));
        headers.push(h3::Header::new(
            b":authority",
            self.config.broker_server_name.as_bytes(),
        ));
        headers.push(h3::Header::new(b":path", path.as_bytes()));
        for &(name, value) in extra_headers {
            headers.push(h3::Header::new(name, value));
        }

        let len_str;
        let has_body = body.as_ref().is_some_and(|b| !b.is_empty());
        if let Some(ref b) = body {
            if !b.is_empty() {
                len_str = b.len().to_string();
                if !matches!(kind, ControlRequestKind::Request { .. }) {
                    headers.push(h3::Header::new(b"content-type", b"application/json"));
                }
                headers.push(h3::Header::new(b"content-length", len_str.as_bytes()));
            }
        }

        let sid = h3
            .send_request(&mut self.outer, &headers, !has_body)
            .map_err(|e| Error::Http3(format!("failed to send {path} request: {e}")))?;

        let is_meaningful_app_control = matches!(
            kind,
            ControlRequestKind::Request { .. }
                | ControlRequestKind::ServeService { .. }
                | ControlRequestKind::UnserveService { .. }
                | ControlRequestKind::Admit { .. }
                | ControlRequestKind::CancelAdmission { .. }
        );

        self.control_requests.insert(
            sid,
            ControlRequest {
                kind,
                pending_body: body.unwrap_or_default().into(),
                body_fin_sent: !has_body,
                status: None,
                error_code: None,
                body: Vec::new(),
            },
        );
        if is_meaningful_app_control {
            self.mark_meaningful_tcp_tx();
        }
        Ok(sid)
    }

    fn flush_control_bodies(&mut self) -> Result<()> {
        let Some(h3) = self.h3.as_mut() else {
            return Ok(());
        };
        for (&sid, req) in &mut self.control_requests {
            if req.body_fin_sent {
                continue;
            }
            let slice = req.pending_body.make_contiguous();
            match h3.send_body(&mut self.outer, sid, slice, true) {
                Ok(n) => {
                    let sent_all = n == slice.len();
                    req.pending_body.drain(..n);
                    if sent_all {
                        req.body_fin_sent = true;
                    }
                }
                Err(h3::Error::Done) => {}
                Err(e) => {
                    return Err(Error::Http3(format!(
                        "failed to send control request body on stream {sid}: {e}"
                    )));
                }
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Authenticated Admission-Bound Peer Discovery (`0x00 "TKD1"`)
    // ------------------------------------------------------------------------

    fn is_valid_direct_candidate(
        &self,
        addr: SocketAddr,
        relay_endpoint: Option<SocketAddr>,
    ) -> bool {
        valid_direct_candidate(
            addr,
            self.config.broker_addr,
            self.local_addr,
            relay_endpoint,
        )
    }

    fn enqueue_discovery_udp(
        &mut self,
        target: SocketAddr,
        secret: &DiscoverySecret,
        kind: DiscoveryPacketKind,
        admission_id: &str,
        nonce: [u8; DISCOVERY_NONCE_LEN],
    ) {
        if self.pending_udp.len() >= MAX_PENDING_UDP {
            return;
        }
        if let Ok(pkt) = wire::encode_discovery_packet(secret, kind, admission_id, nonce) {
            self.pending_udp.push_back((target, pkt.to_vec()));
        }
    }

    fn send_discovery_control_report(
        &mut self,
        admission_id: &str,
        direction: DiscoveryDirection,
        nonce: [u8; DISCOVERY_NONCE_LEN],
        observed_source: SocketAddr,
    ) {
        if self.phase != ControlPhase::Ready {
            return;
        }
        let report = DiscoveryReportRequest {
            membership_route: self
                .origin_discovery
                .get(admission_id)
                .is_some_and(|d| d.expires_at.is_none())
                || self
                    .caller_discovery
                    .get(admission_id)
                    .is_some_and(|d| d.expires_at.is_none()),
            direction,
            nonce: hex::encode(nonce),
            observed_source: observed_source.to_string(),
        };
        let Ok(body) = serde_json::to_vec(&report) else {
            return;
        };
        let path = format!("/relay/admissions/{admission_id}/discovery");
        let _ = self.send_control_request(
            b"POST",
            &path,
            &[],
            Some(body),
            ControlRequestKind::DiscoveryReport,
        );
    }

    fn start_origin_discovery_for_admission(&mut self, notice: &AdmittedNotice) {
        // Strictly peer E2E admissions only; never OAuth HTTP/3 gateway admissions, and never
        // emit UDP discovery probes while this endpoint is on a fallback carrier.
        if self.carrier.is_some()
            || notice.session_mode != SessionMode::PeerE2e
            || notice.listener_kind != ListenerKind::PeerE2eQuic
        {
            return;
        }
        let Some(secret) = notice.discovery_secret.clone() else {
            return;
        };
        if !self.registered_services.contains(&notice.service_id)
            || notice.expires_at.is_some_and(|exp| exp <= now_unix_secs())
            || self.cancelled_admissions.contains_key(&notice.admission_id)
        {
            return;
        }
        if let Some(auth) = self.config.authorizer.as_ref() {
            if !auth(notice) {
                return;
            }
        }

        let mut proactive_targets = Vec::new();
        if let Some(client_ep) = notice.client_endpoint {
            if self.is_valid_direct_candidate(client_ep, None) {
                proactive_targets.push(client_ep);
            }
        }
        let now = Instant::now();
        let next_proactive_at = if proactive_targets.is_empty() {
            None
        } else {
            Some(now)
        };
        let adm_id = notice.admission_id.clone();
        self.origin_discovery.insert(
            adm_id.clone(),
            OriginAdmissionDiscovery {
                service_id: notice.service_id.clone(),
                expires_at: notice.expires_at,
                secret,
                proactive_targets,
                proactive_sent: 0,
                next_proactive_at,
                peer_reached: false,
                sent_pings: HashMap::new(),
                seen_caller_nonces: HashSet::new(),
                control_reports_sent: 0,
                last_control_report_at: None,
                last_reported_source: None,
            },
        );

        // Drain any peer-first CallerPings that arrived before this authenticated AdmittedNotice.
        self.drain_held_discovery_pings_for(&adm_id, DiscoveryPacketKind::CallerPing);
        // Send the initial OriginPing immediately from the origin's same socket.
        self.send_origin_proactive_ping(&adm_id, now);
    }

    fn send_origin_proactive_ping(&mut self, adm_id: &str, now: Instant) {
        let plan = {
            let Some(disc) = self.origin_discovery.get_mut(adm_id) else {
                return;
            };
            if disc.peer_reached
                || disc.proactive_sent >= MAX_ORIGIN_PROACTIVE_PINGS
                || disc.expires_at.is_some_and(|exp| exp <= now_unix_secs())
                || disc.proactive_targets.is_empty()
            {
                disc.next_proactive_at = None;
                return;
            }
            if disc.next_proactive_at.is_some_and(|t| t > now) {
                return;
            }
            let Ok(nonce) = random_bytes::<DISCOVERY_NONCE_LEN>() else {
                return;
            };
            let idx = (disc.proactive_sent as usize) % disc.proactive_targets.len();
            let Some(&target) = disc.proactive_targets.get(idx) else {
                return;
            };
            if disc.sent_pings.len() >= MAX_SENT_DISCOVERY_NONCES {
                disc.sent_pings.clear();
            }
            disc.sent_pings.insert(
                nonce,
                SentDiscoveryPing {
                    target,
                    sent_at: now,
                    outbound_id: None,
                },
            );
            disc.proactive_sent = disc.proactive_sent.saturating_add(1);
            disc.next_proactive_at = if disc.proactive_sent < MAX_ORIGIN_PROACTIVE_PINGS {
                Some(now + DISCOVERY_PING_INTERVAL)
            } else {
                None
            };
            (target, disc.secret.clone(), nonce)
        };
        self.enqueue_discovery_udp(
            plan.0,
            &plan.1,
            DiscoveryPacketKind::OriginPing,
            adm_id,
            plan.2,
        );
    }

    fn register_caller_discovery(&mut self, adm: &Admission) {
        let Some(secret) = adm.discovery_secret.clone() else {
            return;
        };
        if adm.expires_at.is_some_and(|exp| exp <= now_unix_secs())
            || self.cancelled_admissions.contains_key(&adm.admission_id)
        {
            return;
        }
        self.caller_discovery
            .entry(adm.admission_id.clone())
            .or_insert_with(|| CallerAdmissionDiscovery {
                expires_at: adm.expires_at,
                secret,
                relay_endpoint: adm.relay_endpoint,
                direct_eligible: false,
                sent_pings: HashMap::new(),
                seen_origin_nonces: HashSet::new(),
                control_reports_sent: 0,
                last_control_report_at: None,
                last_reported_source: None,
            });
    }

    fn hold_discovery_ping(&mut self, from: SocketAddr, packet: DiscoveryPacket) {
        if self.cancelled_admissions.contains_key(&packet.admission_id) {
            return;
        }
        // Only hold Ping kinds (never Pong) and strictly cap total & per-admission memory.
        if !matches!(
            packet.kind,
            DiscoveryPacketKind::CallerPing | DiscoveryPacketKind::OriginPing
        ) {
            return;
        }
        if self.held_discovery_pings.iter().any(|h| {
            h.packet.admission_id == packet.admission_id
                && h.packet.kind == packet.kind
                && h.packet.nonce == packet.nonce
        }) {
            return;
        }
        let per_adm = self
            .held_discovery_pings
            .iter()
            .filter(|h| h.packet.admission_id == packet.admission_id)
            .count();
        if per_adm >= MAX_HELD_DISCOVERY_PER_ADMISSION {
            return;
        }
        if self.held_discovery_pings.len() >= MAX_HELD_DISCOVERY_PINGS {
            let _ = self.held_discovery_pings.pop_front();
        }
        self.held_discovery_pings.push_back(HeldDiscoveryPing {
            from,
            packet,
            received_at: Instant::now(),
        });
    }

    fn drain_held_discovery_pings_for(
        &mut self,
        admission_id: &str,
        kind: DiscoveryPacketKind,
    ) -> Option<SocketAddr> {
        let now = Instant::now();
        let mut matched: Vec<(SocketAddr, DiscoveryPacket)> = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.held_discovery_pings.len());
        while let Some(item) = self.held_discovery_pings.pop_front() {
            if now.saturating_duration_since(item.received_at) >= DISCOVERY_HOLD_TTL {
                continue;
            }
            if item.packet.admission_id == admission_id && item.packet.kind == kind {
                matched.push((item.from, item.packet));
            } else {
                remaining.push_back(item);
            }
        }
        self.held_discovery_pings = remaining;

        let mut verified_source = None;
        for (from, packet) in matched {
            if let Some(src) = self.process_verified_discovery_packet(from, packet) {
                verified_source = Some(src);
            }
        }
        verified_source
    }

    fn receive_discovery_datagram(&mut self, from: SocketAddr, datagram: &[u8]) {
        if !from.is_ipv4() || from.ip().is_unspecified() || from.port() == 0 {
            return;
        }
        let Ok(pkt) = wire::decode_discovery_packet(datagram) else {
            return;
        };
        if self.cancelled_admissions.contains_key(&pkt.admission_id) {
            return;
        }

        match pkt.kind {
            DiscoveryPacketKind::CallerPing => {
                if self.origin_discovery.contains_key(&pkt.admission_id) {
                    let _ = self.process_verified_discovery_packet(from, pkt);
                } else if !self.registered_services.is_empty() {
                    // Peer-first arrival before authenticated AdmittedNotice: silently hold
                    // with ZERO wire reply until AdmittedNotice provides the discovery secret.
                    self.hold_discovery_ping(from, pkt);
                }
            }
            DiscoveryPacketKind::OriginPing => {
                let is_direct_eligible = self
                    .caller_discovery
                    .get(&pkt.admission_id)
                    .is_some_and(|d| d.direct_eligible);
                if is_direct_eligible {
                    let _ = self.process_verified_discovery_packet(from, pkt);
                } else if self.caller_discovery.contains_key(&pkt.admission_id) {
                    // Peer-first arrival before a direct-eligible dial starts (or while RelayOnly
                    // is active): silently hold with ZERO wire reply so RelayOnly never emits UDP.
                    self.hold_discovery_ping(from, pkt);
                }
            }
            DiscoveryPacketKind::CallerPong | DiscoveryPacketKind::OriginPong => {
                let _ = self.process_verified_discovery_packet(from, pkt);
            }
        }
    }

    fn process_verified_discovery_packet(
        &mut self,
        from: SocketAddr,
        pkt: DiscoveryPacket,
    ) -> Option<SocketAddr> {
        let now = Instant::now();
        let now_unix = now_unix_secs();
        let adm_id = pkt.admission_id.clone();

        match pkt.kind {
            DiscoveryPacketKind::CallerPing => {
                let (secret, should_report) = {
                    let disc = self.origin_discovery.get_mut(&adm_id)?;
                    if disc.expires_at.is_some_and(|exp| exp <= now_unix)
                        || !self.registered_services.contains(&disc.service_id)
                    {
                        return None;
                    }
                    if wire::verify_discovery_packet(&pkt, &disc.secret).ok() != Some(true) {
                        return None;
                    }
                    // Anti-replay: reject duplicate ping nonces silently (no Pong, no control report).
                    if disc.seen_caller_nonces.contains(&pkt.nonce)
                        || disc.seen_caller_nonces.len() >= MAX_SEEN_DISCOVERY_NONCES
                    {
                        return None;
                    }
                    disc.seen_caller_nonces.insert(pkt.nonce);
                    disc.peer_reached = true;
                    disc.next_proactive_at = None;

                    let source_changed = disc.last_reported_source != Some(from);
                    let interval_ok = disc.last_control_report_at.is_none_or(|t| {
                        now.saturating_duration_since(t) >= DISCOVERY_REPORT_MIN_INTERVAL
                    });
                    let should_report = disc.control_reports_sent
                        < MAX_CONTROL_REPORTS_PER_ADMISSION
                        && (source_changed || interval_ok);
                    if should_report {
                        disc.control_reports_sent = disc.control_reports_sent.saturating_add(1);
                        disc.last_control_report_at = Some(now);
                        disc.last_reported_source = Some(from);
                    }
                    (disc.secret.clone(), should_report)
                };

                // Authenticated fixed-size Pong directly back to the NAT-translated observed source
                // (opens origin NAT pinhole specifically for `from`, 1:1 size ratio).
                self.enqueue_discovery_udp(
                    from,
                    &secret,
                    DiscoveryPacketKind::OriginPong,
                    &adm_id,
                    pkt.nonce,
                );
                if should_report {
                    self.send_discovery_control_report(
                        &adm_id,
                        DiscoveryDirection::CallerToOrigin,
                        pkt.nonce,
                        from,
                    );
                }
                Some(from)
            }
            DiscoveryPacketKind::CallerPong => {
                let disc = self.origin_discovery.get_mut(&adm_id)?;
                if disc.expires_at.is_some_and(|exp| exp <= now_unix)
                    || !self.registered_services.contains(&disc.service_id)
                {
                    return None;
                }
                if wire::verify_discovery_packet(&pkt, &disc.secret).ok() != Some(true) {
                    return None;
                }
                // Pong must match a live OriginPing nonce sent by THIS origin for this admission.
                disc.sent_pings.remove(&pkt.nonce)?;
                disc.peer_reached = true;
                disc.next_proactive_at = None;
                Some(from)
            }
            DiscoveryPacketKind::OriginPing => {
                let (secret, relay_ep, should_report) = {
                    let disc = self.caller_discovery.get_mut(&adm_id)?;
                    if !disc.direct_eligible || disc.expires_at.is_some_and(|exp| exp <= now_unix) {
                        return None;
                    }
                    if !valid_direct_candidate(
                        from,
                        self.config.broker_addr,
                        self.local_addr,
                        Some(disc.relay_endpoint),
                    ) {
                        return None;
                    }
                    if wire::verify_discovery_packet(&pkt, &disc.secret).ok() != Some(true) {
                        return None;
                    }
                    // Anti-replay: reject duplicate OriginPing nonces silently.
                    if disc.seen_origin_nonces.contains(&pkt.nonce)
                        || disc.seen_origin_nonces.len() >= MAX_SEEN_DISCOVERY_NONCES
                    {
                        return None;
                    }
                    disc.seen_origin_nonces.insert(pkt.nonce);

                    let source_changed = disc.last_reported_source != Some(from);
                    let interval_ok = disc.last_control_report_at.is_none_or(|t| {
                        now.saturating_duration_since(t) >= DISCOVERY_REPORT_MIN_INTERVAL
                    });
                    let should_report = disc.control_reports_sent
                        < MAX_CONTROL_REPORTS_PER_ADMISSION
                        && (source_changed || interval_ok);
                    if should_report {
                        disc.control_reports_sent = disc.control_reports_sent.saturating_add(1);
                        disc.last_control_report_at = Some(now);
                        disc.last_reported_source = Some(from);
                    }
                    (disc.secret.clone(), disc.relay_endpoint, should_report)
                };

                // Reply CallerPong to `from` (punching caller NAT pinhole to origin's observed source)
                // and report over authenticated H3 control.
                self.enqueue_discovery_udp(
                    from,
                    &secret,
                    DiscoveryPacketKind::CallerPong,
                    &adm_id,
                    pkt.nonce,
                );
                if should_report {
                    self.send_discovery_control_report(
                        &adm_id,
                        DiscoveryDirection::OriginToCaller,
                        pkt.nonce,
                        from,
                    );
                }

                // Receiver (caller) directly learned origin's real source `from` (may differ from
                // advertised `direct_endpoint` under NAT). Feed it to any
                // waiting direct-eligible dial or live relayed `DirectFirstThenRelay` session.
                if from != relay_ep {
                    self.offer_discovered_direct_candidate(&adm_id, from, None);
                }
                Some(from)
            }
            DiscoveryPacketKind::OriginPong => {
                let matched = {
                    let disc = self.caller_discovery.get_mut(&adm_id)?;
                    if !disc.direct_eligible || disc.expires_at.is_some_and(|exp| exp <= now_unix) {
                        return None;
                    }
                    if !valid_direct_candidate(
                        from,
                        self.config.broker_addr,
                        self.local_addr,
                        Some(disc.relay_endpoint),
                    ) {
                        return None;
                    }
                    if wire::verify_discovery_packet(&pkt, &disc.secret).ok() != Some(true) {
                        return None;
                    }
                    // Pong must match a live CallerPing nonce sent by THIS caller for this admission.
                    disc.sent_pings.remove(&pkt.nonce)?
                };
                self.offer_discovered_direct_candidate(&adm_id, from, matched.outbound_id);
                Some(from)
            }
        }
    }

    fn handle_discovery_observed(&mut self, obs: DiscoveryObservedNotice) {
        let now = Instant::now();
        let now_unix = now_unix_secs();
        if self.cancelled_admissions.contains_key(&obs.admission_id) {
            return;
        }
        match obs.direction {
            DiscoveryDirection::CallerToOrigin => {
                // Origin reported receiving our CallerPing.
                // DIRECTIONALITY INVARIANT: `obs.observed_source` is OUR OWN (caller's) reflected
                // source address as seen by Origin — we MUST NEVER dial `obs.observed_source`!
                // Instead, look up the exact target Origin address `sent.target` to which we sent
                // `obs.nonce`, confirming Caller -> Origin reachability even when reverse UDP
                // (`OriginPong`) was dropped.
                let matched = {
                    let Some(disc) = self.caller_discovery.get_mut(&obs.admission_id) else {
                        return;
                    };
                    if !disc.direct_eligible || disc.expires_at.is_some_and(|exp| exp <= now_unix) {
                        return;
                    }
                    let Some(sent) = disc.sent_pings.remove(&obs.nonce) else {
                        return;
                    };
                    if now.saturating_duration_since(sent.sent_at) >= DISCOVERY_SENT_NONCE_TTL {
                        return;
                    }
                    if !valid_direct_candidate(
                        sent.target,
                        self.config.broker_addr,
                        self.local_addr,
                        Some(disc.relay_endpoint),
                    ) {
                        return;
                    }
                    sent
                };
                self.offer_discovered_direct_candidate(
                    &obs.admission_id,
                    matched.target,
                    matched.outbound_id,
                );
            }
            DiscoveryDirection::OriginToCaller => {
                // Caller reported receiving our OriginPing.
                // DIRECTIONALITY INVARIANT: `obs.observed_source` is OUR OWN (origin's) reflected
                // source address as seen by Caller — Origin MUST NEVER probe `obs.observed_source`!
                // Verify `obs.nonce` belongs to a live OriginPing we sent, then stop proactive retries.
                if let Some(disc) = self.origin_discovery.get_mut(&obs.admission_id) {
                    if disc.expires_at.is_none_or(|exp| exp > now_unix)
                        && self.registered_services.contains(&disc.service_id)
                    {
                        if let Some(sent) = disc.sent_pings.remove(&obs.nonce) {
                            if now.saturating_duration_since(sent.sent_at)
                                < DISCOVERY_SENT_NONCE_TTL
                            {
                                disc.peer_reached = true;
                                disc.next_proactive_at = None;
                            }
                        }
                    }
                }
            }
        }
    }

    fn offer_discovered_direct_candidate(
        &mut self,
        admission_id: &str,
        candidate: SocketAddr,
        preferred_outbound_id: Option<u64>,
    ) {
        let now = Instant::now();
        // 1. Promote matching `OutboundState::Discovering` dial(s) into regular `quiche` handshake.
        let discovering_ids: Vec<u64> = self
            .outbound_sessions
            .iter()
            .filter_map(|(&id, s)| {
                if s.state == OutboundState::Discovering
                    && s.admission.admission_id == admission_id
                    && (preferred_outbound_id.is_some() || s.admission.direct_candidates.len() <= 1)
                    && preferred_outbound_id.is_none_or(|pid| pid == id)
                {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        for id in discovering_ids {
            self.promote_predial_to_direct_quic(id, candidate, now);
        }

        // 2. Offer to live established `DirectFirstThenRelay` sessions currently on relay
        //    (Tailscale Case 3: keep data on relay while concurrently probing candidate with
        //    authoritative `quiche::probe_path` -> `PATH_RESPONSE` -> `migrate`).
        let upgrade_ids: Vec<u64> = self
            .outbound_sessions
            .iter()
            .filter_map(|(&id, s)| {
                if s.state == OutboundState::Established
                    && s.path_health.auto_enabled
                    && s.admission.admission_id == admission_id
                    && s.pending_migration.is_none()
                    && s.path_health.direct_upgrade_probe.is_none()
                    && now >= s.path_health.upgrade_cooldown_until
                    && s.admission
                        .expires_at
                        .is_none_or(|exp| exp > now_unix_secs())
                    && self.is_valid_direct_candidate(candidate, Some(s.admission.relay_endpoint))
                {
                    let active_peer = s
                        .conn
                        .as_ref()
                        .and_then(|c| c.path_stats().find(|p| p.active).map(|p| p.peer_addr));
                    let on_relay = active_peer == Some(s.admission.relay_endpoint);
                    let recently_failed = s
                        .path_health
                        .failed_candidates
                        .get(&candidate)
                        .is_some_and(|&until| now < until);
                    if on_relay && !recently_failed {
                        Some(id)
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect();
        for id in upgrade_ids {
            self.start_auto_direct_upgrade_probe(id, candidate, now);
        }
    }

    fn send_caller_discovery_ping(
        &mut self,
        admission_id: &str,
        target: SocketAddr,
        outbound_id: Option<u64>,
        now: Instant,
    ) -> Option<[u8; DISCOVERY_NONCE_LEN]> {
        let (secret, nonce) = {
            let disc = self.caller_discovery.get_mut(admission_id)?;
            if !disc.direct_eligible || disc.expires_at.is_some_and(|exp| exp <= now_unix_secs()) {
                return None;
            }
            if !valid_direct_candidate(
                target,
                self.config.broker_addr,
                self.local_addr,
                Some(disc.relay_endpoint),
            ) {
                return None;
            }
            let nonce = random_bytes::<DISCOVERY_NONCE_LEN>().ok()?;
            if disc.sent_pings.len() >= MAX_SENT_DISCOVERY_NONCES {
                disc.sent_pings.clear();
            }
            disc.sent_pings.insert(
                nonce,
                SentDiscoveryPing {
                    target,
                    sent_at: now,
                    outbound_id,
                },
            );
            (disc.secret.clone(), nonce)
        };
        self.enqueue_discovery_udp(
            target,
            &secret,
            DiscoveryPacketKind::CallerPing,
            admission_id,
            nonce,
        );
        Some(nonce)
    }

    fn pump_discovery(&mut self, now: Instant) {
        if self.carrier.is_some() {
            return;
        }
        // 1. Origin bounded proactive OriginPing retries.
        let origin_due: Vec<String> = self
            .origin_discovery
            .iter()
            .filter_map(|(id, d)| {
                if !d.peer_reached && d.next_proactive_at.is_some_and(|t| t <= now) {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        for adm_id in origin_due {
            self.send_origin_proactive_ping(&adm_id, now);
        }

        // 2. Caller pre-dial CallerPing retries.
        let predial_due: Vec<(u64, String, SocketAddr)> = self
            .outbound_sessions
            .iter()
            .filter_map(|(&id, s)| {
                let pd = s.predial.as_ref()?;
                if s.state == OutboundState::Discovering
                    && pd.probes_sent < MAX_CALLER_PREDIAL_PINGS
                    && now >= pd.next_probe_at
                    && now < pd.discovery_deadline
                {
                    Some((id, s.admission.admission_id.clone(), pd.hint_target))
                } else {
                    None
                }
            })
            .collect();
        for (id, adm_id, target) in predial_due {
            if let Some(nonce) = self.send_caller_discovery_ping(&adm_id, target, Some(id), now) {
                if let Some(sess) = self.outbound_sessions.get_mut(&id) {
                    if let Some(ref mut pd) = sess.predial {
                        pd.probes_sent = pd.probes_sent.saturating_add(1);
                        pd.next_probe_at = now + DISCOVERY_PING_INTERVAL;
                        pd.sent_nonces.insert(nonce, target);
                    }
                }
            }
        }

        // 3. Active relayed `DirectFirstThenRelay` sessions: bounded background discovery ping
        //    with exponential backoff when active/recently used and not in fallback cooldown.
        let bg_due: Vec<(u64, String, SocketAddr)> = self
            .outbound_sessions
            .iter()
            .filter_map(|(&id, s)| {
                if s.state != OutboundState::Established
                    || !s.path_health.auto_enabled
                    || s.pending_migration.is_some()
                    || s.path_health.direct_upgrade_probe.is_some()
                    || s.path_health.bg_discovery_sent >= MAX_CALLER_BG_PINGS
                    || now < s.path_health.upgrade_cooldown_until
                    || s.admission
                        .expires_at
                        .is_some_and(|exp| exp <= now_unix_secs())
                {
                    return None;
                }
                let is_active = !s.streams.is_empty()
                    || now.saturating_duration_since(s.path_health.last_app_activity)
                        < ACTIVE_PROBE_IDLE_CUTOFF;
                if !is_active {
                    return None;
                }
                let active_peer = s
                    .conn
                    .as_ref()
                    .and_then(|c| c.path_stats().find(|p| p.active).map(|p| p.peer_addr));
                if active_peer != Some(s.admission.relay_endpoint) {
                    return None;
                }
                if s.path_health.next_bg_discovery_at.is_none_or(|t| t > now) {
                    return None;
                }
                let raw_candidates = [s.path_health.best_direct, s.admission.direct_endpoint];
                let mut candidates = Vec::with_capacity(3);
                for cand in raw_candidates.into_iter().flatten() {
                    if !candidates.contains(&cand)
                        && self.is_valid_direct_candidate(cand, Some(s.admission.relay_endpoint))
                        && s.path_health
                            .failed_candidates
                            .get(&cand)
                            .is_none_or(|&until| now >= until)
                    {
                        candidates.push(cand);
                    }
                }
                if candidates.is_empty() {
                    return None;
                }
                let idx = (s.path_health.bg_discovery_sent as usize) % candidates.len();
                let target = *candidates.get(idx)?;
                Some((id, s.admission.admission_id.clone(), target))
            })
            .collect();
        for (id, adm_id, target) in bg_due {
            let sent = self.send_caller_discovery_ping(&adm_id, target, Some(id), now);
            if let Some(sess) = self.outbound_sessions.get_mut(&id) {
                sess.path_health.bg_discovery_sent =
                    sess.path_health.bg_discovery_sent.saturating_add(1);
                let shift = u32::from(sess.path_health.bg_discovery_sent.min(4));
                let delay_ms = (BG_DISCOVERY_BACKOFF_BASE_MS.saturating_mul(1u64 << shift))
                    .min(BG_DISCOVERY_BACKOFF_MAX_MS);
                sess.path_health.next_bg_discovery_at =
                    if sent.is_some() && sess.path_health.bg_discovery_sent < MAX_CALLER_BG_PINGS {
                        Some(now + Duration::from_millis(delay_ms))
                    } else {
                        None
                    };
            }
        }
    }

    fn send_handshake_report(
        &mut self,
        admission_id: &str,
        report: HandshakeReportRequest,
        kind: ControlRequestKind,
    ) {
        let Ok(body) = serde_json::to_vec(&report) else {
            return;
        };
        if self
            .known_admissions
            .get(admission_id)
            .is_some_and(|n| n.expires_at.is_none())
            || self.cancelled_admissions.contains_key(admission_id)
        {
            return;
        }
        let path = format!("/relay/admissions/{admission_id}/handshakes");
        let _ = self.send_control_request(b"POST", &path, &[], Some(body), kind);
    }

    // ------------------------------------------------------------------------
    // Application Commands
    // ------------------------------------------------------------------------

    fn process_commands(&mut self) {
        let cmds = lock_recover(&self.shared.cmds).take_all();
        for cmd in cmds {
            match cmd {
                DeviceCmd::Snapshot { session, reply } => {
                    let conn = match session {
                        None => Some(&self.outer),
                        Some(SessionHandleId::Outbound(id)) => self
                            .outbound_sessions
                            .get(&id)
                            .and_then(|s| s.conn.as_ref()),
                        Some(SessionHandleId::Origin(id)) => {
                            self.origin_sessions.get(&id).map(|s| &s.conn)
                        }
                    };
                    if let Some(conn) = conn {
                        let _ = reply.send(ConnectionSnapshot::capture(conn, false));
                    }
                }
                DeviceCmd::Request {
                    request,
                    reply,
                    deadline,
                } => {
                    if Instant::now() >= deadline {
                        let _ = reply.send(Err(Error::Timeout("HTTP/3 request")));
                        continue;
                    }
                    let (parts, body) = request.into_parts();
                    let headers: Vec<_> = parts
                        .headers
                        .iter()
                        .map(|(k, v)| (k.as_str().as_bytes(), v.as_bytes()))
                        .collect();
                    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
                    if let Err(e) = self.send_control_request(
                        parts.method.as_str().as_bytes(),
                        path,
                        &headers,
                        Some(body),
                        ControlRequestKind::Request {
                            reply: reply.clone(),
                            headers: http::HeaderMap::new(),
                            deadline,
                        },
                    ) {
                        let _ = reply.send(Err(e));
                    }
                }
                DeviceCmd::ServeService {
                    service_id,
                    capabilities,
                    reply,
                } => {
                    if service_id != self.config.device_service_id {
                        let _ = reply.send(Err(Error::InvalidConfig(
                            "origin service must match the bound device_service_id".into(),
                        )));
                        continue;
                    }
                    let path = format!("/services/{service_id}/relay");
                    let res = self.send_control_request(
                        b"PUT",
                        &path,
                        &[],
                        (!capabilities.is_empty()).then(|| {
                            serde_json::json!({"capabilities": capabilities})
                                .to_string()
                                .into_bytes()
                        }),
                        ControlRequestKind::ServeService {
                            service_id,
                            capabilities,
                            reply: reply.clone(),
                        },
                    );
                    if let Err(e) = res {
                        let _ = reply.send(Err(e));
                    }
                }
                DeviceCmd::UnserveService { service_id, reply } => {
                    let path = format!("/services/{service_id}/relay");
                    let res = self.send_control_request(
                        b"DELETE",
                        &path,
                        &[],
                        None,
                        ControlRequestKind::UnserveService {
                            service_id,
                            reply: reply.clone(),
                        },
                    );
                    if let Err(e) = res {
                        let _ = reply.send(Err(e));
                    }
                }
                DeviceCmd::Admit {
                    service_id,
                    required,
                    body,
                    reply,
                } => {
                    if reply.cancelled() {
                        continue;
                    }
                    let path = format!("/services/{service_id}/routes");
                    let res = self.send_control_request(
                        b"POST",
                        &path,
                        &[(b"accept", b"application/x-ndjson")],
                        body,
                        ControlRequestKind::Admit {
                            service_id,
                            required,
                            ndjson: false,
                            reply: reply.clone(),
                        },
                    );
                    if let Err(e) = res {
                        reply.send(Err(e));
                    }
                }
                DeviceCmd::CancelAdmission {
                    admission_id,
                    reply,
                } => {
                    let path = format!("/relay/admissions/{admission_id}");
                    let res = self.send_control_request(
                        b"DELETE",
                        &path,
                        &[],
                        None,
                        ControlRequestKind::CancelAdmission {
                            admission_id,
                            reply: reply.clone(),
                        },
                    );
                    if let Err(e) = res {
                        let _ = reply.send(Err(e));
                    }
                }
                DeviceCmd::Dial {
                    admission,
                    alpn,
                    options,
                    reply,
                } => {
                    self.start_outbound_dial(*admission, alpn, options, reply);
                }
                DeviceCmd::OpenStream { session_id, reply } => {
                    self.handle_open_stream(session_id, reply);
                }
                DeviceCmd::MigratePath {
                    session_id,
                    target,
                    deadline,
                    reply,
                } => {
                    self.handle_migrate_path(session_id, target, deadline, reply);
                }
                DeviceCmd::ActivePath { session_id, reply } => {
                    self.handle_active_path(session_id, reply);
                }
                DeviceCmd::PathHealth { session_id, reply } => {
                    self.handle_path_health(session_id, reply);
                }
                DeviceCmd::CloseSession { session_id } => match session_id {
                    SessionHandleId::Outbound(id) => {
                        if let Some(sess) = self.outbound_sessions.get_mut(&id) {
                            if let Some(ref mut conn) = sess.conn {
                                let _ = conn.close(true, 0, b"closed");
                            }
                        }
                    }
                    SessionHandleId::Origin(id) => {
                        if let Some(sess) = self.origin_sessions.get_mut(&id) {
                            let _ = sess.conn.close(true, 0, b"closed");
                        }
                    }
                },
            }
        }
    }

    fn handle_open_stream(
        &mut self,
        session_id: SessionHandleId,
        reply: mpsc::SyncSender<Result<RelayStream>>,
    ) {
        match session_id {
            SessionHandleId::Outbound(id) => {
                let Some(sess) = self.outbound_sessions.get_mut(&id) else {
                    let _ = reply.send(Err(Error::Closed("caller session is closed".into())));
                    return;
                };
                if sess.streams.len() >= MAX_STREAMS_PER_SESSION {
                    let _ = reply.send(Err(Error::Quic(
                        "maximum concurrent streams reached on session".into(),
                    )));
                    return;
                }
                let sid = sess.next_client_stream_id;
                sess.next_client_stream_id = sess.next_client_stream_id.saturating_add(4);
                sess.path_health.last_app_activity = Instant::now();
                let inner = StreamInner::new(sid, self.shared.wake.clone());
                sess.streams.insert(
                    sid,
                    TrackedStream {
                        inner: inner.clone(),
                    },
                );
                let _ = reply.send(Ok(RelayStream::new(inner)));
            }
            SessionHandleId::Origin(id) => {
                let Some(sess) = self.origin_sessions.get_mut(&id) else {
                    let _ = reply.send(Err(Error::Closed("origin session is closed".into())));
                    return;
                };
                if sess.streams.len() >= MAX_STREAMS_PER_SESSION {
                    let _ = reply.send(Err(Error::Quic(
                        "maximum concurrent streams reached on session".into(),
                    )));
                    return;
                }
                let sid = sess.next_server_stream_id;
                sess.next_server_stream_id = sess.next_server_stream_id.saturating_add(4);
                let inner = StreamInner::new(sid, self.shared.wake.clone());
                sess.streams.insert(
                    sid,
                    TrackedStream {
                        inner: inner.clone(),
                    },
                );
                let _ = reply.send(Ok(RelayStream::new(inner)));
            }
        }
    }

    fn handle_migrate_path(
        &mut self,
        session_id: SessionHandleId,
        target: SocketAddr,
        deadline: Instant,
        reply: mpsc::SyncSender<Result<()>>,
    ) {
        let SessionHandleId::Outbound(id) = session_id else {
            let _ = reply.send(Err(Error::InvalidConfig(
                "only caller sessions can initiate QUIC path migration".into(),
            )));
            return;
        };
        self.replenish_outbound_scids(id);
        let Some(sess) = self.outbound_sessions.get_mut(&id) else {
            let _ = reply.send(Err(Error::Closed("caller session is closed".into())));
            return;
        };
        if sess.state != OutboundState::Established {
            let _ = reply.send(Err(Error::Quic(
                "caller session is not established yet".into(),
            )));
            return;
        }
        if sess.pending_migration.is_some() {
            let _ = reply.send(Err(Error::Quic(
                "another path migration is already in progress".into(),
            )));
            return;
        }
        let Some(ref mut conn) = sess.conn else {
            let _ = reply.send(Err(Error::Quic(
                "caller session has no QUIC transport yet".into(),
            )));
            return;
        };
        if conn.is_path_validated(self.local_addr, target) == Ok(true) {
            match conn.migrate(self.local_addr, target) {
                Ok(_) => {
                    let _ = reply.send(Ok(()));
                }
                Err(e) => {
                    let _ = reply.send(Err(Error::Quic(format!("QUIC migrate failed: {e}"))));
                }
            }
            return;
        }
        match conn.probe_path(self.local_addr, target) {
            Ok(_) => {
                sess.pending_migration = Some(PendingMigration {
                    target,
                    deadline,
                    reply,
                });
            }
            Err(e) => {
                let _ = reply.send(Err(Error::Quic(format!("QUIC probe_path failed: {e}"))));
            }
        }
    }

    fn handle_active_path(
        &self,
        session_id: SessionHandleId,
        reply: mpsc::SyncSender<Result<(SocketAddr, SocketAddr)>>,
    ) {
        let active = match session_id {
            SessionHandleId::Outbound(id) => self.outbound_sessions.get(&id).and_then(|s| {
                s.conn.as_ref().and_then(|c| {
                    c.path_stats()
                        .find(|p| p.active)
                        .map(|p| (p.local_addr, p.peer_addr))
                })
            }),
            SessionHandleId::Origin(id) => self.origin_sessions.get(&id).and_then(|s| {
                s.conn
                    .path_stats()
                    .find(|p| p.active)
                    .map(|p| (p.local_addr, p.peer_addr))
            }),
        };
        match active {
            Some(pair) => {
                let _ = reply.send(Ok(pair));
            }
            None => {
                let _ = reply.send(Err(Error::Closed("session has no active path".into())));
            }
        }
    }

    fn handle_path_health(
        &self,
        session_id: SessionHandleId,
        reply: mpsc::SyncSender<Result<PathHealthSnapshot>>,
    ) {
        let now = Instant::now();
        let snap = match session_id {
            SessionHandleId::Outbound(id) => self.outbound_sessions.get(&id).and_then(|s| {
                let conn = s.conn.as_ref()?;
                let active_path = conn
                    .path_stats()
                    .find(|p| p.active)
                    .map(|p| (p.local_addr, p.peer_addr))?;
                let relay_ep = s.admission.relay_endpoint;
                let mut relay_recv = 0u64;
                let mut direct_recv = 0u64;
                for p in conn.path_stats() {
                    if p.peer_addr == relay_ep {
                        relay_recv = relay_recv.saturating_add(p.recv as u64);
                    } else if p.peer_addr != self.config.broker_addr {
                        direct_recv = direct_recv.saturating_add(p.recv as u64);
                    }
                }
                let direct_trusted = s
                    .path_health
                    .trust_best_direct_until
                    .is_some_and(|until| until > now);
                let relay_data_healthy = s
                    .path_health
                    .last_relay_quic_recv
                    .is_some_and(|t| now.saturating_duration_since(t) < RELAY_FRESHNESS_TTL)
                    && conn.is_path_validated(self.local_addr, relay_ep) == Ok(true);
                let direct_data_healthy = s
                    .path_health
                    .last_direct_quic_recv
                    .is_some_and(|t| now.saturating_duration_since(t) < RELAY_FRESHNESS_TTL);
                Some(PathHealthSnapshot {
                    active_path,
                    active_is_relay: active_path.1 == relay_ep,
                    best_direct: s.path_health.best_direct,
                    direct_trusted,
                    relay_data_healthy,
                    direct_data_healthy,
                    relay_quic_recv_packets: relay_recv,
                    direct_quic_recv_packets: direct_recv,
                })
            }),
            SessionHandleId::Origin(id) => self.origin_sessions.get(&id).and_then(|s| {
                let active_path = s
                    .conn
                    .path_stats()
                    .find(|p| p.active)
                    .map(|p| (p.local_addr, p.peer_addr))?;
                let mut relay_recv = 0u64;
                let mut direct_recv = 0u64;
                for p in s.conn.path_stats() {
                    if p.local_addr == self.config.broker_addr {
                        relay_recv = relay_recv.saturating_add(p.recv as u64);
                    } else {
                        direct_recv = direct_recv.saturating_add(p.recv as u64);
                    }
                }
                let active_is_relay = active_path.0 == self.config.broker_addr;
                let best_direct = if !active_is_relay {
                    Some(active_path.1)
                } else {
                    None
                };
                let relay_data_healthy = s
                    .last_relay_quic_recv
                    .is_some_and(|t| now.saturating_duration_since(t) < RELAY_FRESHNESS_TTL);
                let direct_data_healthy = s
                    .last_direct_quic_recv
                    .is_some_and(|t| now.saturating_duration_since(t) < RELAY_FRESHNESS_TTL);
                Some(PathHealthSnapshot {
                    active_path,
                    active_is_relay,
                    best_direct,
                    direct_trusted: !active_is_relay && direct_data_healthy,
                    relay_data_healthy,
                    direct_data_healthy,
                    relay_quic_recv_packets: relay_recv,
                    direct_quic_recv_packets: direct_recv,
                })
            }),
        };
        match snap {
            Some(s) => {
                let _ = reply.send(Ok(s));
            }
            None => {
                let _ = reply.send(Err(Error::Closed("session has no active path".into())));
            }
        }
    }

    fn replenish_outbound_scids(&mut self, id: u64) {
        let Some(sess) = self.outbound_sessions.get_mut(&id) else {
            return;
        };
        let Some(conn) = sess.conn.as_mut() else {
            return;
        };
        let mut added = Vec::new();
        while conn.scids_left() > 0 {
            let Ok(cid) = device_cid(self.local_device_id) else {
                break;
            };
            if conn
                .new_scid(
                    &quiche::ConnectionId::from_ref(&cid.cid),
                    cid.reset_token,
                    false,
                )
                .is_err()
            {
                break;
            }
            sess.local_scids.push(cid.cid.clone());
            added.push(cid.cid);
        }
        for scid in added {
            self.register_cid_route(scid, RouteTarget::Outbound(id));
        }
    }

    // ------------------------------------------------------------------------
    // Outbound Caller Dialing (Direct-First + Fresh Relayed Fallback)
    // ------------------------------------------------------------------------

    fn start_outbound_dial(
        &mut self,
        admission: Admission,
        alpn: Vec<u8>,
        options: DialPlan,
        reply: mpsc::SyncSender<Result<AdmissionSession>>,
    ) {
        if admission
            .expires_at
            .is_some_and(|exp| exp <= now_unix_secs())
        {
            let _ = reply.send(Err(Error::Closed("admission has expired".into())));
            return;
        }
        let now = Instant::now();
        if admission.discovery_secret.is_some() {
            self.register_caller_discovery(&admission);
        }

        let direct_timeout = options
            .direct_timeout
            .unwrap_or(self.config.timeouts.direct_dial);
        let relay_timeout = options
            .relay_timeout
            .unwrap_or(self.config.timeouts.relay_dial);

        let effective_strategy =
            if self.carrier.is_some() && options.strategy == DialStrategy::DirectFirstThenRelay {
                DialStrategy::RelayOnly
            } else {
                options.strategy
            };

        match effective_strategy {
            DialStrategy::RelayOnly => {
                let relay_ep = admission.relay_endpoint;
                let id = self.alloc_session_id();
                match self.build_outbound_conn(
                    admission,
                    alpn,
                    options,
                    AdmissionPath::Relay,
                    relay_ep,
                    false,
                    relay_timeout,
                    reply.clone(),
                ) {
                    Ok(outbound) => {
                        let scids = outbound.local_scids.clone();
                        for scid in scids {
                            self.register_cid_route(scid, RouteTarget::Outbound(id));
                        }
                        self.outbound_sessions.insert(id, outbound);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                }
            }
            DialStrategy::DirectFirstThenRelay | DialStrategy::DirectOnly => {
                let fallback_to_relay = options.strategy == DialStrategy::DirectFirstThenRelay;
                if let Some(disc) = self.caller_discovery.get_mut(&admission.admission_id) {
                    disc.direct_eligible = true;
                }
                let discovered_origin = self.drain_held_discovery_pings_for(
                    &admission.admission_id,
                    DiscoveryPacketKind::OriginPing,
                );

                // If a verified peer-first OriginPing already revealed Origin's real direct
                // source (possibly NAT-translated vs `direct_endpoint`), start QUIC directly.
                // With competing origins, wait for a fresh response to this dial.
                if let Some(origin_addr) = discovered_origin
                    .filter(|_| admission.direct_candidates.len() <= 1)
                    .filter(|&a| self.is_valid_direct_candidate(a, Some(admission.relay_endpoint)))
                {
                    let id = self.alloc_session_id();
                    match self.build_outbound_conn(
                        admission,
                        alpn,
                        options,
                        AdmissionPath::Direct,
                        origin_addr,
                        fallback_to_relay,
                        direct_timeout,
                        reply.clone(),
                    ) {
                        Ok(outbound) => {
                            let scids = outbound.local_scids.clone();
                            for scid in scids {
                                self.register_cid_route(scid, RouteTarget::Outbound(id));
                            }
                            self.outbound_sessions.insert(id, outbound);
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                    return;
                }

                let valid_hint = admission
                    .direct_endpoint
                    .filter(|&a| self.is_valid_direct_candidate(a, Some(admission.relay_endpoint)));

                if let Some(hint) = valid_hint {
                    if admission.discovery_secret.is_some() {
                        // Run bounded authenticated TKD1 discovery on this same socket BEFORE
                        // sending a QUIC Initial to the direct candidate.
                        let discovery_window = (direct_timeout / 2)
                            .clamp(Duration::from_millis(180), Duration::from_millis(450))
                            .min(direct_timeout);
                        let id = self.alloc_session_id();
                        let adm_id = admission.admission_id.clone();
                        let mut predial = PreDialDiscovery {
                            hint_target: hint,
                            probes_sent: 0,
                            next_probe_at: now,
                            discovery_deadline: now + discovery_window,
                            total_direct_deadline: now + direct_timeout,
                            sent_nonces: HashMap::new(),
                        };
                        // Probe distinct endpoints within the same time budget. Every
                        // address passes the ordinary direct path checks before send.
                        for target in std::iter::once(hint)
                            .chain(
                                admission
                                    .direct_candidates
                                    .iter()
                                    .map(|(addr, _)| *addr)
                                    .filter(|addr| *addr != hint),
                            )
                            .take(MAX_SENT_DISCOVERY_NONCES)
                        {
                            if let Some(nonce) =
                                self.send_caller_discovery_ping(&adm_id, target, Some(id), now)
                            {
                                predial.probes_sent = 1;
                                predial.next_probe_at = now + DISCOVERY_PING_INTERVAL;
                                predial.sent_nonces.insert(nonce, target);
                            }
                        }
                        let mut path_health = PathHealth::new(now, options.strategy);
                        path_health.best_direct = Some(hint);
                        self.outbound_sessions.insert(
                            id,
                            OutboundAdmissionConn {
                                admission,
                                alpn,
                                options,
                                path: AdmissionPath::Direct,
                                target_addr: hint,

                                local_scids: Vec::new(),
                                initial_dcid: Vec::new(),
                                conn: None,
                                predial: Some(predial),
                                confirmed_1rtt: false,
                                fallback_to_relay,
                                local_verdict: Arc::new(OnceLock::new()),
                                attempt_deadline: now + direct_timeout,
                                state: OutboundState::Discovering,
                                reply: Some(reply),
                                pending_migration: None,
                                path_health,
                                session_shared: AdmissionSessionShared::new(),
                                next_client_stream_id: 0,
                                streams: HashMap::new(),
                            },
                        );
                        return;
                    }

                    // No discovery secret (legacy broker): fall straight through to direct QUIC.
                    let id = self.alloc_session_id();
                    match self.build_outbound_conn(
                        admission,
                        alpn,
                        options,
                        AdmissionPath::Direct,
                        hint,
                        fallback_to_relay,
                        direct_timeout,
                        reply.clone(),
                    ) {
                        Ok(outbound) => {
                            let scids = outbound.local_scids.clone();
                            for scid in scids {
                                self.register_cid_route(scid, RouteTarget::Outbound(id));
                            }
                            self.outbound_sessions.insert(id, outbound);
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                } else if fallback_to_relay {
                    // Tailscale Case 2: no direct candidate hint yet -> establish immediately on
                    // the known usable actual UDP relay flow while keeping caller discovery active
                    // so a subsequent OriginPing can upgrade this live session to direct.
                    let relay_ep = admission.relay_endpoint;
                    let id = self.alloc_session_id();
                    match self.build_outbound_conn(
                        admission,
                        alpn,
                        options,
                        AdmissionPath::Relay,
                        relay_ep,
                        false,
                        relay_timeout,
                        reply.clone(),
                    ) {
                        Ok(outbound) => {
                            let scids = outbound.local_scids.clone();
                            for scid in scids {
                                self.register_cid_route(scid, RouteTarget::Outbound(id));
                            }
                            self.outbound_sessions.insert(id, outbound);
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                } else {
                    let _ = reply.send(Err(Error::InvalidConfig(
                        "admission has no direct_endpoint".into(),
                    )));
                }
            }
        }
    }

    fn promote_predial_to_direct_quic(&mut self, id: u64, target: SocketAddr, now: Instant) {
        let Some(mut old) = self.outbound_sessions.remove(&id) else {
            return;
        };
        if old.state != OutboundState::Discovering {
            self.outbound_sessions.insert(id, old);
            return;
        }
        let Some(reply) = old.reply.take() else {
            return;
        };
        let remaining = old
            .predial
            .as_ref()
            .map_or(Duration::from_millis(250), |pd| {
                pd.total_direct_deadline.saturating_duration_since(now)
            })
            .max(Duration::from_millis(150));
        match self.build_outbound_conn(
            old.admission,
            old.alpn,
            old.options,
            AdmissionPath::Direct,
            target,
            old.fallback_to_relay,
            remaining,
            reply.clone(),
        ) {
            Ok(fresh) => {
                let scids = fresh.local_scids.clone();
                for scid in scids {
                    self.register_cid_route(scid, RouteTarget::Outbound(id));
                }
                self.outbound_sessions.insert(id, fresh);
            }
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    fn start_auto_direct_upgrade_probe(&mut self, id: u64, candidate: SocketAddr, now: Instant) {
        self.replenish_outbound_scids(id);
        let Some(sess) = self.outbound_sessions.get_mut(&id) else {
            return;
        };
        if sess.state != OutboundState::Established
            || !sess.path_health.auto_enabled
            || sess.pending_migration.is_some()
            || sess.path_health.direct_upgrade_probe.is_some()
        {
            return;
        }
        let Some(ref mut conn) = sess.conn else {
            return;
        };
        let recv_before = path_recv_packets(conn, self.local_addr, candidate);
        if conn.probe_path(self.local_addr, candidate).is_ok() {
            sess.path_health.direct_upgrade_probe = Some(PathProbe {
                target: candidate,
                recv_before,
                deadline: now + DIRECT_UPGRADE_PROBE_TIMEOUT,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_outbound_conn(
        &self,
        admission: Admission,
        alpn: Vec<u8>,
        mut options: DialPlan,
        path: AdmissionPath,
        target_addr: SocketAddr,
        fallback_to_relay: bool,
        timeout: Duration,
        reply: mpsc::SyncSender<Result<AdmissionSession>>,
    ) -> Result<OutboundAdmissionConn> {
        let now = Instant::now();
        let target_addr = match path {
            AdmissionPath::Relay => admission.relay_endpoint,
            AdmissionPath::Direct => target_addr,
        };
        let mut admission = admission;
        if path == AdmissionPath::Direct {
            if let Some((_, route)) = admission
                .direct_candidates
                .iter()
                .find(|(addr, _)| *addr == target_addr)
            {
                // A subsequent relay retry must reach the same origin if it already claimed.
                admission.origin_device_service_id = *route;
            }
        } else {
            admission
                .relay_routes
                .retain(|route| *route != admission.origin_device_service_id);
        }
        let fallback_to_relay = fallback_to_relay
            || (path == AdmissionPath::Relay && !admission.relay_routes.is_empty());
        let local_scid = bootstrap_scid(self.local_device_id, admission.origin_device_service_id)?;
        let idle_ms = self.config.timeouts.idle_timeout.as_millis() as u64;
        let client_id = options
            .client_identity_override
            .as_ref()
            .unwrap_or(&self.config.device_identity);
        let local_verdict = Arc::new(OnceLock::new());
        let peer_check = self.config.handshake_verifier.clone().map(|verify| {
            let admission_id = admission.admission_id.clone();
            let service_id = admission.service_id.clone();
            let local_verdict = local_verdict.clone();
            Box::new(move |cert_der: &[u8], chain_der: &[Vec<u8>]| {
                record_refusal(
                    &local_verdict,
                    verify(&HandshakePeer {
                        role: AdmissionRole::Caller,
                        admission_id: &admission_id,
                        service_id: &service_id,
                        path,
                        remote_addr: target_addr,
                        cert_der,
                        chain_der,
                        auth_context: None,
                    }),
                )
            }) as PeerCertCheck
        });
        let mut cfg = build_admission_client_quic_config(
            client_id,
            admission.origin_spki,
            peer_check,
            &alpn,
            idle_ms,
            4,
            MAX_STREAMS_PER_SESSION as u64,
            16,
        )?;
        let ticket = options.ticket.take().filter(|ticket| {
            self.config.handshake_verifier.is_none() && ticket.origin == admission.origin_spki
        });
        if ticket.is_some() && !options.prefix.is_empty() {
            cfg.enable_early_data();
        }
        let mut conn = quiche::connect(
            Some(&admission.hostname),
            &quiche::ConnectionId::from_ref(&local_scid),
            self.local_addr,
            target_addr,
            &mut cfg,
        )
        .map_err(|e| Error::Quic(format!("failed to create admission QUIC client: {e}")))?;
        if let Some(ticket) = ticket {
            // An unusable ticket leaves quiche on the normal handshake path.
            let _ = conn.set_session(&ticket.bytes);
        }
        let initial_dcid = conn.destination_id().as_ref().to_vec();
        let mut path_health = PathHealth::new(now, options.strategy);
        if self.carrier.is_some() {
            path_health.auto_enabled = false;
        }
        if path == AdmissionPath::Direct {
            path_health.best_direct = Some(target_addr);
        } else if path_health.auto_enabled {
            path_health.next_bg_discovery_at =
                Some(now + Duration::from_millis(BG_DISCOVERY_BACKOFF_BASE_MS));
        }

        Ok(OutboundAdmissionConn {
            admission,
            alpn,
            options,
            path,
            target_addr,

            local_scids: vec![local_scid],
            initial_dcid,
            conn: Some(conn),
            predial: None,
            confirmed_1rtt: false,
            fallback_to_relay,
            local_verdict,
            attempt_deadline: now + timeout,
            state: OutboundState::Handshaking,
            reply: Some(reply),
            pending_migration: None,
            path_health,
            session_shared: AdmissionSessionShared::new(),
            next_client_stream_id: 0,
            streams: HashMap::new(),
        })
    }

    fn retire_cid_routes(
        conn: &mut quiche::Connection,
        local_scids: &mut Vec<Vec<u8>>,
        routes: &mut HashMap<Vec<u8>, RouteTarget>,
    ) {
        while let Some(cid) = conn.retired_scid_next() {
            local_scids.retain(|used| used.as_slice() != cid.as_ref());
            routes.remove(cid.as_ref());
        }
    }

    fn pump_outbound_sessions(&mut self, now: Instant) {
        enum OutboundAction {
            PromoteDirect(u64, SocketAddr),
            FallbackToRelay(u64),
            Remove(u64, Error),
        }

        let mut actions: Vec<OutboundAction> = Vec::new();
        let mut need_scid_replenish: Vec<u64> = Vec::new();
        let mut outbound_app_tx = false;
        let mut outbound_app_rx = false;

        for (&id, sess) in &mut self.outbound_sessions {
            if let Some(conn) = &mut sess.conn {
                Self::retire_cid_routes(conn, &mut sess.local_scids, &mut self.cid_routes);
                if conn.is_established()
                    && sess.confirmed_1rtt
                    && self.config.handshake_verifier.is_none()
                    && sess.session_shared.ticket.get().is_none()
                {
                    if let Some(raw) = conn.session().filter(|raw| !raw.is_empty()) {
                        let _ = sess.session_shared.ticket.set(Mutex::new(Some(PeerTicket {
                            origin: sess.admission.origin_spki,
                            bytes: Zeroizing::new(raw.to_vec()),
                        })));
                    }
                }
            }
            match sess.state {
                OutboundState::Discovering => {
                    let Some(ref pd) = sess.predial else {
                        actions.push(OutboundAction::Remove(
                            id,
                            Error::Quic("missing pre-dial discovery state".into()),
                        ));
                        continue;
                    };
                    if sess
                        .admission
                        .expires_at
                        .is_some_and(|exp| exp <= now_unix_secs())
                    {
                        actions.push(OutboundAction::Remove(
                            id,
                            Error::Closed("admission expired during discovery".into()),
                        ));
                    } else if now >= pd.discovery_deadline {
                        if sess.fallback_to_relay {
                            // Direct discovery timed out: fall back promptly to a fresh relayed
                            // handshake (which can still upgrade to direct if a candidate proves
                            // itself later).
                            actions.push(OutboundAction::FallbackToRelay(id));
                        } else if now < pd.total_direct_deadline {
                            // DirectOnly: fall through to regular QUIC Initial for the remaining
                            // direct budget before timing out.
                            actions.push(OutboundAction::PromoteDirect(id, pd.hint_target));
                        } else {
                            actions.push(OutboundAction::Remove(
                                id,
                                Error::Timeout("direct admission peer discovery"),
                            ));
                        }
                    }
                }
                OutboundState::Handshaking => {
                    let Some(ref mut conn) = sess.conn else {
                        actions.push(OutboundAction::Remove(
                            id,
                            Error::Quic("missing QUIC connection during handshake".into()),
                        ));
                        continue;
                    };
                    if sess.local_verdict.get() == Some(&HandshakeVerdict::Ignore) {
                        // Dropped without a word: nothing is sent, and no relay retry.
                        actions.push(OutboundAction::Remove(
                            id,
                            Error::HandshakeRejected {
                                by_peer: false,
                                alert: None,
                            },
                        ));
                    } else if conn.is_established() && sess.confirmed_1rtt {
                        // Verify ALPN and pinned origin SPKI (defense-in-depth).
                        let alpn_ok = conn.application_proto() == sess.alpn.as_slice();
                        let cert_der = conn.peer_cert().map(ToOwned::to_owned);
                        let spki_ok = cert_der
                            .as_deref()
                            .and_then(|d| spki_sha256(d).ok())
                            .is_some_and(|actual| {
                                constant_time_eq_32(&actual, &sess.admission.origin_spki)
                            });

                        if !alpn_ok {
                            actions.push(OutboundAction::Remove(
                                id,
                                Error::Tls(format!(
                                    "inner ALPN mismatch: expected {:?}, negotiated {:?}",
                                    String::from_utf8_lossy(&sess.alpn),
                                    String::from_utf8_lossy(conn.application_proto())
                                )),
                            ));
                            continue;
                        }
                        if !spki_ok {
                            actions.push(OutboundAction::Remove(
                                id,
                                Error::Tls(
                                    "origin certificate SPKI did not match admission pin".into(),
                                ),
                            ));
                            continue;
                        }

                        let Some(peer_cert_der) = cert_der else {
                            actions.push(OutboundAction::Remove(
                                id,
                                Error::Tls("missing verified origin peer certificate".into()),
                            ));
                            continue;
                        };
                        let info = AdmissionSessionInfo {
                            role: AdmissionRole::Caller,
                            session_mode: SessionMode::PeerE2e,
                            listener_kind: ListenerKind::PeerE2eQuic,
                            protocol: None,
                            admission_id: sess.admission.admission_id.clone(),
                            hostname: sess.admission.hostname.clone(),
                            service_id: sess.admission.service_id.clone(),
                            membership_id: sess.admission.membership_id.clone(),
                            path: sess.path,
                            connection_ref: make_connection_ref(
                                sess.path,
                                self.local_addr,
                                &sess.initial_dcid,
                            ),
                            peer_addr: sess.target_addr,
                            local_addr: self.local_addr,
                            broker_direct_endpoint: sess.admission.direct_endpoint,
                            peer_spki: sess.admission.origin_spki,
                            peer_cert_der,
                            negotiated_alpn: conn.application_proto().to_vec(),
                            subject: None,
                            auth_context: None,
                            expires_at: sess.admission.expires_at,
                        };
                        sess.session_shared.early_accepted.store(
                            conn.early_data_reason() == SSL_EARLY_DATA_ACCEPTED,
                            Ordering::Release,
                        );
                        sess.options.ticket = None;
                        sess.options.prefix = Zeroizing::new(Vec::new());
                        sess.session_shared
                            .handshake_complete
                            .store(true, Ordering::Release);
                        sess.session_shared.confirmed.store(true, Ordering::Release);
                        sess.state = OutboundState::Established;
                        sess.path_health.last_app_activity = now;
                        if sess.path == AdmissionPath::Direct {
                            sess.path_health.best_direct = Some(sess.target_addr);
                            sess.path_health.trust_best_direct_until =
                                Some(now + TRUST_UDP_ADDR_DURATION);
                            sess.path_health.last_direct_quic_recv = Some(now);
                            sess.path_health.next_direct_check_at =
                                now + DIRECT_LIVENESS_PROBE_INTERVAL;
                            sess.path_health.next_relay_check_at = now + Duration::from_millis(300);
                        } else {
                            sess.path_health.last_relay_quic_recv = Some(now);
                            if sess.path_health.auto_enabled {
                                sess.path_health.next_bg_discovery_at =
                                    Some(now + Duration::from_millis(BG_DISCOVERY_BACKOFF_BASE_MS));
                            }
                        }
                        if conn.scids_left() > 0 {
                            need_scid_replenish.push(id);
                        }
                        if let Some(reply) = sess.reply.take() {
                            let _ = reply.send(Ok(AdmissionSession {
                                owned_endpoint: None,
                                id: SessionHandleId::Outbound(id),
                                info,
                                device: self.shared.clone(),
                                shared: sess.session_shared.clone(),
                            }));
                        }
                    } else if conn.is_closed() || conn.is_draining() {
                        let err = if sess.path == AdmissionPath::Relay
                            && conn.peer_error().is_some_and(|e| {
                                !e.is_app
                                    && e.error_code == 0x02
                                    && e.reason == b"route_unavailable"
                            }) {
                            Error::RouteUnavailable
                        } else {
                            classify_handshake_close("admission caller handshake", conn)
                        };
                        // A refusal by this endpoint's verifier is final: the relay path
                        // reaches the same peer.
                        if sess.local_verdict.get().is_none()
                            && sess.fallback_to_relay
                            && sess
                                .admission
                                .expires_at
                                .is_none_or(|exp| exp > now_unix_secs())
                        {
                            actions.push(OutboundAction::FallbackToRelay(id));
                        } else {
                            actions.push(OutboundAction::Remove(id, err));
                        }
                    } else if now >= sess.attempt_deadline {
                        if sess.fallback_to_relay
                            && sess
                                .admission
                                .expires_at
                                .is_none_or(|exp| exp > now_unix_secs())
                        {
                            actions.push(OutboundAction::FallbackToRelay(id));
                        } else {
                            let label = match sess.path {
                                AdmissionPath::Direct => "direct admission QUIC handshake",
                                AdmissionPath::Relay => "relayed admission QUIC handshake",
                            };
                            actions.push(OutboundAction::Remove(id, Error::Timeout(label)));
                        }
                    }
                }
                OutboundState::Established => {
                    let Some(ref mut conn) = sess.conn else {
                        actions.push(OutboundAction::Remove(
                            id,
                            Error::Quic("missing QUIC connection on established session".into()),
                        ));
                        continue;
                    };
                    if conn.scids_left() > 0 {
                        need_scid_replenish.push(id);
                    }
                    // Drain quiche path events and advance any explicit caller path migration.
                    sess.session_shared.monitor.collect_events(conn);
                    if let Some(pending) = sess.pending_migration.take() {
                        if conn.is_path_validated(self.local_addr, pending.target) == Ok(true) {
                            let res = conn
                                .migrate(self.local_addr, pending.target)
                                .map(|_| {
                                    if pending.target != sess.admission.relay_endpoint {
                                        sess.path_health.best_direct = Some(pending.target);
                                        sess.path_health.trust_best_direct_until =
                                            Some(now + TRUST_UDP_ADDR_DURATION);
                                        sess.path_health.consecutive_direct_misses = 0;
                                        sess.path_health.next_direct_check_at =
                                            now + DIRECT_LIVENESS_PROBE_INTERVAL;
                                    } else {
                                        sess.path_health.trust_best_direct_until = None;
                                    }
                                })
                                .map_err(|e| Error::Quic(format!("QUIC migrate failed: {e}")));
                            let _ = pending.reply.send(res);
                        } else if now >= pending.deadline {
                            let _ = pending
                                .reply
                                .send(Err(Error::Timeout("QUIC path validation")));
                        } else {
                            sess.pending_migration = Some(pending);
                        }
                    }

                    // Accept origin-initiated bidirectional streams (id % 4 == 1).
                    let readable: Vec<u64> = conn.readable().collect();
                    if !readable.is_empty() {
                        sess.path_health.last_app_activity = now;
                    }
                    for sid in readable {
                        if !sess.streams.contains_key(&sid) {
                            if sid % 4 == 1 && sess.streams.len() < MAX_STREAMS_PER_SESSION {
                                let s_inner = StreamInner::new(sid, self.shared.wake.clone());
                                sess.streams.insert(
                                    sid,
                                    TrackedStream {
                                        inner: s_inner.clone(),
                                    },
                                );
                                let mut incoming =
                                    lock_recover(&sess.session_shared.incoming_streams);
                                incoming.push_back(RelayStream::new(s_inner));
                                sess.session_shared.streams_cv.notify_one();
                            } else {
                                let _ = conn.stream_shutdown(sid, quiche::Shutdown::Read, 0x300);
                                let _ = conn.stream_shutdown(sid, quiche::Shutdown::Write, 0x300);
                            }
                        }
                    }
                    let mut stream_sent_activity = false;
                    sess.streams.retain(|&sid, tracked| {
                        let cap_before = conn.stream_capacity(sid).ok();
                        let act = tracked.inner.pump_with_activity(conn);
                        let cap_after = conn.stream_capacity(sid).ok();
                        if cap_before != cap_after || act.sent_app {
                            stream_sent_activity = true;
                        }
                        if act.sent_app {
                            outbound_app_tx = true;
                        }
                        if act.recv_app {
                            outbound_app_rx = true;
                        }
                        act.keep
                    });
                    if stream_sent_activity {
                        sess.path_health.last_app_activity = now;
                    }

                    // Tailscale `addrForSendLocked`-adapted send-path controller (automatic
                    // `DirectFirstThenRelay` sessions only; never touches `RelayOnly`/`DirectOnly`
                    // or explicit `migrate_to_path` calls).
                    if sess.path_health.auto_enabled
                        && sess.pending_migration.is_none()
                        && !conn.is_closed()
                        && !conn.is_draining()
                    {
                        let relay_ep = sess.admission.relay_endpoint;
                        let active_peer = conn.path_stats().find(|p| p.active).map(|p| p.peer_addr);
                        let on_relay = active_peer == Some(relay_ep);
                        let on_direct = active_peer
                            .is_some_and(|p| p != relay_ep && p != self.config.broker_addr);
                        let is_active = !sess.streams.is_empty()
                            || now.saturating_duration_since(sess.path_health.last_app_activity)
                                < ACTIVE_PROBE_IDLE_CUTOFF;

                        // A. Advance in-flight relay standby/fallback probe over actual UDP relay flow.
                        if let Some(probe) = sess.path_health.relay_probe.take() {
                            let recv_now = path_recv_packets(conn, self.local_addr, probe.target);
                            if recv_now > probe.recv_before
                                && conn.is_path_validated(self.local_addr, probe.target) == Ok(true)
                            {
                                sess.path_health.last_relay_quic_recv = Some(now);
                                sess.path_health.next_relay_check_at =
                                    now + RELAY_STANDBY_CHECK_INTERVAL;
                                if sess.path_health.pending_relay_fallback {
                                    sess.path_health.pending_relay_fallback = false;
                                    if on_direct && conn.migrate(self.local_addr, relay_ep).is_ok()
                                    {
                                        sess.path_health.trust_best_direct_until = None;
                                        sess.path_health.consecutive_direct_misses = 0;
                                        sess.path_health.direct_liveness_probe = None;
                                        bump_fallback_backoff(&mut sess.path_health, now);
                                    }
                                }
                            } else if now >= probe.deadline {
                                // Relay data flow did NOT respond: do not claim relay healthy and
                                // do not switch onto an unusable relay.
                                sess.path_health.pending_relay_fallback = false;
                                sess.path_health.next_relay_check_at =
                                    now + RELAY_STANDBY_CHECK_INTERVAL;
                            } else {
                                sess.path_health.relay_probe = Some(probe);
                            }
                        }

                        // B. Advance in-flight direct upgrade probe (Tailscale Case 3: data stays
                        //    on validated relay until quiche PATH_RESPONSE validates candidate).
                        if let Some(probe) = sess.path_health.direct_upgrade_probe.take() {
                            let recv_now = path_recv_packets(conn, self.local_addr, probe.target);
                            if recv_now > probe.recv_before
                                && conn.is_path_validated(self.local_addr, probe.target) == Ok(true)
                            {
                                sess.path_health.best_direct = Some(probe.target);
                                sess.path_health.trust_best_direct_until =
                                    Some(now + TRUST_UDP_ADDR_DURATION);
                                sess.path_health.last_direct_quic_recv = Some(now);
                                sess.path_health.consecutive_direct_misses = 0;
                                sess.path_health.upgrade_backoff_level = 0;
                                sess.path_health.failed_candidates.remove(&probe.target);
                                if on_relay && conn.migrate(self.local_addr, probe.target).is_ok() {
                                    sess.path_health.next_direct_check_at =
                                        now + DIRECT_LIVENESS_PROBE_INTERVAL;
                                }
                            } else if now >= probe.deadline {
                                // One-way or unreachable candidate: stay on relay and cool down.
                                sess.path_health
                                    .failed_candidates
                                    .insert(probe.target, now + FAILED_CANDIDATE_COOLDOWN);
                            } else {
                                sess.path_health.direct_upgrade_probe = Some(probe);
                            }
                        }

                        // C. Advance in-flight direct liveness probe while active on direct.
                        let active_peer_now =
                            conn.path_stats().find(|p| p.active).map(|p| p.peer_addr);
                        let still_on_direct = active_peer_now
                            .is_some_and(|p| p != relay_ep && p != self.config.broker_addr);
                        if let Some(probe) = sess.path_health.direct_liveness_probe.take() {
                            if still_on_direct {
                                let recv_now =
                                    path_recv_packets(conn, self.local_addr, probe.target);
                                if recv_now > probe.recv_before
                                    && conn.is_path_validated(self.local_addr, probe.target)
                                        == Ok(true)
                                {
                                    sess.path_health.trust_best_direct_until =
                                        Some(now + TRUST_UDP_ADDR_DURATION);
                                    sess.path_health.last_direct_quic_recv = Some(now);
                                    sess.path_health.consecutive_direct_misses = 0;
                                    sess.path_health.next_direct_check_at =
                                        now + DIRECT_LIVENESS_PROBE_INTERVAL;
                                } else if now >= probe.deadline {
                                    sess.path_health.consecutive_direct_misses = sess
                                        .path_health
                                        .consecutive_direct_misses
                                        .saturating_add(1);
                                    let relay_fresh =
                                        sess.path_health.last_relay_quic_recv.is_some_and(|t| {
                                            now.saturating_duration_since(t) < RELAY_FRESHNESS_TTL
                                        }) && conn.is_path_validated(self.local_addr, relay_ep)
                                            == Ok(true);
                                    if sess.path_health.consecutive_direct_misses
                                        < DIRECT_MISSES_FOR_FALLBACK
                                    {
                                        // Miss #1: never switch on single loss. Immediately
                                        // re-probe direct AND warm/verify standby relay in
                                        // parallel if relay freshness is not already proven.
                                        sess.path_health.next_direct_check_at = now;
                                        if !relay_fresh && sess.path_health.relay_probe.is_none() {
                                            let recv_before =
                                                path_recv_packets(conn, self.local_addr, relay_ep);
                                            if conn.probe_path(self.local_addr, relay_ep).is_ok() {
                                                sess.path_health.relay_probe = Some(PathProbe {
                                                    target: relay_ep,
                                                    recv_before,
                                                    deadline: now + RELAY_PROBE_TIMEOUT,
                                                });
                                            }
                                        }
                                    } else {
                                        // Miss #2+: direct confirmed dead/untrusted -> fall back
                                        // to validated actual UDP relay flow immediately (or probe
                                        // relay first if not freshly validated).
                                        sess.path_health.trust_best_direct_until = None;
                                        if relay_fresh {
                                            if conn.migrate(self.local_addr, relay_ep).is_ok() {
                                                sess.path_health.consecutive_direct_misses = 0;
                                                bump_fallback_backoff(&mut sess.path_health, now);
                                            }
                                        } else if sess.path_health.relay_probe.is_none() {
                                            let recv_before =
                                                path_recv_packets(conn, self.local_addr, relay_ep);
                                            if conn.probe_path(self.local_addr, relay_ep).is_ok() {
                                                sess.path_health.pending_relay_fallback = true;
                                                sess.path_health.relay_probe = Some(PathProbe {
                                                    target: relay_ep,
                                                    recv_before,
                                                    deadline: now + RELAY_PROBE_TIMEOUT,
                                                });
                                            }
                                        } else {
                                            sess.path_health.pending_relay_fallback = true;
                                        }
                                        sess.path_health.next_direct_check_at =
                                            now + DIRECT_LIVENESS_PROBE_INTERVAL;
                                    }
                                } else {
                                    sess.path_health.direct_liveness_probe = Some(probe);
                                }
                            }
                        }

                        // D. Schedule bounded periodic probes ONLY while session is active.
                        let active_peer_final =
                            conn.path_stats().find(|p| p.active).map(|p| p.peer_addr);
                        if is_active {
                            if let Some(direct_addr) = active_peer_final
                                .filter(|&p| p != relay_ep && p != self.config.broker_addr)
                            {
                                // D1. Maintain fresh validated standby relay flow so cut-direct
                                //     fallback is instant when relay is usable.
                                if sess.path_health.relay_probe.is_none()
                                    && now >= sess.path_health.next_relay_check_at
                                {
                                    let relay_needs_check = conn
                                        .is_path_validated(self.local_addr, relay_ep)
                                        != Ok(true)
                                        || sess.path_health.last_relay_quic_recv.is_none_or(|t| {
                                            now.saturating_duration_since(t)
                                                >= RELAY_STANDBY_CHECK_INTERVAL
                                        });
                                    if relay_needs_check {
                                        let recv_before =
                                            path_recv_packets(conn, self.local_addr, relay_ep);
                                        if conn.probe_path(self.local_addr, relay_ep).is_ok() {
                                            sess.path_health.relay_probe = Some(PathProbe {
                                                target: relay_ep,
                                                recv_before,
                                                deadline: now + RELAY_PROBE_TIMEOUT,
                                            });
                                        }
                                    }
                                    sess.path_health.next_relay_check_at =
                                        now + RELAY_STANDBY_CHECK_INTERVAL;
                                }

                                // D2. Bounded direct liveness probe when direct has not recently
                                //     received authenticated QUIC packets (or after miss #1).
                                if sess.path_health.direct_liveness_probe.is_none()
                                    && now >= sess.path_health.next_direct_check_at
                                {
                                    let recently_heard =
                                        sess.path_health.last_direct_quic_recv.is_some_and(|t| {
                                            now.saturating_duration_since(t)
                                                < DIRECT_LIVENESS_PROBE_INTERVAL
                                        });
                                    let trust_expired = sess
                                        .path_health
                                        .trust_best_direct_until
                                        .is_none_or(|until| until <= now);
                                    if sess.path_health.consecutive_direct_misses > 0
                                        || !recently_heard
                                        || trust_expired
                                    {
                                        let recv_before =
                                            path_recv_packets(conn, self.local_addr, direct_addr);
                                        if conn.probe_path(self.local_addr, direct_addr).is_ok() {
                                            sess.path_health.direct_liveness_probe =
                                                Some(PathProbe {
                                                    target: direct_addr,
                                                    recv_before,
                                                    deadline: now + DIRECT_LIVENESS_PROBE_TIMEOUT,
                                                });
                                        }
                                    } else {
                                        sess.path_health.next_direct_check_at =
                                            now + DIRECT_LIVENESS_PROBE_INTERVAL;
                                    }
                                }
                            }
                        }
                    }

                    if conn.is_closed() || conn.is_draining() {
                        let err = classify_quic_close("admission caller session", conn);
                        actions.push(OutboundAction::Remove(id, err));
                    }
                }
            }
        }

        if outbound_app_tx {
            self.mark_meaningful_tcp_tx();
        }
        if outbound_app_rx {
            self.trigger_broker_stun_probe(now);
        }

        for id in need_scid_replenish {
            self.replenish_outbound_scids(id);
        }

        for action in actions {
            match action {
                OutboundAction::PromoteDirect(id, target) => {
                    self.promote_predial_to_direct_quic(id, target, now);
                }
                OutboundAction::FallbackToRelay(old_id) => {
                    if let Some(mut old) = self.outbound_sessions.remove(&old_id) {
                        for scid in &old.local_scids {
                            self.unregister_cid_route(scid);
                        }
                        let Some(reply) = old.reply.take() else {
                            continue;
                        };
                        let relay_timeout = old
                            .options
                            .relay_timeout
                            .unwrap_or(self.config.timeouts.relay_dial);
                        if old.path == AdmissionPath::Relay {
                            if let Some(route) = old.admission.relay_routes.first().copied() {
                                old.admission.origin_device_service_id = route;
                            }
                        }
                        let target = old.admission.relay_endpoint;
                        let new_id = self.alloc_session_id();
                        match self.build_outbound_conn(
                            old.admission,
                            old.alpn,
                            old.options,
                            AdmissionPath::Relay,
                            target,
                            false,
                            relay_timeout,
                            reply.clone(),
                        ) {
                            Ok(fresh) => {
                                let scids = fresh.local_scids.clone();
                                for scid in scids {
                                    self.register_cid_route(scid, RouteTarget::Outbound(new_id));
                                }
                                self.outbound_sessions.insert(new_id, fresh);
                            }
                            Err(e) => {
                                let _ = reply.send(Err(e));
                            }
                        }
                    }
                }
                OutboundAction::Remove(id, err) => self.remove_outbound(id, err),
            }
        }
    }

    fn remove_outbound(&mut self, id: u64, err: Error) {
        if let Some(mut sess) = self.outbound_sessions.remove(&id) {
            for scid in &sess.local_scids {
                self.unregister_cid_route(scid);
            }
            if sess.state == OutboundState::Established {
                if let Some(ref mut conn) = sess.conn {
                    let mut scratch = [0u8; 1500];
                    if let Ok((n, info)) = conn.send(&mut scratch) {
                        if let Some(pkt) = scratch.get(..n) {
                            if let Some(ref mut carrier) = self.carrier {
                                let _ = carrier.enqueue_datagram(CarrierLane::Data, id, pkt);
                            } else {
                                self.pending_udp.push_back((info.to, pkt.to_vec()));
                            }
                        }
                    }
                }
            }
            let reason = err.to_string();
            for tracked in sess.streams.values() {
                tracked.inner.fail(reason.clone());
            }
            if let Some(conn) = sess.conn.as_mut() {
                sess.session_shared.monitor.finish(conn);
            }
            sess.session_shared.mark_closed(reason.clone());
            if let Some(pending) = sess.pending_migration.take() {
                let _ = pending.reply.send(Err(Error::Closed(reason)));
            }
            if let Some(reply) = sess.reply.take() {
                let _ = reply.send(Err(err));
            }
        }
    }

    // ------------------------------------------------------------------------
    // Inbound Origin Sessions (Direct + Relayed)
    // ------------------------------------------------------------------------

    fn adopt_authorized_attempt(
        &mut self,
        held_key: HeldKey,
        admission_id: &str,
        connection_ref: &str,
        expected_path: AdmissionPath,
        body: &[u8],
    ) {
        let Ok(auth) =
            wire::parse_attempt_authorization(body, admission_id, connection_ref, expected_path)
        else {
            self.held_attempts.remove(&held_key);
            return;
        };
        self.accept_attempt(held_key, auth);
    }

    fn accept_attempt(&mut self, held_key: HeldKey, auth: AttemptAuthorization) {
        let admission_id = auth.admission_id.as_str();
        let Some(held) = self.held_attempts.remove(&held_key) else {
            self.report_rejected_started(&auth, "held_attempt_expired");
            return;
        };
        if self.origin_sessions.len() >= self.config.max_sessions
            || self.cancelled_admissions.contains_key(admission_id)
            || !self.registered_services.contains(&auth.service_id)
            || auth.expires_at.is_some_and(|exp| exp <= now_unix_secs())
        {
            self.report_rejected_started(&auth, "origin_rejected_attempt");
            return;
        }
        if let Some(notice) = self.known_admissions.get(&auth.admission_id) {
            if notice.service_id != auth.service_id
                || notice.membership_id != auth.membership_id
                || notice.auth_context != auth.auth_context
                || notice.listener_kind != auth.listener_kind
                || notice.peer_spki != auth.peer_spki
                || notice.gateway_spki != auth.gateway_spki
                || notice.protocol != auth.protocol
                || notice.session_mode != auth.session_mode
            {
                self.report_rejected_started(&auth, "notice_auth_mismatch");
                return;
            }
        }

        let expected_peer_spki = match resolve_expected_origin_peer_spki(
            auth.auth_context.auth_method,
            auth.transport_spki,
            self.outer_server_spki,
        ) {
            Ok(spki) => spki,
            Err(reason) => {
                self.report_rejected_started(&auth, reason);
                return;
            }
        };

        let Some((first_cid, rest_cids)) = auth.cids.split_first() else {
            self.report_rejected_started(&auth, "missing_cids");
            return;
        };
        let alpn_refs = if auth.auth_context.auth_method == wire::AuthMethod::Oauth {
            vec![HTTP3_ALPN]
        } else {
            self.config.origin_alpns()
        };
        let peer_key_rejected = Arc::new(AtomicBool::new(false));
        let local_verdict = Arc::new(OnceLock::new());
        let idle_ms = self.config.timeouts.idle_timeout.as_millis() as u64;
        let peer_check = self.config.handshake_verifier.clone().map(|verify| {
            let admission_id = auth.admission_id.clone();
            let service_id = auth.service_id.clone();
            let auth_context = auth.auth_context.clone();
            let (path, remote_addr) = (auth.path, auth.client_addr);
            let local_verdict = local_verdict.clone();
            Box::new(move |cert_der: &[u8], chain_der: &[Vec<u8>]| {
                record_refusal(
                    &local_verdict,
                    verify(&HandshakePeer {
                        role: AdmissionRole::Origin,
                        admission_id: &admission_id,
                        service_id: &service_id,
                        path,
                        remote_addr,
                        cert_der,
                        chain_der,
                        auth_context: Some(&auth_context),
                    }),
                )
            }) as PeerCertCheck
        });
        let Ok(mut server_cfg) = build_admission_server_quic_config(
            self.config.effective_serving_identity(),
            expected_peer_spki,
            peer_check,
            peer_key_rejected.clone(),
            &alpn_refs,
            idle_ms,
            4,
            MAX_STREAMS_PER_SESSION as u64,
            16,
        ) else {
            self.report_rejected_started(&auth, "server_config_error");
            return;
        };

        // Resumed TLS skips the certificate callback. If an application
        // installed a verifier, always require a full proof on this side.
        if self.config.handshake_verifier.is_none()
            && auth.auth_context.auth_method == wire::AuthMethod::Mtls
        {
            if let Ok(key) = reconnect::ticket_key(
                self.config.effective_serving_identity().leaf_cert_der(),
                &expected_peer_spki,
                &auth.service_id,
                &auth.membership_id,
                &alpn_refs,
            ) {
                if server_cfg.set_ticket_key(&key[..]).is_ok() {
                    server_cfg.enable_early_data();
                }
            }
        }

        let local_to = match auth.path {
            AdmissionPath::Direct => self.local_addr,
            AdmissionPath::Relay => self.config.broker_addr,
        };
        let Ok(mut conn) = quiche::accept(
            &quiche::ConnectionId::from_ref(&first_cid.cid),
            None,
            local_to,
            auth.client_addr,
            &mut server_cfg,
        ) else {
            self.report_rejected_started(&auth, "quiche_accept_failed");
            return;
        };

        let spare_cids: VecDeque<SuppliedCid> = rest_cids.iter().cloned().collect();
        for mut frame in held.frames {
            let _ = conn.recv(
                &mut frame,
                quiche::RecvInfo {
                    from: auth.client_addr,
                    to: local_to,
                },
            );
        }

        let id = self.alloc_session_id();
        let first_cid_bytes = first_cid.cid.clone();
        let local_scids = vec![first_cid_bytes.clone()];
        let handshake_ttl = Duration::from_millis(auth.attempt_expires_in_ms.clamp(1_000, 30_000));

        // Register all server SCIDs for raw UDP demux on BOTH Direct and Relay sessions so a
        // relayed client probing a direct path with ordinary RFC 9000 PATH_CHALLENGE reaches
        // this connection on `self.local_addr`.
        for scid in &local_scids {
            self.register_cid_route(scid.clone(), RouteTarget::Origin(id));
        }
        if auth.path == AdmissionPath::Direct {
            self.direct_origin_by_initial
                .insert((auth.client_addr, held.initial_dcid.clone()), id);
        } else if auth.path == AdmissionPath::Relay {
            self.direct_origin_by_initial
                .insert((self.config.broker_addr, held.initial_dcid.clone()), id);
        }
        let now = Instant::now();
        let initial_direct_recv = (auth.path == AdmissionPath::Direct).then_some(now);
        let initial_relay_recv = matches!(auth.path, AdmissionPath::Relay).then_some(now);

        self.origin_sessions.insert(
            id,
            OriginAdmissionConn {
                conn,
                h3: None,
                auth,
                initial_dcid: held.initial_dcid,
                local_scids,
                spare_cids,
                peer_key_rejected,
                local_verdict,
                verified_peer_cert_der: None,
                state: OriginConnState::Handshaking,
                handshake_deadline: now + handshake_ttl,
                terminal_reported: false,
                last_direct_quic_recv: initial_direct_recv,
                last_relay_quic_recv: initial_relay_recv,
                session_shared: AdmissionSessionShared::new(),
                next_server_stream_id: 1,
                streams: HashMap::new(),
                h3_streams: HashMap::new(),
                dispatched_to_service_listener: false,
                pending_offer_info: None,
            },
        );
    }

    fn report_rejected_started(&mut self, auth: &AttemptAuthorization, reason: &str) {
        let report = HandshakeReportRequest {
            event: HandshakeEvent::Failed,
            connection_ref: auth.connection_ref.clone(),
            path: auth.path,
            client_addr: Some(auth.client_addr.to_string()),
            flow: Some(wire::attempt_id(auth.flow)),
            client_dcid: None,
            client_scid: None,
            peer_spki: None,
            reason: Some(reason.to_owned()),
        };
        self.send_handshake_report(
            &auth.admission_id,
            report,
            ControlRequestKind::HandshakeTerminal,
        );
    }

    fn drop_origin_session_silently(&mut self, id: u64, reason: &str) {
        let Some(mut sess) = self.origin_sessions.remove(&id) else {
            return;
        };
        self.cleanup_origin_routes(&sess);
        if !sess.terminal_reported {
            sess.terminal_reported = true;
            let event = if sess.state == OriginConnState::Established {
                HandshakeEvent::Closed
            } else {
                HandshakeEvent::Failed
            };
            let report = HandshakeReportRequest {
                event,
                connection_ref: sess.auth.connection_ref.clone(),
                path: sess.auth.path,
                client_addr: Some(sess.auth.client_addr.to_string()),
                flow: Some(wire::attempt_id(sess.auth.flow)),
                client_dcid: None,
                client_scid: None,
                peer_spki: None,
                reason: Some(reason.to_owned()),
            };
            self.send_handshake_report(
                &sess.auth.admission_id,
                report,
                ControlRequestKind::HandshakeTerminal,
            );
        }
        for tracked in sess.streams.values() {
            tracked.inner.fail(reason.to_owned());
        }
        for h3_stream in sess.h3_streams.values() {
            h3_stream.mark_cancelled(reason.to_owned());
        }
        sess.session_shared.monitor.finish(&mut sess.conn);
        self.shared
            .retire_origin_session(id, &sess.session_shared, reason.to_owned());
    }

    fn cleanup_origin_routes(&mut self, sess: &OriginAdmissionConn) {
        for scid in &sess.local_scids {
            self.unregister_cid_route(scid);
        }
        if sess.auth.path == AdmissionPath::Direct {
            self.direct_origin_by_initial
                .remove(&(sess.auth.client_addr, sess.initial_dcid.clone()));
        } else if sess.auth.path == AdmissionPath::Relay {
            self.direct_origin_by_initial
                .remove(&(self.config.broker_addr, sess.initial_dcid.clone()));
        }
    }

    fn pump_origin_sessions(&mut self, now: Instant) {
        let mut silent_drops: Vec<(u64, &'static str)> = Vec::new();
        let mut established_reports: Vec<(u64, String, HandshakeReportRequest)> = Vec::new();
        let mut closed_sessions: Vec<(u64, String)> = Vec::new();
        let mut new_direct_scids: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut origin_app_tx = false;
        let mut origin_app_rx = false;

        for (&id, sess) in &mut self.origin_sessions {
            Self::retire_cid_routes(&mut sess.conn, &mut sess.local_scids, &mut self.cid_routes);
            if sess.peer_key_rejected.load(Ordering::Acquire) {
                let reason = match sess.local_verdict.get() {
                    Some(_) => "handshake_verifier_ignored",
                    None => "peer_key_mismatch",
                };
                silent_drops.push((id, reason));
                continue;
            }

            let established = sess.conn.is_established();
            let early = !established
                && self.shared.deliver_early.load(Ordering::Acquire)
                && sess.conn.is_in_early_data()
                && sess.conn.is_resumed()
                && sess.auth.auth_context.auth_method == wire::AuthMethod::Mtls
                && !sess.conn.application_proto().is_empty()
                && sess.conn.application_proto() != HTTP3_ALPN
                && !sess.conn.is_closed()
                && !sess.conn.is_draining()
                && sess.conn.readable().any(|sid| sid % 4 == 0);
            if established || early || sess.session_shared.offered_early.load(Ordering::Acquire) {
                if established {
                    while sess.conn.scids_left() > 0 {
                        let Some(spare) = sess
                            .spare_cids
                            .pop_front()
                            .or_else(|| device_cid(self.local_device_id).ok())
                        else {
                            break;
                        };
                        if sess
                            .conn
                            .new_scid(
                                &quiche::ConnectionId::from_ref(&spare.cid),
                                spare.reset_token,
                                false,
                            )
                            .is_err()
                        {
                            break;
                        }
                        sess.local_scids.push(spare.cid.clone());
                        new_direct_scids.push((spare.cid, id));
                    }
                    // Drain quiche path events so server path validation/migration stays bounded.
                    sess.session_shared.monitor.collect_events(&mut sess.conn);
                }

                if sess.state == OriginConnState::Handshaking
                    && sess.verified_peer_cert_der.is_none()
                {
                    // Defense-in-depth atomic peer SPKI check before reporting established or exposing app access.
                    let expected_spki = match resolve_expected_origin_peer_spki(
                        sess.auth.auth_context.auth_method,
                        sess.auth.transport_spki,
                        self.outer_server_spki,
                    ) {
                        Ok(spki) => spki,
                        Err(reason) => {
                            silent_drops.push((id, reason));
                            continue;
                        }
                    };
                    if sess
                        .auth
                        .protocol
                        .as_deref()
                        .is_some_and(|p| p.as_bytes() != sess.conn.application_proto())
                    {
                        silent_drops.push((id, "protocol_mismatch"));
                        continue;
                    }
                    let peer_cert_der = sess.conn.peer_cert().map(ToOwned::to_owned);
                    let verified_spki = peer_cert_der
                        .as_deref()
                        .and_then(|d| spki_sha256(d).ok())
                        .filter(|actual| constant_time_eq_32(actual, &expected_spki));
                    let (Some(peer_cert_der), Some(verified_spki)) = (peer_cert_der, verified_spki)
                    else {
                        silent_drops.push((id, "peer_key_mismatch"));
                        continue;
                    };
                    sess.session_shared.early_accepted.store(
                        sess.conn.early_data_reason() == SSL_EARLY_DATA_ACCEPTED,
                        Ordering::Release,
                    );
                    sess.verified_peer_cert_der = Some(peer_cert_der.clone());

                    let info = AdmissionSessionInfo {
                        role: AdmissionRole::Origin,
                        session_mode: sess.auth.session_mode,
                        listener_kind: sess.auth.listener_kind,
                        protocol: sess.auth.protocol.clone(),
                        admission_id: sess.auth.admission_id.clone(),
                        hostname: sess.auth.hostname.clone(),
                        service_id: sess.auth.service_id.clone(),
                        membership_id: Some(sess.auth.membership_id.clone()),
                        path: sess.auth.path,
                        connection_ref: sess.auth.connection_ref.clone(),
                        peer_addr: sess.auth.client_addr,
                        local_addr: self.local_addr,
                        broker_direct_endpoint: None,
                        peer_spki: verified_spki,
                        peer_cert_der,
                        negotiated_alpn: sess.conn.application_proto().to_vec(),
                        subject: Some(sess.auth.subject.clone()),
                        auth_context: Some(sess.auth.auth_context.clone()),
                        expires_at: sess.auth.expires_at,
                    };
                    if early {
                        sess.session_shared
                            .offered_early
                            .store(true, Ordering::Release);
                        self.shared
                            .offer_origin_session(id, info, sess.session_shared.clone());
                    } else {
                        sess.pending_offer_info = Some(info);
                    }
                }

                if established && sess.state == OriginConnState::Handshaking {
                    sess.state = OriginConnState::AwaitingEstablishedAck;
                    {
                        let _guard = lock_recover(&sess.session_shared.incoming_streams);
                        sess.session_shared
                            .handshake_complete
                            .store(true, Ordering::Release);
                        sess.session_shared.confirmation_cv.notify_all();
                    }
                    let report = HandshakeReportRequest {
                        event: HandshakeEvent::Established,
                        connection_ref: sess.auth.connection_ref.clone(),
                        path: sess.auth.path,
                        client_addr: Some(sess.auth.client_addr.to_string()),
                        flow: Some(wire::attempt_id(sess.auth.flow)),
                        client_dcid: None,
                        client_scid: None,
                        peer_spki: Some(hex::encode(sess.auth.transport_spki)),
                        reason: None,
                    };
                    established_reports.push((id, sess.auth.admission_id.clone(), report));
                }
                // One stream map survives confirmation. Never re-offer the session
                // or copy the early prefix into a second stream.
                if sess.state == OriginConnState::Established
                    || sess.session_shared.offered_early.load(Ordering::Acquire)
                {
                    if sess.conn.application_proto() == HTTP3_ALPN {
                        if sess.h3.is_none() {
                            if let Ok(h3_cfg) = h3::Config::new() {
                                if let Ok(h3_conn) =
                                    h3::Connection::with_transport(&mut sess.conn, &h3_cfg)
                                {
                                    sess.h3 = Some(h3_conn);
                                }
                            }
                        }
                        if let Some(ref mut h3_conn) = sess.h3 {
                            loop {
                                match h3_conn.poll(&mut sess.conn) {
                                    Ok((sid, h3::Event::Headers { list, more_frames })) => {
                                        if let Some(existing) = sess.h3_streams.get(&sid) {
                                            if !more_frames {
                                                existing.mark_in_fin();
                                            }
                                        } else if sess.h3_streams.len() < MAX_STREAMS_PER_SESSION {
                                            let inner = H3OriginStreamInner::new(
                                                sid,
                                                !more_frames,
                                                self.shared.wake.clone(),
                                            );
                                            if let Ok(req) = H3OriginRequest::from_h3_headers(
                                                &list,
                                                inner.clone(),
                                                sess.auth.admission_id.clone(),
                                                sess.auth.auth_context.clone(),
                                                sess.verified_peer_cert_der
                                                    .clone()
                                                    .unwrap_or_default(),
                                            ) {
                                                if sess.dispatched_to_service_listener {
                                                    let delivered = self
                                                        .shared
                                                        .get_h3_listener(&sess.auth.service_id)
                                                        .is_some_and(|listener| {
                                                            listener.try_push(req)
                                                        });
                                                    if delivered {
                                                        sess.h3_streams.insert(sid, inner);
                                                        origin_app_rx = true;
                                                    } else {
                                                        let _ = sess.conn.stream_shutdown(
                                                            sid,
                                                            quiche::Shutdown::Read,
                                                            0x010B,
                                                        );
                                                        let _ = sess.conn.stream_shutdown(
                                                            sid,
                                                            quiche::Shutdown::Write,
                                                            0x010B,
                                                        );
                                                    }
                                                } else {
                                                    sess.h3_streams.insert(sid, inner);
                                                    origin_app_rx = true;
                                                    let mut incoming = lock_recover(
                                                        &sess.session_shared.incoming_h3_requests,
                                                    );
                                                    incoming.push_back(req);
                                                    sess.session_shared.streams_cv.notify_one();
                                                }
                                            } else {
                                                let _ = sess.conn.stream_shutdown(
                                                    sid,
                                                    quiche::Shutdown::Read,
                                                    0x0102,
                                                );
                                                let _ = sess.conn.stream_shutdown(
                                                    sid,
                                                    quiche::Shutdown::Write,
                                                    0x0102,
                                                );
                                            }
                                        } else {
                                            let _ = sess.conn.stream_shutdown(
                                                sid,
                                                quiche::Shutdown::Read,
                                                0x010B,
                                            );
                                            let _ = sess.conn.stream_shutdown(
                                                sid,
                                                quiche::Shutdown::Write,
                                                0x010B,
                                            );
                                        }
                                    }
                                    Ok((sid, h3::Event::Data)) => {
                                        if let Some(stream) = sess.h3_streams.get(&sid) {
                                            stream.pump_recv(&mut sess.conn, h3_conn);
                                        }
                                    }
                                    Ok((sid, h3::Event::Finished)) => {
                                        if let Some(stream) = sess.h3_streams.get(&sid) {
                                            stream.pump_recv(&mut sess.conn, h3_conn);
                                            stream.mark_in_fin();
                                        }
                                    }
                                    Ok((sid, h3::Event::Reset(code))) => {
                                        if let Some(stream) = sess.h3_streams.remove(&sid) {
                                            stream.mark_cancelled(format!(
                                                "peer reset H3 stream ({code})"
                                            ));
                                        }
                                    }
                                    Ok((_, h3::Event::GoAway | h3::Event::PriorityUpdate)) => {}
                                    Err(h3::Error::Done) => break,
                                    Err(_) => break,
                                }
                            }
                            for stream in sess.h3_streams.values() {
                                stream.pump_recv(&mut sess.conn, h3_conn);
                            }
                            sess.h3_streams
                                .retain(|_, stream| stream.pump_send(&mut sess.conn, h3_conn));
                        }
                    } else {
                        let readable: Vec<u64> = sess.conn.readable().collect();
                        for sid in readable {
                            if !sess.streams.contains_key(&sid) {
                                if sid % 4 == 0 && sess.streams.len() < MAX_STREAMS_PER_SESSION {
                                    let s_inner = StreamInner::new(sid, self.shared.wake.clone());
                                    sess.streams.insert(
                                        sid,
                                        TrackedStream {
                                            inner: s_inner.clone(),
                                        },
                                    );
                                    let mut incoming =
                                        lock_recover(&sess.session_shared.incoming_streams);
                                    incoming.push_back(RelayStream::new_with_auth_context(
                                        s_inner,
                                        sess.auth.auth_context.clone(),
                                    ));
                                    sess.session_shared.streams_cv.notify_one();
                                } else {
                                    let _ = sess.conn.stream_shutdown(
                                        sid,
                                        quiche::Shutdown::Read,
                                        0x300,
                                    );
                                    let _ = sess.conn.stream_shutdown(
                                        sid,
                                        quiche::Shutdown::Write,
                                        0x300,
                                    );
                                }
                            }
                        }
                        sess.streams.retain(|_, tracked| {
                            let act = tracked.inner.pump_with_activity(&mut sess.conn);
                            if act.sent_app {
                                origin_app_tx = true;
                            }
                            if act.recv_app {
                                origin_app_rx = true;
                            }
                            act.keep
                        });
                    }
                }
            }
            if sess.conn.is_closed() || sess.conn.is_draining() {
                let reason =
                    classify_quic_close("origin admission session", &sess.conn).to_string();
                closed_sessions.push((id, reason));
            } else if sess.state == OriginConnState::Handshaking && now >= sess.handshake_deadline {
                closed_sessions.push((id, "handshake timed out".to_owned()));
            }
        }

        if origin_app_tx {
            self.mark_meaningful_tcp_tx();
        }
        if origin_app_rx {
            self.trigger_broker_stun_probe(now);
        }

        for (cid, id) in new_direct_scids {
            self.register_cid_route(cid, RouteTarget::Origin(id));
        }
        for (id, reason) in silent_drops {
            self.drop_origin_session_silently(id, reason);
        }
        for (id, adm_id, report) in established_reports {
            if self
                .origin_sessions
                .get(&id)
                .is_some_and(|s| s.auth.expires_at.is_none())
            {
                self.finish_origin_handshake(id);
                continue;
            }
            self.send_handshake_report(
                &adm_id,
                report,
                ControlRequestKind::HandshakeEstablished {
                    origin_session_id: id,
                },
            );
        }
        for (id, reason) in closed_sessions {
            self.close_and_remove_origin_session(id, reason);
        }
    }

    fn finish_origin_handshake(&mut self, origin_session_id: u64) {
        if let Some(sess) = self.origin_sessions.get_mut(&origin_session_id) {
            if sess.state == OriginConnState::AwaitingEstablishedAck
                && !sess.conn.is_closed()
                && !sess.conn.is_draining()
                && !sess.peer_key_rejected.load(Ordering::Acquire)
            {
                sess.state = OriginConnState::Established;
                {
                    let _guard = lock_recover(&sess.session_shared.incoming_streams);
                    sess.session_shared.confirmed.store(true, Ordering::Release);
                    sess.session_shared.confirmation_cv.notify_all();
                }
                if let Some(info) = sess.pending_offer_info.take() {
                    if info.negotiated_alpn == HTTP3_ALPN
                        && self.shared.get_h3_listener(&sess.auth.service_id).is_some()
                    {
                        // A session belongs to exactly one consumer.
                        sess.dispatched_to_service_listener = true;
                    } else {
                        self.shared.offer_origin_session(
                            origin_session_id,
                            info,
                            sess.session_shared.clone(),
                        );
                    }
                }
            }
        }
    }

    fn close_and_remove_origin_session(&mut self, id: u64, reason: String) {
        let Some(mut sess) = self.origin_sessions.remove(&id) else {
            return;
        };
        self.cleanup_origin_routes(&sess);

        // Flush final CONNECTION_CLOSE only for already-established sessions (never on bad keys).
        if sess.state == OriginConnState::Established
            && !sess.peer_key_rejected.load(Ordering::Acquire)
        {
            let mut scratch = [0u8; 1500];
            if let Ok((n, info)) = sess.conn.send(&mut scratch) {
                if let Some(pkt) = scratch.get(..n) {
                    if info.from == self.config.broker_addr {
                        {
                            let frame = pkt.to_vec();
                            if let Some(ref mut carrier) = self.carrier {
                                let _ = carrier.enqueue_datagram(
                                    CarrierLane::Data,
                                    id | (1u64 << 63),
                                    &frame,
                                );
                            } else {
                                self.pending_udp.push_back((self.config.broker_addr, frame));
                            }
                        }
                    } else {
                        self.pending_udp.push_back((info.to, pkt.to_vec()));
                    }
                }
            }
        }

        if !sess.terminal_reported {
            sess.terminal_reported = true;
            let event = if sess.state == OriginConnState::Established {
                HandshakeEvent::Closed
            } else {
                HandshakeEvent::Failed
            };
            let report = HandshakeReportRequest {
                event,
                connection_ref: sess.auth.connection_ref.clone(),
                path: sess.auth.path,
                client_addr: Some(sess.auth.client_addr.to_string()),
                flow: Some(wire::attempt_id(sess.auth.flow)),
                client_dcid: None,
                client_scid: None,
                peer_spki: None,
                reason: Some(reason.clone()),
            };
            self.send_handshake_report(
                &sess.auth.admission_id,
                report,
                ControlRequestKind::HandshakeTerminal,
            );
        }

        for tracked in sess.streams.values() {
            tracked.inner.fail(reason.clone());
        }
        for h3_stream in sess.h3_streams.values() {
            h3_stream.mark_cancelled(reason.clone());
        }
        sess.session_shared.monitor.finish(&mut sess.conn);
        self.shared
            .retire_origin_session(id, &sess.session_shared, reason);
    }

    fn handle_admission_cancelled(&mut self, admission_id: &str, reason: &str) {
        self.cancelled_admissions
            .insert(admission_id.to_owned(), Instant::now());
        self.known_admissions.remove(admission_id);
        self.origin_discovery.remove(admission_id);
        self.caller_discovery.remove(admission_id);
        self.held_discovery_pings
            .retain(|h| h.packet.admission_id != admission_id);
        self.held_attempts
            .retain(|_, v| v.extracted_admission_id.as_deref() != Some(admission_id));

        // Natural expiry prevents new attempts while letting already-established sessions finish;
        // explicit revocation/cancellation tears down active sessions immediately.
        if reason == "expired" {
            return;
        }

        let to_close: Vec<u64> = self
            .origin_sessions
            .iter()
            .filter_map(|(&id, sess)| {
                if sess.auth.admission_id == admission_id {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        for id in to_close {
            if let Some(sess) = self.origin_sessions.get_mut(&id) {
                let _ = sess.conn.close(true, 0, reason.as_bytes());
                // Broker already knows the admission was cancelled; still flush close cleanly.
                sess.terminal_reported = true;
            }
            self.close_and_remove_origin_session(id, format!("admission cancelled: {reason}"));
        }
    }

    // ------------------------------------------------------------------------
    // HTTP/3 Polling & Control Response Handling
    // ------------------------------------------------------------------------

    fn poll_h3(&mut self) -> Result<()> {
        if self.phase == ControlPhase::OuterHandshake {
            return Ok(());
        }
        let Some(h3) = self.h3.as_mut() else {
            return Ok(());
        };
        let mut completed: Vec<u64> = Vec::new();
        let mut resets: Vec<(u64, ControlRequest, u64)> = Vec::new();
        let mut control_events: Vec<Vec<u8>> = Vec::new();

        loop {
            match h3.poll(&mut self.outer) {
                Ok((sid, h3::Event::Headers { list, more_frames })) => {
                    if let Some(req) = self.control_requests.get_mut(&sid) {
                        for hdr in &list {
                            if let ControlRequestKind::Request { headers, .. } = &mut req.kind {
                                if let (Ok(k), Ok(v)) = (
                                    http::HeaderName::from_bytes(hdr.name()),
                                    http::HeaderValue::from_bytes(hdr.value()),
                                ) {
                                    headers.append(k, v);
                                }
                            }
                            let name = String::from_utf8_lossy(hdr.name());
                            let value = String::from_utf8_lossy(hdr.value());
                            if name == ":status" {
                                req.status = value.parse::<u16>().ok();
                            } else if name.eq_ignore_ascii_case("content-type") {
                                if let ControlRequestKind::Admit { ndjson, .. } = &mut req.kind {
                                    *ndjson = value.split(';').next().is_some_and(|v| {
                                        v.trim().eq_ignore_ascii_case("application/x-ndjson")
                                    });
                                }
                            } else if name.eq_ignore_ascii_case("x-tklink-error") {
                                req.error_code = Some(value.into_owned());
                            }
                        }
                        if !more_frames {
                            completed.push(sid);
                        }
                    }
                }
                Ok((sid, h3::Event::Data)) => {
                    let mut buf = [0u8; 4096];
                    loop {
                        match h3.recv_body(&mut self.outer, sid, &mut buf) {
                            Ok(n) => {
                                if let Some(req) = self.control_requests.get_mut(&sid) {
                                    // A rejected bind carries an error body, not events.
                                    if self.control_stream_sid == Some(sid)
                                        && req.status == Some(200)
                                    {
                                        buffer_control_events(
                                            &mut req.body,
                                            buf.get(..n).unwrap_or_default(),
                                            &mut control_events,
                                        )?;
                                    } else if let ControlRequestKind::Admit {
                                        reply,
                                        ndjson: true,
                                        ..
                                    } = &req.kind
                                        && req.status == Some(200)
                                    {
                                        if let Err(err) = reply
                                            .buffer(&mut req.body, buf.get(..n).unwrap_or_default())
                                        {
                                            reply.send(Err(err));
                                            self.control_requests.remove(&sid);
                                            let _ = self.outer.stream_shutdown(
                                                sid,
                                                quiche::Shutdown::Read,
                                                0x10c,
                                            );
                                            break;
                                        }
                                    } else if req.body.len() <= MAX_CONTROL_BODY {
                                        let take = n.min(MAX_CONTROL_BODY + 1 - req.body.len());
                                        if let Some(chunk) = buf.get(..take) {
                                            req.body.extend_from_slice(chunk);
                                        }
                                    }
                                }
                            }
                            Err(h3::Error::Done) => break,
                            Err(e) => {
                                return Err(Error::Http3(format!(
                                    "device H3 recv_body error: {e}"
                                )));
                            }
                        }
                    }
                }
                Ok((sid, h3::Event::Finished)) => {
                    if self.control_requests.contains_key(&sid) {
                        completed.push(sid);
                    }
                }
                Ok((sid, h3::Event::Reset(code))) => {
                    if let Some(req) = self.control_requests.remove(&sid) {
                        resets.push((sid, req, code));
                    }
                }
                Ok((_sid, h3::Event::GoAway)) => {
                    if self.phase != ControlPhase::Ready {
                        return Err(Error::Closed(
                            "broker sent GOAWAY before device control became ready".into(),
                        ));
                    }
                }
                Ok((_sid, h3::Event::PriorityUpdate)) => {}
                Err(h3::Error::Done) => break,
                Err(e) => return Err(Error::Http3(format!("device H3 poll error: {e}"))),
            }
        }

        // Events first, so a stream that ends still delivers what it carried.
        for event in control_events {
            self.handle_control_event(&event)?;
        }
        for (_sid, req, code) in resets {
            if matches!(req.kind, ControlRequestKind::BindDevice) {
                return Err(Error::Http3(format!("device registration reset: {code}")));
            }
            self.finish_reset_request(req, code);
        }
        for sid in completed {
            if let Some(req) = self.control_requests.remove(&sid) {
                self.finish_control_request(req)?;
            }
        }
        Ok(())
    }

    /// Applies every complete event already buffered on the control stream, as an adopted
    /// path's binding may hold. A partial event stays buffered until the rest arrives.
    fn drain_control_stream(&mut self) -> Result<()> {
        let Some(sid) = self.control_stream_sid else {
            return Ok(());
        };
        let mut events: Vec<Vec<u8>> = Vec::new();
        if let Some(req) = self.control_requests.get_mut(&sid) {
            // A rejected bind carries an error body, not events.
            if req.status != Some(200) {
                return Ok(());
            }
            buffer_control_events(&mut req.body, &[], &mut events)?;
        }
        for event in events {
            self.handle_control_event(&event)?;
        }
        Ok(())
    }

    /// Applies one server-sent event from the control stream.
    fn handle_control_event(&mut self, event: &[u8]) -> Result<()> {
        let (name, data) = parse_sse_event(event);
        if name == "bound" {
            if self.phase == ControlPhase::BindingDevice {
                let device_id =
                    wire::validate_device_binding(data.as_bytes(), &self.config.device_service_id)?;
                if self.carrier.is_none() {
                    self.socket.bind_route(device_id);
                }
                self.local_device_id = Some(device_id);
                self.phase = ControlPhase::Ready;
                self.next_keepalive = Instant::now() + self.config.timeouts.keepalive_interval;
            }
            return Ok(());
        }
        if name == "error" {
            // Notice queue overflow: fail closed as required by contract.
            self.known_admissions.clear();
            self.origin_discovery.clear();
            self.caller_discovery.clear();
            self.held_discovery_pings.clear();
            self.held_attempts.clear();
            return Err(Error::BrokerRejected {
                status: 410,
                code: Some("notices_overflow".into()),
                message: Some(data),
            });
        }
        if data.is_empty() {
            return Ok(());
        }
        // A notice that is not JSON at all is skipped; anything JSON is at least `Unknown`.
        if let Ok(batch) = wire::parse_notice_event(data.as_bytes()) {
            self.apply_notices(batch);
        }
        Ok(())
    }

    fn apply_notices(&mut self, batch: wire::NoticesBatch) {
        let had_meaningful_notices = !batch.notices.is_empty();
        for notice in batch.notices {
            self.shared.push_notice(notice.clone());
            match notice {
                AdmissionNotice::Admitted(admitted) => {
                    let admitted = *admitted;
                    if admitted.expires_at.is_none() {
                        self.cancelled_admissions.remove(&admitted.admission_id);
                    }
                    if !self
                        .cancelled_admissions
                        .contains_key(&admitted.admission_id)
                        && admitted.expires_at.is_none_or(|exp| exp > now_unix_secs())
                    {
                        let adm_id = admitted.admission_id.clone();
                        let for_disc = admitted.clone();
                        self.known_admissions.insert(adm_id.clone(), admitted);
                        self.promote_matching_held_attempts(&adm_id);
                        self.start_origin_discovery_for_admission(&for_disc);
                    }
                }
                AdmissionNotice::Cancelled(cancelled) => {
                    self.handle_admission_cancelled(&cancelled.admission_id, &cancelled.reason);
                }
                AdmissionNotice::OAuthAuthorized(_)
                | AdmissionNotice::MembershipChanged(_)
                | AdmissionNotice::InviteRedeemed(_)
                | AdmissionNotice::Unknown(_) => {}
            }
        }
        for obs in batch.discovery_observations {
            self.handle_discovery_observed(obs);
        }
        if had_meaningful_notices {
            self.trigger_broker_stun_probe(Instant::now());
        }
    }

    fn finish_reset_request(&mut self, req: ControlRequest, code: u64) {
        let err = Error::Http3(format!("broker reset control stream (code 0x{code:x})"));
        match req.kind {
            ControlRequestKind::Request { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            ControlRequestKind::BindDevice => {}
            ControlRequestKind::ServeService { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            ControlRequestKind::UnserveService { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            ControlRequestKind::ShutdownUnserve { .. } => {}
            ControlRequestKind::Admit { reply, .. } => {
                reply.send(Err(err));
            }
            ControlRequestKind::CancelAdmission { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            ControlRequestKind::HandshakeStarted { held_key, .. } => {
                self.held_attempts.remove(&held_key);
            }
            ControlRequestKind::HandshakeEstablished { origin_session_id } => {
                self.close_and_remove_origin_session(
                    origin_session_id,
                    "established report stream reset by broker".into(),
                );
            }
            ControlRequestKind::LookupAdmission(_)
            | ControlRequestKind::HandshakeTerminal
            | ControlRequestKind::DiscoveryReport => {}
        }
    }

    fn finish_control_request(&mut self, req: ControlRequest) -> Result<()> {
        let status = req.status.unwrap_or(0);
        let msg = if req.body.is_empty() {
            None
        } else {
            let trimmed = String::from_utf8_lossy(&req.body).trim().to_owned();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        };

        match req.kind {
            ControlRequestKind::Request { reply, headers, .. } => {
                let response = if req.body.len() > MAX_CONTROL_BODY {
                    Err(Error::Protocol("HTTP/3 response exceeds 128 KiB".into()))
                } else {
                    http::Response::builder()
                        .version(http::Version::HTTP_3)
                        .status(status)
                        .body(req.body)
                        .map(|mut response| {
                            *response.headers_mut() = headers;
                            response
                        })
                        .map_err(|e| Error::Protocol(e.to_string()))
                };
                let _ = reply.send(response);
            }
            ControlRequestKind::BindDevice => {
                if status != 200 {
                    return Err(Error::BrokerRejected {
                        status,
                        code: req.error_code,
                        message: msg,
                    });
                }
                // A device without its control stream is not connected.
                return Err(Error::Closed("broker ended the control stream".into()));
            }
            ControlRequestKind::ServeService {
                service_id,
                capabilities,
                reply,
            } => {
                if status == 200 {
                    match pending::check_capabilities(&req.body, "capabilities", &capabilities)
                        .and_then(|()| {
                            wire::parse_admission_registration_response(&req.body, &service_id)
                        }) {
                        Ok(reg) => {
                            self.registered_services.insert(reg.service_id.clone());
                            self.shared.mark_service_registered(&reg.service_id);
                            self.shared.set_observed_endpoint(reg.udp_endpoint);
                            self.trigger_broker_stun_probe(Instant::now());
                            let _ = reply.send(Ok(reg));
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                } else {
                    let _ = reply.send(Err(Error::BrokerRejected {
                        status,
                        code: req.error_code,
                        message: msg,
                    }));
                }
            }
            ControlRequestKind::UnserveService { service_id, reply } => {
                if status == 204 || status == 200 {
                    self.registered_services.remove(&service_id);
                    self.shared.mark_service_unregistered(&service_id);
                    // Drop admissions and held attempts for the withdrawn service.
                    let removed_ids: Vec<String> = self
                        .known_admissions
                        .iter()
                        .filter_map(|(id, adm)| {
                            if adm.service_id == service_id {
                                Some(id.clone())
                            } else {
                                None
                            }
                        })
                        .collect();
                    for id in removed_ids {
                        self.handle_admission_cancelled(&id, "service_unregistered");
                    }
                    self.origin_discovery
                        .retain(|_, d| d.service_id != service_id);
                    if self.registered_services.is_empty() {
                        self.shared.set_observed_endpoint(None);
                    }
                    self.trigger_broker_stun_probe(Instant::now());
                    let _ = reply.send(Ok(()));
                } else {
                    let _ = reply.send(Err(Error::BrokerRejected {
                        status,
                        code: req.error_code,
                        message: msg,
                    }));
                }
            }
            ControlRequestKind::ShutdownUnserve { service_id } => {
                if status == 204 || status == 200 {
                    self.registered_services.remove(&service_id);
                    self.shared.mark_service_unregistered(&service_id);
                    if self.registered_services.is_empty() {
                        self.shared.set_observed_endpoint(None);
                    }
                }
            }
            ControlRequestKind::Admit {
                service_id,
                required,
                reply,
                ndjson,
            } => {
                if status == 201 || status == 200 {
                    let body = if ndjson {
                        pending::final_record(&req.body)
                    } else {
                        Ok(req.body)
                    };
                    let res = body.and_then(|body| {
                        pending::check_capabilities(&body, "required_capabilities", &required)?;
                        wire::parse_admission_response(&body, &service_id, self.config.broker_addr)
                    });
                    if let Ok(ref adm) = res {
                        self.register_caller_discovery(adm);
                    }
                    if res.is_ok() {
                        self.trigger_broker_stun_probe(Instant::now());
                    }
                    reply.send(res);
                } else {
                    reply.send(Err(pending::rejection(
                        status,
                        req.error_code,
                        msg,
                        &req.body,
                    )));
                }
            }
            ControlRequestKind::CancelAdmission {
                admission_id,
                reply,
            } => {
                if status == 204 || status == 200 {
                    self.handle_admission_cancelled(&admission_id, "origin_cancelled");
                    self.trigger_broker_stun_probe(Instant::now());
                    let _ = reply.send(Ok(()));
                } else {
                    let _ = reply.send(Err(Error::BrokerRejected {
                        status,
                        code: req.error_code,
                        message: msg,
                    }));
                }
            }
            ControlRequestKind::LookupAdmission(id) => {
                if status == 200
                    && !self.known_admissions.contains_key(&id)
                    && !self.cancelled_admissions.contains_key(&id)
                {
                    if let Ok(batch) = wire::parse_notice_event(&req.body) {
                        if matches!(batch.notices.as_slice(), [AdmissionNotice::Admitted(notice)] if notice.admission_id == id)
                        {
                            self.apply_notices(batch);
                        }
                    }
                }
            }
            ControlRequestKind::HandshakeStarted {
                held_key,
                admission_id,
                connection_ref,
                path,
            } => {
                if status == 200 {
                    self.adopt_authorized_attempt(
                        held_key,
                        &admission_id,
                        &connection_ref,
                        path,
                        &req.body,
                    );
                } else {
                    // Expired, cancelled, revoked, or conflict: silently drop held Initial.
                    self.held_attempts.remove(&held_key);
                }
            }
            ControlRequestKind::HandshakeEstablished { origin_session_id } => {
                if status == 200 {
                    self.finish_origin_handshake(origin_session_id);
                } else {
                    // Broker rejected established confirmation (e.g. grant revoked or SPKI mismatch): fail closed.
                    if let Some(sess) = self.origin_sessions.get_mut(&origin_session_id) {
                        sess.terminal_reported = true;
                        let _ = sess.conn.close(true, 0, b"authorization_revoked");
                    }
                    self.close_and_remove_origin_session(
                        origin_session_id,
                        format!("broker rejected established report with HTTP {status}"),
                    );
                }
            }
            ControlRequestKind::HandshakeTerminal | ControlRequestKind::DiscoveryReport => {}
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Egress, Timers & Graceful Shutdown
    // ------------------------------------------------------------------------

    fn drain_egress(&mut self) -> Result<bool> {
        let mut scratch = [0u8; 1500];

        let mut outer_emitted = 0usize;
        while self.pending_udp.len() < MAX_PENDING_UDP && outer_emitted < 128 {
            match self.outer.send(&mut scratch) {
                Ok((n, info)) => {
                    let pkt = scratch
                        .get(..n)
                        .ok_or_else(|| Error::Quic("device outer send overran buffer".into()))?;
                    if let Some(ref mut carrier) = self.carrier {
                        carrier.enqueue_datagram(CarrierLane::Control, 0, pkt)?;
                    } else {
                        self.pending_udp.push_back((info.to, pkt.to_vec()));
                    }
                    outer_emitted += 1;
                    // quiche derives early write keys while emitting the Initial.
                    if self.phase == ControlPhase::OuterHandshake
                        && self.offered_ticket_server_spki.is_some()
                        && self.h3.is_none()
                        && self.outer.is_in_early_data()
                        && !self.config.device_service_id.is_empty()
                    {
                        self.start_control_h3()?;
                        self.queue_device_bind()?;
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(Error::Quic(format!("device outer send error: {e}"))),
            }
        }

        if let Some(ref mut shadow) = self.udp_handover {
            let mut shadow_emitted = 0usize;
            while self.pending_udp.len() < MAX_PENDING_UDP && shadow_emitted < 64 {
                match shadow.outer.send(&mut scratch) {
                    Ok((n, info)) => {
                        if let Some(pkt) = scratch.get(..n) {
                            self.pending_udp.push_back((info.to, pkt.to_vec()));
                        }
                        shadow_emitted += 1;
                    }
                    Err(quiche::Error::Done) => break,
                    Err(_) => break,
                }
            }
        }

        self.drain_outbound(&mut scratch)?;
        self.drain_origins(&mut scratch)?;
        Ok(self.pending_udp.len() >= MAX_PENDING_UDP || outer_emitted >= 128)
    }
    fn drain_outbound(&mut self, scratch: &mut [u8]) -> Result<()> {
        for (&id, sess) in &mut self.outbound_sessions {
            if sess.local_verdict.get() == Some(&HandshakeVerdict::Ignore) {
                continue;
            }
            let Some(ref mut conn) = sess.conn else {
                continue;
            };
            let mut emitted = 0usize;
            while self.pending_udp.len() < MAX_PENDING_UDP && emitted < 128 {
                match conn.send(scratch) {
                    Ok((n, info)) => {
                        let pkt = scratch.get(..n).ok_or_else(|| {
                            Error::Quic("device outbound send overran buffer".into())
                        })?;
                        if let Some(ref mut carrier) = self.carrier {
                            if info.to == self.config.broker_addr
                                || info.to == sess.admission.relay_endpoint
                            {
                                carrier.enqueue_datagram(CarrierLane::Data, id, pkt)?;
                            }
                        } else {
                            self.pending_udp.push_back((info.to, pkt.to_vec()));
                        }
                        // The Initial installs the 0-RTT write key. Track
                        // stream zero before any peer response can arrive.
                        if conn.is_in_early_data()
                            && sess.next_client_stream_id == 0
                            && !sess.options.prefix.is_empty()
                        {
                            if let Ok(n) = conn.stream_send(0, &sess.options.prefix, false) {
                                if n > 0 {
                                    let inner = StreamInner::new(0, self.shared.wake.clone());
                                    sess.streams.insert(
                                        0,
                                        TrackedStream {
                                            inner: inner.clone(),
                                        },
                                    );
                                    sess.next_client_stream_id = 4;
                                    *lock_recover(&sess.session_shared.early_stream) =
                                        Some((RelayStream::new(inner), n));
                                }
                            }
                        }
                        emitted += 1;
                    }
                    Err(quiche::Error::Done) => break,
                    Err(_) => break,
                }
            }
        }

        Ok(())
    }
    fn drain_origins(&mut self, scratch: &mut [u8]) -> Result<()> {
        for (&id, sess) in &mut self.origin_sessions {
            if sess.peer_key_rejected.load(Ordering::Acquire) {
                continue;
            }
            let mut emitted = 0usize;
            while self.pending_udp.len() < MAX_PENDING_UDP && emitted < 128 {
                match sess.conn.send(scratch) {
                    Ok((n, info)) => {
                        let pkt = scratch.get(..n).ok_or_else(|| {
                            Error::Quic("device origin send overran buffer".into())
                        })?;
                        if info.from == self.config.broker_addr {
                            let frame = pkt.to_vec();
                            if let Some(ref mut carrier) = self.carrier {
                                carrier.enqueue_datagram(
                                    CarrierLane::Data,
                                    id | (1u64 << 63),
                                    &frame,
                                )?;
                            } else {
                                self.pending_udp.push_back((self.config.broker_addr, frame));
                            }
                        } else {
                            self.pending_udp.push_back((info.to, pkt.to_vec()));
                        }
                        emitted += 1;
                    }
                    Err(quiche::Error::Done) => break,
                    Err(_) => break,
                }
            }
        }

        Ok(())
    }

    fn flush_udp(&mut self) -> Result<()> {
        if self.carrier.is_some() && self.udp_handover.is_none() {
            self.pending_udp.clear();
            return Ok(());
        }
        while let Some((target, packet)) = self.pending_udp.front() {
            match self.socket.send_to(packet, *target) {
                Ok(_) => {
                    self.pending_udp.pop_front();
                    self.udp_packets_sent = self.udp_packets_sent.saturating_add(1);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) if self.carrier.is_some() => {
                    // Never disrupt the live TCP/WSS control carrier on a shadow UDP send fault.
                    self.pending_udp.pop_front();
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }
        Ok(())
    }

    fn next_deadline(&self) -> Instant {
        let now = Instant::now();
        let mut deadline = self.next_keepalive;
        for req in self.control_requests.values() {
            if let ControlRequestKind::Request { deadline: d, .. } = &req.kind {
                deadline = deadline.min(*d);
            }
        }
        if !self.pending_udp.is_empty() {
            deadline = deadline.min(now + Duration::from_millis(1));
        }
        if let Some(fb) = self.udp_fallback_deadline {
            if self.carrier.is_none() && self.phase == ControlPhase::OuterHandshake {
                deadline = deadline.min(fb);
            }
        }
        if let Some(t) = self.outer.timeout_instant() {
            deadline = deadline.min(t);
        }
        if let Some(ref shadow) = self.udp_handover {
            deadline = deadline.min(shadow.deadline);
            if let Some(t) = shadow.outer.timeout_instant() {
                deadline = deadline.min(t);
            }
        }
        for disc in self.origin_discovery.values() {
            if !disc.peer_reached {
                if let Some(t) = disc.next_proactive_at {
                    deadline = deadline.min(t);
                }
            }
        }
        for sess in self.outbound_sessions.values() {
            if let Some(ref conn) = sess.conn {
                sess.session_shared.publish_state(
                    conn,
                    sess.admission.relay_endpoint,
                    &self.shared,
                    now,
                    &mut deadline,
                );
                if let Some(t) = conn.timeout_instant() {
                    deadline = deadline.min(t);
                }
            }
            if sess.state == OutboundState::Discovering {
                if let Some(ref pd) = sess.predial {
                    deadline = deadline.min(pd.discovery_deadline);
                    if pd.probes_sent < MAX_CALLER_PREDIAL_PINGS {
                        deadline = deadline.min(pd.next_probe_at);
                    }
                }
            } else if sess.state == OutboundState::Handshaking {
                deadline = deadline.min(sess.attempt_deadline);
            } else if sess.state == OutboundState::Established && sess.path_health.auto_enabled {
                if let Some(ref p) = sess.path_health.direct_liveness_probe {
                    deadline = deadline.min(p.deadline);
                }
                if let Some(ref p) = sess.path_health.relay_probe {
                    deadline = deadline.min(p.deadline);
                }
                if let Some(ref p) = sess.path_health.direct_upgrade_probe {
                    deadline = deadline.min(p.deadline);
                }
                let is_active = !sess.streams.is_empty()
                    || now.saturating_duration_since(sess.path_health.last_app_activity)
                        < ACTIVE_PROBE_IDLE_CUTOFF;
                if is_active {
                    let active_peer = sess
                        .conn
                        .as_ref()
                        .and_then(|c| c.path_stats().find(|p| p.active).map(|p| p.peer_addr));
                    if active_peer == Some(sess.admission.relay_endpoint) {
                        if let Some(t) = sess.path_health.next_bg_discovery_at {
                            deadline = deadline.min(t.max(sess.path_health.upgrade_cooldown_until));
                        }
                    } else if active_peer.is_some() {
                        deadline = deadline.min(sess.path_health.next_direct_check_at);
                        deadline = deadline.min(sess.path_health.next_relay_check_at);
                    }
                }
            }
            if let Some(ref pending) = sess.pending_migration {
                deadline = deadline.min(pending.deadline);
            }
        }
        for sess in self.origin_sessions.values() {
            sess.session_shared.publish_state(
                &sess.conn,
                self.config.broker_addr,
                &self.shared,
                now,
                &mut deadline,
            );
            if let Some(t) = sess.conn.timeout_instant() {
                deadline = deadline.min(t);
            }
            if sess.state == OriginConnState::Handshaking {
                deadline = deadline.min(sess.handshake_deadline);
            }
        }
        for held in self.held_attempts.values() {
            deadline = deadline.min(held.created_at + self.config.timeouts.pending_hold_ttl);
        }
        if self.phase != ControlPhase::Ready {
            deadline = deadline.min(self.outer_deadline);
        }
        deadline
    }

    fn fail_pending_requests(&mut self, reason: &str) {
        for (_, req) in self.control_requests.drain() {
            match req.kind {
                ControlRequestKind::Request { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                ControlRequestKind::BindDevice => {}
                ControlRequestKind::ServeService { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                ControlRequestKind::UnserveService { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                ControlRequestKind::Admit { reply, .. } => {
                    reply.send(Err(Error::Closed(reason.to_owned())));
                }
                ControlRequestKind::CancelAdmission { reply, .. } => {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
                ControlRequestKind::ShutdownUnserve { .. }
                | ControlRequestKind::LookupAdmission(_)
                | ControlRequestKind::HandshakeStarted { .. }
                | ControlRequestKind::HandshakeEstablished { .. }
                | ControlRequestKind::HandshakeTerminal
                | ControlRequestKind::DiscoveryReport => {}
            }
        }
    }

    fn close_outbound(&mut self, reason: &str) {
        // Close all outbound caller sessions.
        let outbound_ids: Vec<u64> = self.outbound_sessions.keys().copied().collect();
        for id in outbound_ids {
            if let Some(mut sess) = self.outbound_sessions.remove(&id) {
                for scid in &sess.local_scids {
                    self.unregister_cid_route(scid);
                }
                if let Some(ref mut conn) = sess.conn {
                    if !conn.is_closed() {
                        let _ = conn.close(true, 0, b"device closed");
                    }
                    let mut scratch = [0u8; 1500];
                    if let Ok((n, info)) = conn.send(&mut scratch) {
                        if let Some(pkt) = scratch.get(..n) {
                            if let Some(ref mut carrier) = self.carrier {
                                let _ = carrier.enqueue_datagram(CarrierLane::Data, id, pkt);
                            } else {
                                self.pending_udp.push_back((info.to, pkt.to_vec()));
                            }
                        }
                    }
                }
                for tracked in sess.streams.values() {
                    tracked.inner.fail(reason.to_owned());
                }
                if let Some(conn) = sess.conn.as_mut() {
                    sess.session_shared.monitor.finish(conn);
                }
                sess.session_shared.mark_closed(reason.to_owned());
                if let Some(pending) = sess.pending_migration.take() {
                    let _ = pending.reply.send(Err(Error::Closed(reason.to_owned())));
                }
                if let Some(reply) = sess.reply.take() {
                    let _ = reply.send(Err(Error::Closed(reason.to_owned())));
                }
            }
        }
    }
    fn graceful_shutdown(&mut self, reason: &str) {
        self.abort_shadow_udp_handover(Instant::now());
        lock_recover(&self.shared.incoming_sessions).clear();

        self.close_outbound(reason);
        // Close all origin sessions and report closed/failed while outer control is still alive.
        let origin_ids: Vec<u64> = self.origin_sessions.keys().copied().collect();
        for id in origin_ids {
            if let Some(sess) = self.origin_sessions.get_mut(&id) {
                if !sess.conn.is_closed() && !sess.peer_key_rejected.load(Ordering::Acquire) {
                    let _ = sess.conn.close(true, 0, b"origin closed");
                }
            }
            self.close_and_remove_origin_session(id, reason.to_owned());
        }

        // Explicitly withdraw all registered services (`DELETE /services/:id/relay`) and wait
        // briefly for broker acknowledgement before sending QUIC `CONNECTION_CLOSE`, so the
        // broker removes this origin from `h3relay/<service>/<ctl_id>` immediately rather than
        // keeping a draining control connection selectable for new admissions during 3*PTO.
        if self.phase == ControlPhase::Ready && !self.outer.is_closed() && !self.outer.is_draining()
        {
            let mut shutdown_sids: HashSet<u64> = self.control_requests.keys().copied().collect();
            let services: Vec<String> = self.registered_services.iter().cloned().collect();
            for service_id in services {
                let path = format!("/services/{service_id}/relay");
                if let Ok(sid) = self.send_control_request(
                    b"DELETE",
                    &path,
                    &[],
                    None,
                    ControlRequestKind::ShutdownUnserve { service_id },
                ) {
                    shutdown_sids.insert(sid);
                }
            }

            if !shutdown_sids.is_empty() {
                let unserve_deadline = Instant::now() + self.config.timeouts.close_drain;
                let mut events = Events::with_capacity(8);
                let mut recv_buf = [0u8; 65536];
                while !shutdown_sids.is_empty()
                    && !self.outer.is_closed()
                    && !self.outer.is_draining()
                    && Instant::now() < unserve_deadline
                {
                    let now = Instant::now();
                    if self.outer.timeout_instant().is_some_and(|t| t <= now) {
                        self.outer.on_timeout();
                    }
                    let _ = self.flush_control_bodies();
                    let _ = self.drain_egress();
                    let _ = self.flush_udp();
                    let _ = self.pump_carrier();
                    let _ = self.poll_h3();
                    shutdown_sids.retain(|sid| self.control_requests.contains_key(sid));
                    if shutdown_sids.is_empty()
                        || self.outer.is_closed()
                        || self.outer.is_draining()
                    {
                        break;
                    }
                    let mut wait_until = unserve_deadline;
                    if let Some(t) = self.outer.timeout_instant() {
                        wait_until = wait_until.min(t);
                    }
                    let wait = wait_until.saturating_duration_since(Instant::now());
                    if self.poll.poll(&mut events, Some(wait)).is_err() {
                        break;
                    }
                    if self.carrier.is_some() {
                        let _ = self.pump_carrier();
                    } else {
                        for _ in 0..64 {
                            match self.socket.recv_from(&mut recv_buf) {
                                Ok((n, from)) => {
                                    if from == self.config.broker_addr {
                                        if let Some(dgram) = recv_buf.get_mut(..n) {
                                            if self.lookup_cid_route(dgram)
                                                == Some(RouteTarget::Outer)
                                            {
                                                let _ = self.outer.recv(
                                                    dgram,
                                                    quiche::RecvInfo {
                                                        from,
                                                        to: self.local_addr,
                                                    },
                                                );
                                            }
                                        }
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                    }
                    let _ = self.poll_h3();
                    shutdown_sids.retain(|sid| self.control_requests.contains_key(sid));
                }
            }
        }

        let _ = self.flush_control_bodies();
        let _ = self.drain_egress();
        let _ = self.flush_udp();
        let _ = self.pump_carrier();

        if !self.outer.is_closed() {
            let _ = self.outer.close(true, 0x0100, b"device closed");
        }
        let _ = self.drain_egress();
        let _ = self.flush_udp();
        let _ = self.pump_carrier();

        let deadline = Instant::now()
            + self
                .config
                .timeouts
                .close_drain
                .min(Duration::from_millis(60));
        let mut events = Events::with_capacity(4);
        while (!self.pending_udp.is_empty()
            || self.carrier.as_ref().is_some_and(Carrier::wants_write))
            && Instant::now() < deadline
        {
            let wait = deadline.saturating_duration_since(Instant::now());
            if self.poll.poll(&mut events, Some(wait)).is_err() {
                break;
            }
            let _ = self.flush_udp();
            let _ = self.pump_carrier();
        }
        self.carrier.take();
    }
}

/// The current gateway uses the control key. Cross-check that key independently
/// of the negotiated application protocol and legacy listener metadata.
fn resolve_expected_origin_peer_spki(
    method: wire::AuthMethod,
    announced_spki: [u8; 32],
    control_server_spki: Option<[u8; 32]>,
) -> std::result::Result<[u8; 32], &'static str> {
    match method {
        wire::AuthMethod::Mtls => Ok(announced_spki),
        wire::AuthMethod::Oauth => {
            let Some(control_spki) = control_server_spki else {
                return Err("missing_control_server_spki");
            };
            if !constant_time_eq_32(&announced_spki, &control_spki) {
                return Err("gateway_spki_mismatch");
            }
            Ok(control_spki)
        }
    }
}

fn normalize_sni_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn make_connection_ref(
    path: AdmissionPath,
    client_addr: SocketAddr,
    initial_dcid: &[u8],
) -> String {
    let prefix = match path {
        AdmissionPath::Relay => "r",
        AdmissionPath::Direct => "d",
    };
    format!(
        "{prefix}-{}-{}-{}",
        hex::encode(initial_dcid),
        client_addr.ip(),
        client_addr.port()
    )
}

fn valid_direct_candidate(
    addr: SocketAddr,
    broker_addr: SocketAddr,
    local_addr: SocketAddr,
    relay_endpoint: Option<SocketAddr>,
) -> bool {
    addr.is_ipv4()
        && !addr.ip().is_unspecified()
        && addr.port() != 0
        && addr != broker_addr
        && addr != local_addr
        && relay_endpoint.is_none_or(|r| addr != r)
}

fn path_recv_packets(conn: &quiche::Connection, local: SocketAddr, peer: SocketAddr) -> u64 {
    conn.path_stats()
        .find(|p| p.local_addr == local && p.peer_addr == peer)
        .map_or(0, |p| p.recv as u64)
}

fn bump_fallback_backoff(health: &mut PathHealth, now: Instant) {
    let shift = u32::from(health.upgrade_backoff_level.min(3));
    let cooldown_ms =
        (FALLBACK_BACKOFF_BASE_MS.saturating_mul(1u64 << shift)).min(FALLBACK_BACKOFF_MAX_MS);
    health.upgrade_backoff_level = health.upgrade_backoff_level.saturating_add(1);
    health.upgrade_cooldown_until = now + Duration::from_millis(cooldown_ms);
    health.bg_discovery_sent = 0;
    health.next_bg_discovery_at = Some(health.upgrade_cooldown_until);
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_of_small_control_events_larger_than_one_event_may_be_is_all_read() {
        // 512 queued notices of ~700 bytes arrive in one poll, in 4 KiB reads.
        let event = |n: usize| {
            format!(
                "id: {n}\nevent: admitted\ndata: {{\"seq\":{n},\"pad\":\"{}\"}}\n\n",
                "x".repeat(660)
            )
        };
        let burst: String = (1..=511).map(event).collect::<String>()
            + "id: 512\nevent: admission_cancelled\ndata: {\"seq\":512}\n\n";
        assert!(burst.len() > 2 * MAX_CONTROL_BODY);

        let mut body = Vec::new();
        let mut events = Vec::new();
        for chunk in burst.as_bytes().chunks(4096) {
            buffer_control_events(&mut body, chunk, &mut events).unwrap();
        }
        assert!(body.is_empty());
        assert_eq!(events.len(), 512);
        let (name, data) = parse_sse_event(events.last().unwrap());
        assert_eq!(name, "admission_cancelled");
        assert_eq!(data, "{\"seq\":512}");

        // One event that never ends is still refused.
        let mut body = Vec::new();
        let endless = vec![b'x'; MAX_CONTROL_BODY];
        assert!(buffer_control_events(&mut body, &endless, &mut events).is_err());
    }

    #[test]
    fn bootstrap_and_rotated_cids_route_to_the_correct_device() {
        let caller = 0x01020304;
        let origin = 0x11223344;
        let boot = bootstrap_scid(Some(caller), origin).unwrap();
        assert_eq!(boot.len(), 17);
        assert_eq!(
            boot.get(..9).unwrap(),
            &[0xe1, 1, 2, 3, 4, 0x11, 0x22, 0x33, 0x44]
        );
        let second = bootstrap_scid(Some(caller), origin).unwrap();
        assert_ne!(boot.get(9..), second.get(9..));
        let spare = device_cid(Some(caller)).unwrap();
        assert_eq!(spare.cid.len(), 17);
        assert_eq!(spare.cid.get(..5).unwrap(), &[0xe0, 1, 2, 3, 4]);
        let second_spare = device_cid(Some(caller)).unwrap();
        assert_ne!(spare.cid, second_spare.cid);
        assert_ne!(spare.reset_token, second_spare.reset_token);
    }

    #[test]
    fn connection_ref_is_bounded_printable_ascii_and_unique_across_paths() {
        let addr: SocketAddr = "198.51.100.255:65535".parse().unwrap();
        let dcid = [0xab; 20];
        let direct = make_connection_ref(AdmissionPath::Direct, addr, &dcid);
        let relay = make_connection_ref(AdmissionPath::Relay, addr, &dcid);
        assert_ne!(direct, relay);
        assert!(direct.len() <= 128 && relay.len() <= 128);
        assert!(direct.bytes().all(|b| (0x21..=0x7e).contains(&b)));
        assert!(relay.bytes().all(|b| (0x21..=0x7e).contains(&b)));
    }

    #[test]
    fn device_commands_resolve_on_either_side_of_queue_shutdown() {
        let poll = Poll::new().unwrap();
        let wake = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN).unwrap());
        let shared = DeviceShared::new(wake);

        let (rx1, tx1) = AdmissionRequest::new(shared.wake.clone());
        shared
            .enqueue_cmd(DeviceCmd::Admit {
                required: vec![],
                service_id: "a8824611-c79e-4c37-b280-9c477a1bb550".into(),
                body: None,
                reply: tx1,
            })
            .unwrap();

        shared.close_cmds("device down");
        shared.mark_closed("device down".into());

        assert!(matches!(rx1.wait(), Err(Error::Closed(_))));

        let (tx2, _rx2) = mpsc::sync_channel(1);
        assert!(matches!(
            shared.enqueue_cmd(DeviceCmd::CancelAdmission {
                admission_id: "0123456789abcdef0123456789abcdef01".into(),
                reply: tx2,
            }),
            Err(Error::Closed(_))
        ));
    }

    #[test]
    fn h3_service_listener_registration_duplicate_and_teardown_wake() {
        let poll = Poll::new().unwrap();
        let wake = Arc::new(Waker::new(poll.registry(), WAKE_TOKEN).unwrap());
        let shared = DeviceShared::new(wake);
        let svc = "a8824611-c79e-4c37-b280-9c477a1bb550";

        // Requires an already-registered service.
        assert!(matches!(
            shared.attach_h3_listener(svc),
            Err(Error::InvalidConfig(_))
        ));

        shared.mark_service_registered(svc);
        let listener_shared = shared.attach_h3_listener(svc).unwrap();
        let listener = H3ServiceListener {
            shared: listener_shared,
            device: shared.clone(),
        };
        assert_eq!(listener.service_id(), svc);

        // Duplicate attachment for the same service is refused (no double-delivery).
        assert!(matches!(
            shared.attach_h3_listener(svc),
            Err(Error::InvalidConfig(_))
        ));

        // Blocking accept wakes with Ok(None) on unserve/teardown.
        let waiter = thread::spawn(move || listener.accept());
        thread::sleep(Duration::from_millis(20));
        shared.mark_service_unregistered(svc);
        assert!(matches!(waiter.join().unwrap(), Ok(None)));

        // Re-registering allows re-attaching a fresh listener cleanly, and mark_closed wakes it.
        shared.mark_service_registered(svc);
        let listener2 = H3ServiceListener {
            shared: shared.attach_h3_listener(svc).unwrap(),
            device: shared.clone(),
        };
        let waiter2 = thread::spawn(move || listener2.accept());
        thread::sleep(Duration::from_millis(20));
        shared.mark_closed("endpoint closed".into());
        assert!(matches!(waiter2.join().unwrap(), Ok(None)));
    }

    #[test]
    fn gateway_h3_pin_requires_live_control_server_spki_and_never_trusts_alternate_announced_key() {
        let control_spki = [0x11; 32];
        let wrong_spki = [0x22; 32];
        let peer_spki = [0x33; 32];

        // Gateway H3 fails closed when control server SPKI was not proven (e.g. resumed session).
        assert_eq!(
            resolve_expected_origin_peer_spki(wire::AuthMethod::Oauth, wrong_spki, None),
            Err("missing_control_server_spki")
        );

        // Gateway H3 rejects any announced SPKI that differs from the live control server SPKI —
        // broker-announced `gateway_spki` / `peer_spki` is a cross-check only, never an alternate
        // trusted key.
        assert_eq!(
            resolve_expected_origin_peer_spki(
                wire::AuthMethod::Oauth,
                wrong_spki,
                Some(control_spki),
            ),
            Err("gateway_spki_mismatch")
        );

        // Gateway H3 accepts ONLY when announced SPKI matches the live control server SPKI.
        assert_eq!(
            resolve_expected_origin_peer_spki(
                wire::AuthMethod::Oauth,
                control_spki,
                Some(control_spki),
            ),
            Ok(control_spki)
        );

        // Peer E2E sessions stay completely separate and pin the peer's own principal/service SPKI
        // even when control_server_spki differs or is absent.
        assert_eq!(
            resolve_expected_origin_peer_spki(
                wire::AuthMethod::Mtls,
                peer_spki,
                Some(control_spki),
            ),
            Ok(peer_spki)
        );
        assert_eq!(
            resolve_expected_origin_peer_spki(wire::AuthMethod::Mtls, peer_spki, None),
            Ok(peer_spki)
        );
    }

    #[test]
    fn control_session_ticket_scoping_checks_hostname_and_client_spki() {
        let client_a = [0xaa; 32];
        let client_b = [0xbb; 32];
        let server_1 = [0x11; 32];
        let ticket = ControlSessionTicket {
            broker_server_name: "devices.tktk.link".into(),
            client_spki: client_a,
            server_spki: server_1,
            early_bind: false,
            session_bytes: Zeroizing::new(vec![1, 2, 3]),
        };

        assert_eq!(ticket.broker_server_name(), "devices.tktk.link");
        assert_eq!(ticket.client_spki(), client_a);
        assert_eq!(ticket.server_spki(), server_1);
        assert!(ticket.matches_scope("DEVICES.TKTK.LINK.", &client_a));
        assert!(!ticket.matches_scope("devices.other.link", &client_a));
        assert!(!ticket.matches_scope("devices.tktk.link", &client_b));
    }

    #[test]
    fn valid_direct_candidate_rejects_broker_relay_self_and_unspecified() {
        let broker: SocketAddr = "203.0.113.1:443".parse().unwrap();
        let relay: SocketAddr = "203.0.113.2:443".parse().unwrap();
        let local: SocketAddr = "198.51.100.10:50000".parse().unwrap();
        let peer: SocketAddr = "198.51.100.20:51000".parse().unwrap();

        assert!(valid_direct_candidate(peer, broker, local, Some(relay)));
        assert!(!valid_direct_candidate(broker, broker, local, Some(relay)));
        assert!(!valid_direct_candidate(relay, broker, local, Some(relay)));
        assert!(!valid_direct_candidate(local, broker, local, Some(relay)));
        assert!(!valid_direct_candidate(
            "0.0.0.0:51000".parse().unwrap(),
            broker,
            local,
            Some(relay)
        ));
        assert!(!valid_direct_candidate(
            "198.51.100.20:0".parse().unwrap(),
            broker,
            local,
            Some(relay)
        ));
        assert!(!valid_direct_candidate(
            "[::1]:51000".parse().unwrap(),
            broker,
            local,
            Some(relay)
        ));
    }

    #[test]
    fn fallback_backoff_grows_exponentially_and_caps_to_prevent_oscillation() {
        let now = Instant::now();
        let mut h = PathHealth::new(now, DialStrategy::DirectFirstThenRelay);
        assert!(h.auto_enabled);
        let mut prev_delay = Duration::ZERO;
        for _ in 0..6 {
            bump_fallback_backoff(&mut h, now);
            let delay = h.upgrade_cooldown_until.saturating_duration_since(now);
            assert!(delay >= prev_delay);
            assert!(delay <= Duration::from_millis(FALLBACK_BACKOFF_MAX_MS));
            prev_delay = delay;
        }
        assert_eq!(prev_delay, Duration::from_millis(FALLBACK_BACKOFF_MAX_MS));

        let relay_only = PathHealth::new(now, DialStrategy::RelayOnly);
        assert!(!relay_only.auto_enabled);
        let direct_only = PathHealth::new(now, DialStrategy::DirectOnly);
        assert!(!direct_only.auto_enabled);
    }
}
