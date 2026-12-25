//! Rust SDK for both **caller** and **origin** roles of the Tk Link native QUIC devices relay
//! (`devices.<base>`), including native QUIC admissions and gateway-terminated OAuth HTTP/3.
//!
//! Use [`connect`] to open a peer session in one call, including broker setup and admission.
//!
//! Use [`AdmissionSession::monitor`] for an end-to-end peer connection or
//! [`DeviceEndpoint::monitor`] for the independent broker control connection.
//! [`ConnectionMonitor::snapshot`] reads quiche state and counters in one driver call.
//!
//! # Architecture
//!
//! ## Native QUIC Admissions & OAuth HTTP/3 Gateway (`DeviceEndpoint`, recommended)
//!
//! [`DeviceEndpoint`] multiplexes an authenticated `devices.<base>` HTTP/3 control connection,
//! outbound peer caller dials ([`DeviceEndpoint::request_admission`] + [`DeviceEndpoint::dial`] /
//! [`DeviceEndpoint::dial_with_options`]), and inbound origin serving
//! ([`DeviceEndpoint::serve_service`]) over a shared UDP socket. When native UDP fails during
//! connection setup, the endpoint tries WebTransport over HTTP/3, WebTransport over HTTP/2,
//! and finally WebSocket over TLS. Each fallback carries the original QUIC datagrams and
//! preserves independent control and peer TLS authentication.
//!
//! * **Ordinary registration**: [`DeviceEndpoint::serve_service`] registers a service with no
//!   extra opt-in flags. Native callers and gateways share the admitted QUIC listener.
//! * **Control & consent notices**: [`DeviceEndpoint::accept_notice_timeout`] yields ordered
//!   [`AdmissionNotice::OAuthAuthorized`], [`AdmissionNotice::Admitted`], and
//!   [`AdmissionNotice::Cancelled`] events, each carrying the authoritative `membership_id`
//!   and layered [`AuthContext`]. [`AdmissionNotice::InviteRedeemed`] carries the committed
//!   invitation-to-grant mapping and the redeemer and grantee identities.
//! * **Per-request & per-stream context**:
//!   * On sessions negotiating `h3`, [`AdmissionSession::accept_h3_request`] /
//!     [`AdmissionSession::accept_h3_request_timeout`] returns streaming [`H3OriginRequest`]
//!     handles exposing [`H3OriginRequest::membership_id`] and
//!     [`H3OriginRequest::auth_context`] for membership and transport identity, plus
//!     [`H3OriginRequest::oauth`] for the verified per-stream delegation.
//!   * For other ALPNs, [`AdmissionSession::accept_stream`] returns
//!     [`RelayStream`] handles exposing [`RelayStream::membership_id`] and
//!     [`RelayStream::auth_context`] at delivery without modifying opaque stream bytes.
//!
//! See `examples/oauth_http_origin.rs` for a complete runnable origin example.
//!
//! # Security
//!
//! Insecure certificate verification defaults are intentionally absent: both outer broker TLS
//! and inner admission/gateway TLS always verify the peer certificate and SPKI pin.

pub mod admission;
pub use admission::HostConnection;
pub use http;
pub mod carrier;
mod carrier_h2;
mod carrier_h3;
mod carrier_wss;
pub mod error;
pub mod h3_server;
mod portable;
mod udp;

pub mod stream;
pub mod stun;
pub mod tls;
pub mod wire;

pub use admission::{
    AdmissionAuthorizer, AdmissionRequest, AdmissionRole, AdmissionSession, AdmissionSessionInfo,
    AdmissionUpdate, ConnectionError, ConnectionMonitor, ConnectionSnapshot, ConnectionState,
    ConnectionStateWatch, ConnectionStatus, ControlSessionTicket, DeviceClient, DeviceConfig,
    DeviceEndpoint, DeviceTimeouts, DialOptions, DialStrategy, H3ServiceListener, HandshakePeer,
    HandshakeVerifier, PathEvent, PathHealthSnapshot, PathStats, PeerConnection, Stats, connect,
    connect_member, connect_member_with_transport, connect_with_capabilities, paired_members,
};
pub use carrier::{CarrierConfig, ControlTransport, TransportPreference, TransportStats};
pub use error::{Error, Result};
pub use h3_server::{H3OriginRequest, OAuthDelegation};

pub use stream::RelayStream;
pub use stun::{DEFAULT_STUN_PROBE_MIN_INTERVAL, UdpRecoverySignal};
pub use tls::{
    HandshakeAlert, HandshakeVerdict, TlsIdentity, TrustRoots, parse_spki_sha256_hex, spki_sha256,
};
pub use wire::{
    Admission, AdmissionNotice, AdmissionPath, AdmissionRegistration, AdmissionSubject,
    AdmittedNotice, AttemptAuthorization, AuthContext, AuthMethod, CallerIdentity, CancelledNotice,
    DiscoveryDirection, DiscoveryObservedNotice, DiscoveryPacket, DiscoveryPacketKind,
    DiscoveryReportRequest, DiscoveryRole, DiscoverySecret, FlowKey, HandshakeEvent,
    HandshakeReportRequest, HttpMembership, InviteRedeemedNotice, ListenerKind, MemberProfile,
    MembershipChangedNotice, NoticesBatch, OAuthAuthContext, OAuthAuthorizedNotice, ServiceInvite,
    ServiceInviteItem, SessionMode, SubjectKind, SuppliedCid, TransportPeerContext,
    TransportPeerRole, UnknownNotice,
};
