//! Error types for the Tk Link native devices relay SDK.

use std::io;

use crate::tls::HandshakeAlert;

/// Convenient result alias for [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by caller and origin relay operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid caller or origin configuration (non-IPv4 peer, bad service UUID, empty trust roots, etc.).
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// TLS certificate, trust-store, handshake, ALPN, or peer verification failure.
    #[error("TLS error: {0}")]
    Tls(String),

    /// Underlying QUIC transport error.
    #[error("QUIC error: {0}")]
    Quic(String),

    /// HTTP/3 framing or capability error (for example, missing extended CONNECT support).
    #[error("HTTP/3 error: {0}")]
    Http3(String),

    /// Broker rejected an HTTP/3 control or CONNECT request with a non-2xx status.
    #[error("broker rejected request with HTTP {status}{}{}", format_opt_code(.code), format_opt_message(.message))]
    BrokerRejected {
        /// HTTP status code returned by `devices.<base>`.
        status: u16,
        /// Optional `x-tklink-error` header code returned by the broker.
        code: Option<String>,
        /// Optional response body snippet returned by the broker.
        message: Option<String>,
    },

    /// No one live origin supports the entire request.
    #[error(
        "no origin supports all required capabilities (available combinations: {combinations:?})"
    )]
    CapabilitiesUnavailable {
        /// Requested strings offered by at least one origin, in request order.
        supported: Vec<String>,
        /// Distinct complete sets offered by individual origins.
        combinations: Vec<Vec<String>>,
    },

    /// An inner (device-to-device) handshake was refused. `by_peer` says which side refused.
    /// `alert` is the TLS alert that was sent, or `None` when this endpoint's handshake
    /// verifier returned [`HandshakeVerdict::Ignore`](crate::HandshakeVerdict::Ignore) and
    /// nothing was sent.
    #[error("inner handshake refused by {}{}", if *.by_peer { "the peer" } else { "this endpoint" }, format_opt_alert(.alert))]
    HandshakeRejected {
        /// `true` when the peer sent the alert, `false` when this endpoint refused the peer.
        by_peer: bool,
        /// The TLS alert, when one was sent.
        alert: Option<HandshakeAlert>,
    },

    /// Wire framing or relay protocol contract violation.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// An in-band refusal on a relayed Initial. This is a retry hint only,
    /// since the peer handshake has not authenticated the origin yet.
    #[error("relay route unavailable")]
    RouteUnavailable,

    /// Operation exceeded its configured deadline.
    #[error("timed out waiting for {0}")]
    Timeout(&'static str),

    /// Relay session or control connection was closed cleanly or torn down remotely.
    #[error("connection closed: {0}")]
    Closed(String),

    /// Underlying OS/socket I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

fn format_opt_code(code: &Option<String>) -> String {
    match code {
        Some(c) if !c.is_empty() => format!(" ({c})"),
        _ => String::new(),
    }
}

fn format_opt_message(msg: &Option<String>) -> String {
    match msg {
        Some(m) if !m.is_empty() => format!(": {m}"),
        _ => String::new(),
    }
}

fn format_opt_alert(alert: &Option<HandshakeAlert>) -> String {
    match alert {
        Some(alert) => format!(" with TLS alert {alert}"),
        None => " without a response".to_owned(),
    }
}

/// Like [`classify_quic_close`] for an inner handshake that did not complete: a TLS alert
/// from either side becomes a typed [`Error::HandshakeRejected`].
pub(crate) fn classify_handshake_close(label: &str, conn: &quiche::Connection) -> Error {
    let alert_of = |err: &quiche::ConnectionError| {
        (!err.is_app && (0x0100..=0x01ff).contains(&err.error_code))
            .then(|| HandshakeAlert::from_code((err.error_code & 0xff) as u8))
    };
    if !conn.is_timed_out() {
        if let Some(alert) = conn.peer_error().and_then(alert_of) {
            return Error::HandshakeRejected {
                by_peer: true,
                alert: Some(alert),
            };
        }
        if let Some(alert) = conn.local_error().and_then(alert_of) {
            return Error::HandshakeRejected {
                by_peer: false,
                alert: Some(alert),
            };
        }
    }
    classify_quic_close(label, conn)
}

pub(crate) fn classify_quic_close(label: &str, conn: &quiche::Connection) -> Error {
    if conn.is_timed_out() {
        return Error::Closed(format!("{label} timed out"));
    }
    if let Some(err) = conn.peer_error() {
        let reason = String::from_utf8_lossy(&err.reason);
        if !err.is_app && (0x0100..=0x01ff).contains(&err.error_code) {
            let alert = (err.error_code & 0xff) as u8;
            return Error::Tls(format!(
                "{label} rejected by peer with TLS alert 0x{alert:02x} ({}) {}",
                tls_alert_name(alert),
                reason
            ));
        }
        return Error::Closed(format!(
            "{label} closed by peer (app={}, code=0x{:x}, reason={reason:?})",
            err.is_app, err.error_code
        ));
    }
    if let Some(err) = conn.local_error() {
        let reason = String::from_utf8_lossy(&err.reason);
        if !err.is_app && (0x0100..=0x01ff).contains(&err.error_code) {
            let alert = (err.error_code & 0xff) as u8;
            return Error::Tls(format!(
                "{label} failed local TLS verification with alert 0x{alert:02x} ({}) {}",
                tls_alert_name(alert),
                reason
            ));
        }
        return Error::Quic(format!(
            "{label} closed locally (app={}, code=0x{:x}, reason={reason:?})",
            err.is_app, err.error_code
        ));
    }
    Error::Closed(format!("{label} closed"))
}

pub(crate) fn tls_alert_name(alert: u8) -> &'static str {
    match alert {
        0 => "close_notify",
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        48 => "unknown_ca",
        49 => "access_denied",
        112 => "unrecognized_name",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => "tls_alert",
    }
}
