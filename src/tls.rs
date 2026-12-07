//! Strict TLS identity and trust configuration for outer (broker) and inner (origin) QUIC legs.
//!
//! No insecure certificate verification bypasses are provided. Both the broker TLS connection
//! and the inner origin TLS connection always verify the peer certificate chain and hostname
//! against explicit trust roots (or Mozilla WebPKI roots).

use crate::error::{Error, Result};
use boring::{
    pkey::PKey,
    sha::{Sha256, sha256},
    ssl::{
        SelectCertError, SslAlert, SslContext, SslContextBuilder, SslMethod, SslVerifyError,
        SslVerifyMode,
    },
    x509::X509,
};
use std::{
    fs,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;

/// A certificate (or certificate chain) plus its private key, stored as DER bytes in memory.
///
/// Private key bytes are wrapped in [`Zeroizing`] so they are wiped on drop.
#[derive(Clone)]
pub struct TlsIdentity {
    /// Leaf certificate DER followed by any intermediate CA certificates.
    cert_chain_der: Vec<Vec<u8>>,
    /// Private key DER (PKCS#8 or algorithm-specific private key DER).
    private_key_der: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsIdentity")
            .field("cert_count", &self.cert_chain_der.len())
            .field("private_key_der", &"<redacted>")
            .finish()
    }
}

impl TlsIdentity {
    /// Creates an identity from a single DER-encoded certificate and DER-encoded private key.
    pub fn from_der(cert_der: Vec<u8>, private_key_der: Vec<u8>) -> Result<Self> {
        Self::from_der_chain(vec![cert_der], private_key_der)
    }

    /// Creates an identity from a DER-encoded certificate chain (leaf first) and DER private key.
    pub fn from_der_chain(cert_chain_der: Vec<Vec<u8>>, private_key_der: Vec<u8>) -> Result<Self> {
        if cert_chain_der.is_empty() {
            return Err(Error::InvalidConfig(
                "certificate chain must contain at least one certificate".into(),
            ));
        }
        let identity = Self {
            cert_chain_der,
            private_key_der: Zeroizing::new(private_key_der),
        };
        // Validate parseability and key/cert match eagerly.
        identity.validate()?;
        Ok(identity)
    }

    /// Parses a PEM-encoded certificate (or chain) and PEM-encoded private key.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        let certs = X509::stack_from_pem(cert_pem)
            .map_err(|e| Error::Tls(format!("failed to parse certificate PEM: {e}")))?;
        if certs.is_empty() {
            return Err(Error::Tls(
                "certificate PEM contained no X.509 certificates".into(),
            ));
        }
        let mut cert_chain_der = Vec::with_capacity(certs.len());
        for cert in certs {
            let der = cert
                .to_der()
                .map_err(|e| Error::Tls(format!("failed to encode certificate DER: {e}")))?;
            cert_chain_der.push(der);
        }
        let pkey = PKey::private_key_from_pem(key_pem)
            .map_err(|e| Error::Tls(format!("failed to parse private key PEM: {e}")))?;
        let key_der = pkey
            .private_key_to_der_pkcs8()
            .map_err(|e| Error::Tls(format!("failed to encode private key PKCS#8 DER: {e}")))?;
        Self::from_der_chain(cert_chain_der, key_der)
    }

    /// Reads a PEM-encoded certificate (or chain) and PEM-encoded private key from disk.
    pub fn from_pem_files(cert_path: impl AsRef<Path>, key_path: impl AsRef<Path>) -> Result<Self> {
        let cert_pem = fs::read(cert_path.as_ref()).map_err(|e| {
            Error::InvalidConfig(format!(
                "failed to read certificate file {}: {e}",
                cert_path.as_ref().display()
            ))
        })?;
        let key_pem = Zeroizing::new(fs::read(key_path.as_ref()).map_err(|e| {
            Error::InvalidConfig(format!(
                "failed to read private key file {}: {e}",
                key_path.as_ref().display()
            ))
        })?);
        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Returns the leaf certificate's DER bytes.
    pub fn leaf_cert_der(&self) -> &[u8] {
        self.cert_chain_der.first().map_or(&[], Vec::as_slice)
    }

    /// Computes the SHA-256 hash of the leaf certificate's SubjectPublicKeyInfo (SPKI),
    /// matching the principal fingerprint Tk Link keys registrations on.
    pub fn spki_sha256(&self) -> Result<[u8; 32]> {
        spki_sha256(self.leaf_cert_der())
    }

    /// Computes the lowercase hex-encoded SHA-256 digest of the leaf certificate's SPKI.
    pub fn spki_sha256_hex(&self) -> Result<String> {
        Ok(hex::encode(self.spki_sha256()?))
    }

    fn validate(&self) -> Result<()> {
        let mut builder = SslContext::builder(SslMethod::tls())
            .map_err(|e| Error::Tls(format!("failed to create SSL context: {e}")))?;
        self.apply_to(&mut builder)
    }

    pub(crate) fn apply_to(&self, builder: &mut SslContextBuilder) -> Result<()> {
        let leaf_der = self
            .cert_chain_der
            .first()
            .ok_or_else(|| Error::Tls("empty certificate chain".into()))?;
        let leaf = X509::from_der(leaf_der)
            .map_err(|e| Error::Tls(format!("invalid leaf certificate DER: {e}")))?;
        builder
            .set_certificate(&leaf)
            .map_err(|e| Error::Tls(format!("failed to set certificate: {e}")))?;
        for extra_der in self.cert_chain_der.iter().skip(1) {
            let extra = X509::from_der(extra_der)
                .map_err(|e| Error::Tls(format!("invalid chain certificate DER: {e}")))?;
            builder
                .add_extra_chain_cert(extra)
                .map_err(|e| Error::Tls(format!("failed to add extra chain certificate: {e}")))?;
        }
        let key = PKey::private_key_from_der(&self.private_key_der)
            .map_err(|e| Error::Tls(format!("invalid private key DER: {e}")))?;
        builder
            .set_private_key(&key)
            .map_err(|e| Error::Tls(format!("failed to set private key: {e}")))?;
        builder
            .check_private_key()
            .map_err(|e| Error::Tls(format!("private key does not match certificate: {e}")))?;
        Ok(())
    }
}

/// Computes the SHA-256 digest of a DER-encoded X.509 certificate's SubjectPublicKeyInfo (SPKI).
pub fn spki_sha256(cert_der: &[u8]) -> Result<[u8; 32]> {
    let cert = X509::from_der(cert_der)
        .map_err(|e| Error::Tls(format!("invalid X.509 certificate DER: {e}")))?;
    x509_spki_sha256(&cert)
}

pub(crate) fn x509_spki_sha256(cert: &X509) -> Result<[u8; 32]> {
    let pubkey = cert.public_key().map_err(|e| {
        Error::Tls(format!(
            "failed to extract public key from certificate: {e}"
        ))
    })?;
    let spki = pubkey
        .public_key_to_der()
        .map_err(|e| Error::Tls(format!("failed to encode SPKI DER: {e}")))?;
    Ok(sha256(&spki))
}

/// Parses a 64-character hex-encoded SHA-256 SPKI pin into a 32-byte array.
pub fn parse_spki_sha256_hex(encoded: &str) -> Result<[u8; 32]> {
    if encoded.len() != 64 {
        return Err(Error::Protocol(format!(
            "invalid SPKI SHA-256 hex length: expected 64 chars, got {}",
            encoded.len()
        )));
    }
    let bytes = hex::decode(encoded)
        .map_err(|e| Error::Protocol(format!("invalid SPKI SHA-256 hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Protocol("invalid SPKI SHA-256 byte length".into()))
}

/// Constant-time equality for 32-byte cryptographic digests.
pub(crate) fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Computes RFC 2104 HMAC-SHA256 over `msg` using a 32-byte secret `key` via BoringSSL SHA-256.
pub(crate) fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> Result<[u8; 32]> {
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for (idx, &b) in key.iter().enumerate() {
        if let Some(slot) = ipad.get_mut(idx) {
            *slot ^= b;
        }
        if let Some(slot) = opad.get_mut(idx) {
            *slot ^= b;
        }
    }
    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    inner.update(msg);
    let inner_digest = inner.finish();

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(&inner_digest);
    Ok(outer.finish())
}

/// Trust anchors used to verify a TLS peer (broker or inner origin).
///
/// Always requires a non-empty root store; there is intentionally no insecure skip-verify mode.
#[derive(Clone, Debug)]
pub enum TrustRoots {
    /// Compiled-in Mozilla WebPKI root certificates (`webpki-root-certs`), portable across
    /// desktop and mobile targets without OS certificate-store dependencies.
    WebPkiRoots,
    /// Explicit DER-encoded X.509 trust anchors (CA certificates or pinned self-signed certs).
    CustomDer(Vec<Vec<u8>>),
}

impl TrustRoots {
    /// Creates custom trust roots from one or more DER-encoded X.509 certificates.
    pub fn from_der_certs(certs: Vec<Vec<u8>>) -> Result<Self> {
        if certs.is_empty() {
            return Err(Error::InvalidConfig(
                "custom trust roots must contain at least one certificate".into(),
            ));
        }
        for der in &certs {
            X509::from_der(der)
                .map_err(|e| Error::Tls(format!("invalid trust root certificate DER: {e}")))?;
        }
        Ok(Self::CustomDer(certs))
    }

    /// Parses one or more PEM-encoded X.509 trust anchors.
    pub fn from_pem(pem: &[u8]) -> Result<Self> {
        let certs = X509::stack_from_pem(pem)
            .map_err(|e| Error::Tls(format!("failed to parse trust roots PEM: {e}")))?;
        if certs.is_empty() {
            return Err(Error::InvalidConfig(
                "trust roots PEM contained no X.509 certificates".into(),
            ));
        }
        let mut ders = Vec::with_capacity(certs.len());
        for cert in certs {
            let der = cert
                .to_der()
                .map_err(|e| Error::Tls(format!("failed to encode trust root DER: {e}")))?;
            ders.push(der);
        }
        Ok(Self::CustomDer(ders))
    }

    /// Reads one or more PEM-encoded X.509 trust anchors from disk.
    pub fn from_pem_file(path: impl AsRef<Path>) -> Result<Self> {
        let pem = fs::read(path.as_ref()).map_err(|e| {
            Error::InvalidConfig(format!(
                "failed to read trust roots file {}: {e}",
                path.as_ref().display()
            ))
        })?;
        Self::from_pem(&pem)
    }

    pub(crate) fn apply_to(&self, builder: &mut SslContextBuilder) -> Result<()> {
        let store = builder.cert_store_mut();
        match self {
            Self::WebPkiRoots => {
                if webpki_root_certs::TLS_SERVER_ROOT_CERTS.is_empty() {
                    return Err(Error::Tls("bundled WebPKI root store is empty".into()));
                }
                for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                    let x509 = X509::from_der(cert.as_ref()).map_err(|e| {
                        Error::Tls(format!("failed to parse bundled WebPKI root cert: {e}"))
                    })?;
                    store.add_cert(x509).map_err(|e| {
                        Error::Tls(format!("failed to add bundled WebPKI root cert: {e}"))
                    })?;
                }
            }
            Self::CustomDer(ders) => {
                if ders.is_empty() {
                    return Err(Error::InvalidConfig(
                        "custom trust roots must not be empty".into(),
                    ));
                }
                for der in ders {
                    let x509 = X509::from_der(der).map_err(|e| {
                        Error::Tls(format!("failed to parse custom trust root DER: {e}"))
                    })?;
                    store
                        .add_cert(x509)
                        .map_err(|e| Error::Tls(format!("failed to add custom trust root: {e}")))?;
                }
            }
        }
        Ok(())
    }
}

/// Builds a strict client `quiche::Config` with `verify_peer(true)` and explicit trust roots.
pub(crate) fn build_client_quic_config(
    trust: &TrustRoots,
    client_identity: Option<&TlsIdentity>,
    alpns: &[&[u8]],
    idle_timeout_ms: u64,
    active_cid_limit: u64,
    max_streams_bidi: u64,
    max_streams_uni: u64,
) -> Result<quiche::Config> {
    if alpns.is_empty() || alpns.iter().any(|a| a.is_empty()) {
        return Err(Error::InvalidConfig(
            "at least one non-empty ALPN protocol is required".into(),
        ));
    }
    let mut tls = SslContext::builder(SslMethod::tls())
        .map_err(|e| Error::Tls(format!("failed to create client SSL context: {e}")))?;
    trust.apply_to(&mut tls)?;
    if let Some(id) = client_identity {
        id.apply_to(&mut tls)?;
    }
    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
        .map_err(|e| Error::Quic(format!("failed to construct quiche client config: {e}")))?;
    // Always verify server cert chain + hostname (hostname set via quiche::connect(Some(sni), ...)).
    config.verify_peer(true);
    apply_transport_defaults(
        &mut config,
        alpns,
        idle_timeout_ms,
        active_cid_limit,
        max_streams_bidi,
        max_streams_uni,
    )?;
    Ok(config)
}

/// The SNI result recorded by an [`AdmissionProbe`]'s ClientHello callback.
type ClientHelloSniSlot = Arc<Mutex<Option<Result<Option<String>>>>>;

/// Silent pre-authorization view of an incoming admission handshake.
///
/// Wraps a throwaway server `quiche::Connection` that decrypts QUIC v1 Initial packets and
/// reassembles the ClientHello. Its BoringSSL early ClientHello callback
/// (`SSL_CTX_set_select_certificate_cb`) runs once the complete ClientHello has arrived, records
/// its SNI, and holds the handshake with `ssl_select_cert_retry` (`SSL_ERROR_PENDING_CERTIFICATE`,
/// which quiche treats as "not done yet"), so TLS never produces a ServerHello.
///
/// The connection is private and this type deliberately has no `send`: quiche would still ACK
/// the Initial packets it received, and nothing at all may be emitted before the broker
/// authorizes the attempt. The real connection is created afterwards and replays the held
/// datagrams.
pub(crate) struct AdmissionProbe {
    conn: quiche::Connection,
    client_hello_sni: ClientHelloSniSlot,
}

impl AdmissionProbe {
    /// Creates a probe server connection for one held admission attempt.
    pub(crate) fn accept(
        server_identity: &TlsIdentity,
        alpns: &[&[u8]],
        idle_timeout_ms: u64,
        scid: &[u8],
        local: std::net::SocketAddr,
        peer: std::net::SocketAddr,
    ) -> Result<Self> {
        let effective_alpns: Vec<&[u8]> = if alpns.is_empty() {
            vec![b"tklink-probe"]
        } else {
            alpns.to_vec()
        };
        let client_hello_sni: ClientHelloSniSlot = Arc::new(Mutex::new(None));
        let mut tls = SslContext::builder(SslMethod::tls())
            .map_err(|e| Error::Tls(format!("failed to create probe SSL context: {e}")))?;
        server_identity.apply_to(&mut tls)?;
        tls.set_verify(SslVerifyMode::NONE);
        let slot = Arc::clone(&client_hello_sni);
        tls.set_select_certificate_callback(move |hello| {
            if let Ok(mut slot) = slot.lock() {
                if slot.is_none() {
                    *slot = Some(parse_client_hello_body_sni(hello.as_bytes()));
                }
            }
            // Hold the handshake: no ServerHello is produced for a probe, ever.
            Err(SelectCertError::RETRY)
        });
        let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
            .map_err(|e| Error::Quic(format!("failed to construct quiche probe config: {e}")))?;
        apply_transport_defaults(&mut config, &effective_alpns, idle_timeout_ms, 2, 1, 1)?;
        let conn = quiche::accept(
            &quiche::ConnectionId::from_ref(scid),
            None,
            local,
            peer,
            &mut config,
        )
        .map_err(|e| Error::Quic(format!("failed to accept probe connection: {e}")))?;
        Ok(Self {
            conn,
            client_hello_sni,
        })
    }

    /// Feeds one received datagram to the probe. Never produces output.
    pub(crate) fn recv(
        &mut self,
        datagram: &mut [u8],
        info: quiche::RecvInfo,
    ) -> quiche::Result<usize> {
        self.conn.recv(datagram, info)
    }

    /// Returns the ClientHello SNI result once the complete ClientHello has been seen:
    /// `Ok(Some(host))`, `Ok(None)` when no SNI was offered, or `Err` when it is malformed.
    pub(crate) fn take_client_hello_sni(&mut self) -> Option<Result<Option<String>>> {
        self.client_hello_sni.lock().ok()?.take()
    }
}

/// Extracts the SNI from a ClientHello body as BoringSSL's early callback exposes it
/// (`SSL_CLIENT_HELLO`, without the 4-byte handshake header).
fn parse_client_hello_body_sni(body: &[u8]) -> Result<Option<String>> {
    let len = u32::try_from(body.len())
        .ok()
        .filter(|len| *len <= 0x00ff_ffff)
        .ok_or_else(|| Error::Protocol("oversized TLS ClientHello".into()))?;
    let mut message = Vec::with_capacity(body.len().saturating_add(4));
    message.push(0x01);
    message.extend_from_slice(len.to_be_bytes().get(1..).unwrap_or_default());
    message.extend_from_slice(body);
    parse_client_hello_sni(&message)
}

/// A TLS alert a [`HandshakeVerdict::Reject`] sends to the peer, and the alert a failed inner
/// handshake reports in [`Error::HandshakeRejected`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HandshakeAlert {
    /// `handshake_failure` (40).
    HandshakeFailure,
    /// `bad_certificate` (42).
    BadCertificate,
    /// `unsupported_certificate` (43).
    UnsupportedCertificate,
    /// `certificate_revoked` (44).
    CertificateRevoked,
    /// `certificate_expired` (45).
    CertificateExpired,
    /// `certificate_unknown` (46).
    CertificateUnknown,
    /// `unknown_ca` (48).
    UnknownCa,
    /// `access_denied` (49).
    AccessDenied,
    /// `certificate_required` (116).
    CertificateRequired,
    /// `no_application_protocol` (120).
    NoApplicationProtocol,
    /// Any other alert, by its TLS alert description code. Alerts received from a peer can
    /// carry any code. A verifier can send `illegal_parameter` (47), `insufficient_security`
    /// (71), `internal_error` (80) and `unrecognized_name` (112) this way; any other code is
    /// sent as `handshake_failure`.
    Other(u8),
}

impl HandshakeAlert {
    /// The TLS alert description code (RFC 8446 section 6).
    pub fn code(self) -> u8 {
        match self {
            Self::HandshakeFailure => 40,
            Self::BadCertificate => 42,
            Self::UnsupportedCertificate => 43,
            Self::CertificateRevoked => 44,
            Self::CertificateExpired => 45,
            Self::CertificateUnknown => 46,
            Self::UnknownCa => 48,
            Self::AccessDenied => 49,
            Self::CertificateRequired => 116,
            Self::NoApplicationProtocol => 120,
            Self::Other(code) => code,
        }
    }

    /// The alert for a TLS alert description code.
    pub fn from_code(code: u8) -> Self {
        match code {
            40 => Self::HandshakeFailure,
            42 => Self::BadCertificate,
            43 => Self::UnsupportedCertificate,
            44 => Self::CertificateRevoked,
            45 => Self::CertificateExpired,
            46 => Self::CertificateUnknown,
            48 => Self::UnknownCa,
            49 => Self::AccessDenied,
            116 => Self::CertificateRequired,
            120 => Self::NoApplicationProtocol,
            other => Self::Other(other),
        }
    }

    /// The alert's name in the TLS specification, such as `access_denied`.
    pub fn name(self) -> &'static str {
        crate::error::tls_alert_name(self.code())
    }
}

impl std::fmt::Display for HandshakeAlert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name(), self.code())
    }
}

/// What a [`HandshakeVerifier`](crate::HandshakeVerifier) decides about the peer of an inner
/// handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeVerdict {
    /// Let the handshake complete.
    Accept,
    /// Fail the handshake and tell the peer why: it receives this alert.
    Reject(HandshakeAlert),
    /// Fail the handshake and send the peer nothing further, so it sees only a timeout.
    Ignore,
}

/// An extra check run inside the inner TLS handshake after the key pin has matched, given the
/// peer's leaf certificate and then the certificates it sent after the leaf (both DER).
pub(crate) type PeerCertCheck = Box<dyn Fn(&[u8], &[Vec<u8>]) -> HandshakeVerdict + Send + Sync>;

/// What `check`, when there is one, decides about the certificates the peer presented.
fn peer_cert_verdict(
    check: Option<&PeerCertCheck>,
    ssl: &boring::ssl::SslRef,
    leaf: &boring::x509::X509,
) -> HandshakeVerdict {
    let Some(check) = check else {
        return HandshakeVerdict::Accept;
    };
    let unreadable = HandshakeVerdict::Reject(HandshakeAlert::BadCertificate);
    let Ok(leaf_der) = leaf.to_der() else {
        return unreadable;
    };
    // Whether the stack includes the leaf differs between the client and server side.
    let mut rest = Vec::new();
    for cert in ssl.peer_cert_chain().into_iter().flatten() {
        match cert.to_der() {
            Ok(der) if der != leaf_der => rest.push(der),
            Ok(_) => {}
            Err(_) => return unreadable,
        }
    }
    check(&leaf_der, &rest)
}

/// The verify-callback failure that makes BoringSSL send `alert`.
fn verify_failure(alert: HandshakeAlert) -> SslVerifyError {
    let alert = match alert.code() {
        40 => SslAlert::HANDSHAKE_FAILURE,
        42 => SslAlert::BAD_CERTIFICATE,
        43 => SslAlert::UNSUPPORTED_CERTIFICATE,
        44 => SslAlert::CERTIFICATE_REVOKED,
        45 => SslAlert::CERTIFICATE_EXPIRED,
        46 => SslAlert::CERTIFICATE_UNKNOWN,
        47 => SslAlert::ILLEGAL_PARAMETER,
        48 => SslAlert::UNKNOWN_CA,
        49 => SslAlert::ACCESS_DENIED,
        71 => SslAlert::INSUFFICIENT_SECURITY,
        80 => SslAlert::INTERNAL_ERROR,
        112 => SslAlert::UNRECOGNIZED_NAME,
        116 => SslAlert::CERTIFICATE_REQUIRED,
        120 => SslAlert::NO_APPLICATION_PROTOCOL,
        _ => SslAlert::HANDSHAKE_FAILURE,
    };
    SslVerifyError::Invalid(alert)
}

/// Builds a native-admission caller `quiche::Config` that presents `client_identity` for
/// normal TLS 1.3 client-certificate proof and pins the origin's leaf certificate SPKI to
/// `expected_origin_spki` (learned from the authenticated `POST /services/:id/admissions`
/// control response, never from SNI).
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_admission_client_quic_config(
    client_identity: &TlsIdentity,
    expected_origin_spki: [u8; 32],
    peer_check: Option<PeerCertCheck>,
    alpn: &[u8],
    idle_timeout_ms: u64,
    active_cid_limit: u64,
    max_streams_bidi: u64,
    max_streams_uni: u64,
) -> Result<quiche::Config> {
    if alpn.is_empty() {
        return Err(Error::InvalidConfig(
            "admission dial requires a non-empty ALPN protocol".into(),
        ));
    }
    let mut tls = SslContext::builder(SslMethod::tls()).map_err(|e| {
        Error::Tls(format!(
            "failed to create admission client SSL context: {e}"
        ))
    })?;
    client_identity.apply_to(&mut tls)?;
    tls.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let Some(cert) = ssl.peer_certificate() else {
            return Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REQUIRED));
        };
        let actual = x509_spki_sha256(&cert)
            .map_err(|_| SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))?;
        if !constant_time_eq_32(&actual, &expected_origin_spki) {
            return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
        }
        match peer_cert_verdict(peer_check.as_ref(), ssl, &cert) {
            HandshakeVerdict::Accept => Ok(()),
            HandshakeVerdict::Reject(alert) => Err(verify_failure(alert)),
            // The caller's driver sees the verdict through the check and sends nothing more.
            HandshakeVerdict::Ignore => Err(SslVerifyError::Invalid(SslAlert::ACCESS_DENIED)),
        }
    });
    // IMPORTANT: Do NOT call `config.verify_peer(...)` after setting `set_custom_verify_callback`,
    // because `quiche::Config::verify_peer` overwrites BoringSSL's verify callback.
    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
        .map_err(|e| {
            Error::Quic(format!(
                "failed to construct admission client quiche config: {e}"
            ))
        })?;
    apply_transport_defaults(
        &mut config,
        &[alpn],
        idle_timeout_ms,
        active_cid_limit,
        max_streams_bidi,
        max_streams_uni,
    )?;
    Ok(config)
}

/// Builds a native-admission origin `quiche::Config` that presents `server_identity`,
/// requires a TLS 1.3 client certificate (`FAIL_IF_NO_PEER_CERT`), and pins the caller's
/// leaf SPKI to `expected_peer_spki` (learned solely from authenticated control).
///
/// When the peer omits a certificate or presents a non-matching SPKI, or `peer_check` returns
/// [`HandshakeVerdict::Ignore`], `peer_key_rejected` is set to `true` and verification fails
/// before handshake completion so the driver can drop the connection silently without sending
/// a custom wire error or exposing app access.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_admission_server_quic_config(
    server_identity: &TlsIdentity,
    expected_peer_spki: [u8; 32],
    peer_check: Option<PeerCertCheck>,
    peer_key_rejected: Arc<AtomicBool>,
    alpns: &[&[u8]],
    idle_timeout_ms: u64,
    active_cid_limit: u64,
    max_streams_bidi: u64,
    max_streams_uni: u64,
) -> Result<quiche::Config> {
    if alpns.is_empty() || alpns.iter().any(|a| a.is_empty()) {
        return Err(Error::InvalidConfig(
            "origin requires at least one non-empty inner ALPN protocol".into(),
        ));
    }
    let mut tls = SslContext::builder(SslMethod::tls()).map_err(|e| {
        Error::Tls(format!(
            "failed to create admission server SSL context: {e}"
        ))
    })?;
    server_identity.apply_to(&mut tls)?;
    tls.set_custom_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        move |ssl| {
            let Some(cert) = ssl.peer_certificate() else {
                peer_key_rejected.store(true, Ordering::Release);
                return Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_REQUIRED));
            };
            let Ok(actual) = x509_spki_sha256(&cert) else {
                peer_key_rejected.store(true, Ordering::Release);
                return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
            };
            if !constant_time_eq_32(&actual, &expected_peer_spki) {
                peer_key_rejected.store(true, Ordering::Release);
                return Err(SslVerifyError::Invalid(SslAlert::CERTIFICATE_UNKNOWN));
            }
            match peer_cert_verdict(peer_check.as_ref(), ssl, &cert) {
                HandshakeVerdict::Accept => Ok(()),
                // The key is the admitted one, so the peer is told why it was refused.
                HandshakeVerdict::Reject(alert) => Err(verify_failure(alert)),
                HandshakeVerdict::Ignore => {
                    peer_key_rejected.store(true, Ordering::Release);
                    Err(SslVerifyError::Invalid(SslAlert::ACCESS_DENIED))
                }
            }
        },
    );
    // IMPORTANT: Do NOT call `config.verify_peer(...)` after setting `set_custom_verify_callback`.
    let mut config = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls)
        .map_err(|e| {
            Error::Quic(format!(
                "failed to construct admission server quiche config: {e}"
            ))
        })?;
    apply_transport_defaults(
        &mut config,
        alpns,
        idle_timeout_ms,
        active_cid_limit,
        max_streams_bidi,
        max_streams_uni,
    )?;
    Ok(config)
}

struct TlsReader<'a>(&'a [u8]);

impl<'a> TlsReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(Error::Protocol("truncated TLS ClientHello".into()));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        self.take(1)?
            .first()
            .copied()
            .ok_or_else(|| Error::Protocol("truncated TLS u8".into()))
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| Error::Protocol("truncated TLS u16".into()))?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u24(&mut self) -> Result<usize> {
        let b = self.take(3)?;
        let arr: [u8; 3] = b
            .try_into()
            .map_err(|_| Error::Protocol("truncated TLS u24".into()))?;
        Ok(((arr[0] as usize) << 16) | ((arr[1] as usize) << 8) | (arr[2] as usize))
    }
}

/// Extracts the TLS SNI (`server_name` extension, `host_name` type `0x00`) from a complete
/// TLS 1.3 `ClientHello` handshake message (including its 4-byte handshake header).
fn parse_client_hello_sni(client_hello: &[u8]) -> Result<Option<String>> {
    let mut reader = TlsReader(client_hello);
    let msg_type = reader.u8()?;
    if msg_type != 0x01 {
        return Err(Error::Protocol(format!(
            "expected TLS ClientHello (0x01), got 0x{msg_type:02x}"
        )));
    }
    let body_len = reader.u24()?;
    let body = reader.take(body_len)?;
    if !reader.0.is_empty() {
        return Err(Error::Protocol(
            "trailing bytes after TLS ClientHello message".into(),
        ));
    }

    let mut ch = TlsReader(body);
    let _legacy_version = ch.u16()?;
    let _random = ch.take(32)?;
    let session_id_len = ch.u8()? as usize;
    let _session_id = ch.take(session_id_len)?;
    let cipher_suites_len = ch.u16()? as usize;
    if cipher_suites_len == 0 || !cipher_suites_len.is_multiple_of(2) {
        return Err(Error::Protocol(
            "invalid cipher_suites length in ClientHello".into(),
        ));
    }
    let _cipher_suites = ch.take(cipher_suites_len)?;
    let compression_len = ch.u8()? as usize;
    let _compression = ch.take(compression_len)?;

    if ch.0.is_empty() {
        return Ok(None);
    }

    let ext_total_len = ch.u16()? as usize;
    let ext_bytes = ch.take(ext_total_len)?;
    if !ch.0.is_empty() {
        return Err(Error::Protocol(
            "trailing bytes after ClientHello extensions".into(),
        ));
    }

    let mut exts = TlsReader(ext_bytes);
    let mut sni: Option<String> = None;
    while !exts.0.is_empty() {
        let ext_type = exts.u16()?;
        let ext_len = exts.u16()? as usize;
        let ext_data = exts.take(ext_len)?;
        if ext_type == 0x0000 {
            if sni.is_some() {
                return Err(Error::Protocol(
                    "duplicate server_name extension in ClientHello".into(),
                ));
            }
            let mut sni_reader = TlsReader(ext_data);
            let list_len = sni_reader.u16()? as usize;
            let list_bytes = sni_reader.take(list_len)?;
            if !sni_reader.0.is_empty() {
                return Err(Error::Protocol(
                    "trailing bytes in server_name extension".into(),
                ));
            }
            let mut entries = TlsReader(list_bytes);
            while !entries.0.is_empty() {
                let name_type = entries.u8()?;
                let name_len = entries.u16()? as usize;
                let name_bytes = entries.take(name_len)?;
                if name_type == 0x00 {
                    if sni.is_some() {
                        return Err(Error::Protocol(
                            "duplicate host_name entry in server_name extension".into(),
                        ));
                    }
                    if name_bytes.is_empty() || name_bytes.len() > 255 {
                        return Err(Error::Protocol(
                            "invalid SNI host_name length in ClientHello".into(),
                        ));
                    }
                    let host = std::str::from_utf8(name_bytes).map_err(|_| {
                        Error::Protocol("non-UTF-8 SNI host_name in ClientHello".into())
                    })?;
                    if !host.is_ascii()
                        || host
                            .bytes()
                            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                    {
                        return Err(Error::Protocol(
                            "invalid ASCII characters in ClientHello SNI".into(),
                        ));
                    }
                    sni = Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    Ok(sni)
}

fn apply_transport_defaults(
    config: &mut quiche::Config,
    alpns: &[&[u8]],
    idle_timeout_ms: u64,
    active_cid_limit: u64,
    max_streams_bidi: u64,
    max_streams_uni: u64,
) -> Result<()> {
    config
        .set_application_protos(alpns)
        .map_err(|e| Error::Quic(format!("failed to set ALPNs: {e}")))?;
    config.set_max_idle_timeout(idle_timeout_ms);
    config.set_max_recv_udp_payload_size(1350);
    config.set_max_send_udp_payload_size(1200);
    config.set_initial_max_data(4 * 1024 * 1024);
    config.set_initial_max_stream_data_bidi_local(256 * 1024);
    config.set_initial_max_stream_data_bidi_remote(256 * 1024);
    config.set_initial_max_stream_data_uni(256 * 1024);
    config.set_initial_max_streams_bidi(max_streams_bidi);
    config.set_initial_max_streams_uni(max_streams_uni);
    config.set_active_connection_id_limit(active_cid_limit);
    config.enable_pacing(false);
    Ok(())
}

/// Generates `N` cryptographically random bytes using BoringSSL's CSPRNG.
pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    boring::rand::rand_bytes(&mut buf).map_err(|e| Error::Tls(format!("CSPRNG failure: {e}")))?;
    Ok(buf)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn empty_custom_roots_are_rejected() {
        assert!(TrustRoots::from_der_certs(Vec::new()).is_err());
        assert!(TrustRoots::from_pem(b"").is_err());
        assert!(TrustRoots::from_pem(b"not a cert").is_err());
    }

    #[test]
    fn empty_alpn_is_rejected() {
        assert!(
            build_client_quic_config(&TrustRoots::WebPkiRoots, None, &[], 30_000, 4, 16, 16)
                .is_err()
        );
        assert!(
            build_client_quic_config(&TrustRoots::WebPkiRoots, None, &[b""], 30_000, 4, 16, 16)
                .is_err()
        );
    }

    #[test]
    fn webpki_roots_build_valid_client_config() {
        let cfg =
            build_client_quic_config(&TrustRoots::WebPkiRoots, None, &[b"h3"], 30_000, 4, 32, 32);
        assert!(cfg.is_ok());
    }

    fn make_self_signed_identity(cn: &str) -> TlsIdentity {
        use boring::{
            asn1::Asn1Time,
            bn::BigNum,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            x509::{X509Builder, X509NameBuilder},
        };
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut x509 = X509Builder::new().unwrap();
        x509.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        x509.set_serial_number(&serial).unwrap();
        x509.set_subject_name(&name).unwrap();
        x509.set_issuer_name(&name).unwrap();
        x509.set_pubkey(&pkey).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(1).unwrap();
        x509.set_not_before(&not_before).unwrap();
        x509.set_not_after(&not_after).unwrap();
        x509.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert_der = x509.build().to_der().unwrap();
        let key_der = pkey.private_key_to_der_pkcs8().unwrap();
        TlsIdentity::from_der(cert_der, key_der).unwrap()
    }

    /// Every datagram a client sends before it hears back from the server.
    fn client_first_flight(client: &mut quiche::Connection) -> Vec<Vec<u8>> {
        let mut flight = Vec::new();
        let mut buf = [0u8; 1500];
        while let Ok((n, _)) = client.send(&mut buf) {
            flight.push(buf.get(..n).unwrap().to_vec());
        }
        flight
    }

    #[test]
    fn admission_probe_reads_sni_from_client_hello_split_across_initials_and_holds_tls() {
        let origin_id = make_self_signed_identity("origin-device");
        let client_addr: std::net::SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let server_addr: std::net::SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let sni = "adm1234567890abcdef.relay.tktk.link";

        // Long ALPN list forces the ClientHello across two Initial packets whatever the
        // key-share sizes are.
        let long_alpns: Vec<Vec<u8>> = (b'a'..=b'f').map(|c| vec![c; 255]).collect();
        let alpn_refs: Vec<&[u8]> = long_alpns.iter().map(Vec::as_slice).collect();
        let mut client_cfg = build_client_quic_config(
            &TrustRoots::CustomDer(vec![origin_id.cert_chain_der.first().unwrap().clone()]),
            None,
            &alpn_refs,
            10_000,
            4,
            16,
            16,
        )
        .unwrap();
        let mut client = quiche::connect(
            Some(sni),
            &quiche::ConnectionId::from_ref(&[0x11; 16]),
            client_addr,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();
        let flight = client_first_flight(&mut client);
        assert!(
            flight.len() >= 2,
            "ClientHello must span at least two Initial datagrams, got {}",
            flight.len()
        );

        let mut probe = AdmissionProbe::accept(
            &origin_id,
            &[b"tklink-test/1"],
            10_000,
            &[0x22; 16],
            server_addr,
            client_addr,
        )
        .unwrap();
        let info = quiche::RecvInfo {
            from: client_addr,
            to: server_addr,
        };
        let (last, earlier) = flight.split_last().unwrap();
        // Each datagram arrives in its own call; the partial ClientHello reveals nothing.
        for datagram in earlier {
            probe.recv(&mut datagram.clone(), info).unwrap();
            assert!(probe.take_client_hello_sni().is_none());
        }
        probe.recv(&mut last.clone(), info).unwrap();
        assert_eq!(
            probe.take_client_hello_sni().unwrap().unwrap().as_deref(),
            Some(sni)
        );
        assert!(probe.take_client_hello_sni().is_none(), "reported once");

        // TLS stays held: a retransmitted ClientHello neither resumes the handshake nor
        // re-reports the SNI.
        probe.recv(&mut last.clone(), info).unwrap();
        assert!(probe.take_client_hello_sni().is_none());
        assert!(!probe.conn.is_established());
        assert!(probe.conn.local_error().is_none());
        assert_no_server_flight(&mut probe, &mut client, info);
    }

    /// `AdmissionProbe` has no `send`, which is what keeps it silent. Reaching past that into
    /// the wrapped connection shows why it is needed and that TLS really is held: quiche would
    /// emit at most ACK-only Initials, never a ServerHello or any Handshake-epoch packet.
    fn assert_no_server_flight(
        probe: &mut AdmissionProbe,
        client: &mut quiche::Connection,
        to_probe: quiche::RecvInfo,
    ) {
        let to_client = quiche::RecvInfo {
            from: to_probe.to,
            to: to_probe.from,
        };
        let mut buf = [0u8; 1500];
        while let Ok((n, _)) = probe.conn.send(&mut buf) {
            let datagram = buf.get_mut(..n).unwrap();
            let hdr = quiche::Header::from_slice(datagram, 16).unwrap();
            assert_eq!(hdr.ty, quiche::Type::Initial, "only ACK Initials may exist");
            let _ = client.recv(datagram, to_client);
        }
        assert!(client.peer_cert().is_none(), "no server certificate");
        assert!(!client.is_established());
        assert!(client.local_error().is_none() && client.peer_error().is_none());
    }

    #[test]
    fn default_admission_client_hello_spans_two_initials_and_probe_reads_it() {
        let origin_id = make_self_signed_identity("origin-device");
        let caller_id = make_self_signed_identity("caller-device");
        let client_addr: std::net::SocketAddr = "127.0.0.1:41005".parse().unwrap();
        let server_addr: std::net::SocketAddr = "127.0.0.1:41006".parse().unwrap();
        let sni = "adm1234567890abcdef.relay.tktk.link";
        let mut client_cfg = build_admission_client_quic_config(
            &caller_id,
            origin_id.spki_sha256().unwrap(),
            None,
            b"tklink-test/1",
            10_000,
            4,
            16,
            16,
        )
        .unwrap();
        let mut client = quiche::connect(
            Some(sni),
            &quiche::ConnectionId::from_ref(&[0x55; 16]),
            client_addr,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();
        let flight = client_first_flight(&mut client);
        // The hybrid post-quantum key share BoringSSL offers by default does not fit in one
        // Initial, so a split ClientHello is the normal case.
        assert!(flight.len() >= 2, "got {} Initial datagrams", flight.len());

        let mut probe = AdmissionProbe::accept(
            &origin_id,
            &[b"tklink-test/1"],
            10_000,
            &[0x66; 16],
            server_addr,
            client_addr,
        )
        .unwrap();
        let info = quiche::RecvInfo {
            from: client_addr,
            to: server_addr,
        };
        let mut sni_res = None;
        for (i, datagram) in flight.iter().enumerate() {
            probe.recv(&mut datagram.clone(), info).unwrap();
            sni_res = probe.take_client_hello_sni();
            assert_eq!(sni_res.is_some(), i + 1 == flight.len());
        }
        assert_eq!(sni_res.unwrap().unwrap().as_deref(), Some(sni));
        assert_no_server_flight(&mut probe, &mut client, info);
    }

    #[test]
    fn admission_probe_reports_missing_sni_as_none() {
        let origin_id = make_self_signed_identity("origin-device");
        let caller_id = make_self_signed_identity("caller-device");
        let client_addr: std::net::SocketAddr = "127.0.0.1:41003".parse().unwrap();
        let server_addr: std::net::SocketAddr = "127.0.0.1:41004".parse().unwrap();
        let mut client_cfg = build_admission_client_quic_config(
            &caller_id,
            origin_id.spki_sha256().unwrap(),
            None,
            b"tklink-test/1",
            10_000,
            4,
            16,
            16,
        )
        .unwrap();
        let mut client = quiche::connect(
            None,
            &quiche::ConnectionId::from_ref(&[0x33; 16]),
            client_addr,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();
        let mut probe = AdmissionProbe::accept(
            &origin_id,
            &[b"tklink-test/1"],
            10_000,
            &[0x44; 16],
            server_addr,
            client_addr,
        )
        .unwrap();
        let info = quiche::RecvInfo {
            from: client_addr,
            to: server_addr,
        };
        for mut datagram in client_first_flight(&mut client) {
            probe.recv(&mut datagram, info).unwrap();
        }
        assert!(matches!(probe.take_client_hello_sni(), Some(Ok(None))));
        assert_no_server_flight(&mut probe, &mut client, info);
    }

    #[test]
    fn client_hello_body_sni_parser_rejects_truncated_and_duplicate_names() {
        // A minimal ClientHello body: version, random, empty session id, one suite, null comp.
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        assert_eq!(parse_client_hello_body_sni(&body).unwrap(), None);

        let name = b"adm1.relay.tktk.link";
        let entry = |name: &[u8]| {
            let mut e = vec![0x00];
            e.extend_from_slice(&(name.len() as u16).to_be_bytes());
            e.extend_from_slice(name);
            e
        };
        let with_sni = |entries: Vec<u8>| {
            let mut ext = (entries.len() as u16).to_be_bytes().to_vec();
            ext.extend_from_slice(&entries);
            let mut exts = vec![0x00, 0x00];
            exts.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            exts.extend_from_slice(&ext);
            let mut b = body.clone();
            b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            b.extend_from_slice(&exts);
            b
        };
        let good = with_sni(entry(name));
        assert_eq!(
            parse_client_hello_body_sni(&good).unwrap().as_deref(),
            Some("adm1.relay.tktk.link")
        );
        let mut twice = entry(name);
        twice.extend_from_slice(&entry(name));
        assert!(parse_client_hello_body_sni(&with_sni(twice)).is_err());
        assert!(parse_client_hello_body_sni(good.get(..good.len() - 3).unwrap()).is_err());
    }

    /// Runs an inner handshake between two pinned identities with optional peer checks and
    /// returns `(client established, server established, server flagged the peer)`.
    fn handshake_with_checks(
        client_check: Option<PeerCertCheck>,
        server_check: Option<PeerCertCheck>,
    ) -> (bool, bool, bool) {
        handshake_between(
            make_self_signed_identity("origin-device"),
            make_self_signed_identity("caller-device"),
            client_check,
            server_check,
        )
    }

    fn handshake_between(
        origin_id: TlsIdentity,
        caller_id: TlsIdentity,
        client_check: Option<PeerCertCheck>,
        server_check: Option<PeerCertCheck>,
    ) -> (bool, bool, bool) {
        handshake_alerts_between(origin_id, caller_id, client_check, server_check).0
    }

    /// Like [`handshake_between`], and also the TLS alert each side received from the other:
    /// `(alert the client received, alert the server received)`.
    #[allow(clippy::type_complexity)]
    fn handshake_alerts_between(
        origin_id: TlsIdentity,
        caller_id: TlsIdentity,
        client_check: Option<PeerCertCheck>,
        server_check: Option<PeerCertCheck>,
    ) -> (
        (bool, bool, bool),
        (Option<HandshakeAlert>, Option<HandshakeAlert>),
    ) {
        let client_addr: std::net::SocketAddr = "127.0.0.1:41021".parse().unwrap();
        let server_addr: std::net::SocketAddr = "127.0.0.1:41022".parse().unwrap();
        let mut client_cfg = build_admission_client_quic_config(
            &caller_id,
            origin_id.spki_sha256().unwrap(),
            client_check,
            b"tklink-test/1",
            10_000,
            4,
            16,
            16,
        )
        .unwrap();
        let rejected = Arc::new(AtomicBool::new(false));
        let mut server_cfg = build_admission_server_quic_config(
            &origin_id,
            caller_id.spki_sha256().unwrap(),
            server_check,
            rejected.clone(),
            &[b"tklink-test/1"],
            10_000,
            4,
            16,
            16,
        )
        .unwrap();
        let mut client = quiche::connect(
            Some("adm999.relay.tktk.link"),
            &quiche::ConnectionId::from_ref(&[0x41; 16]),
            client_addr,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();
        let mut server = quiche::accept(
            &quiche::ConnectionId::from_ref(&[0x42; 17]),
            None,
            server_addr,
            client_addr,
            &mut server_cfg,
        )
        .unwrap();
        let mut buf = [0u8; 1500];
        for _ in 0..16 {
            let mut moved = false;
            while let Ok((n, _)) = client.send(&mut buf) {
                moved = true;
                let _ = server.recv(
                    buf.get_mut(..n).unwrap(),
                    quiche::RecvInfo {
                        from: client_addr,
                        to: server_addr,
                    },
                );
            }
            while let Ok((n, _)) = server.send(&mut buf) {
                moved = true;
                let _ = client.recv(
                    buf.get_mut(..n).unwrap(),
                    quiche::RecvInfo {
                        from: server_addr,
                        to: client_addr,
                    },
                );
            }
            if !moved {
                break;
            }
        }
        let received = |conn: &quiche::Connection| {
            conn.peer_error()
                .filter(|err| !err.is_app && (0x0100..=0x01ff).contains(&err.error_code))
                .map(|err| HandshakeAlert::from_code((err.error_code & 0xff) as u8))
        };
        (
            (
                client.is_established() && !client.is_closed() && client.peer_error().is_none(),
                server.is_established(),
                rejected.load(Ordering::Acquire),
            ),
            (received(&client), received(&server)),
        )
    }

    #[test]
    fn a_peer_check_sees_the_pinned_certificate_and_can_fail_the_handshake_on_either_side() {
        use std::sync::Mutex;

        // Accepting checks see each peer's certificate and change nothing.
        let seen: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let record = |seen: &Arc<Mutex<Vec<Vec<u8>>>>| -> Option<PeerCertCheck> {
            let seen = seen.clone();
            Some(Box::new(move |der: &[u8], rest: &[Vec<u8>]| {
                assert!(rest.is_empty());
                seen.lock().unwrap().push(der.to_vec());
                HandshakeVerdict::Accept
            }))
        };
        assert_eq!(
            handshake_with_checks(record(&seen), record(&seen)),
            (true, true, false)
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().all(|der| spki_sha256(der).is_ok()));
        assert_ne!(seen.first(), seen.last());

        let identities = || {
            (
                make_self_signed_identity("origin-device"),
                make_self_signed_identity("caller-device"),
            )
        };
        let reject = |alert| -> Option<PeerCertCheck> {
            Some(Box::new(move |_, _| HandshakeVerdict::Reject(alert)))
        };

        // The caller rejects the origin: neither side is established, and the origin receives
        // exactly the alert the caller chose.
        let (origin, caller) = identities();
        let ((client, server, flagged), (_, server_received)) = handshake_alerts_between(
            origin,
            caller,
            reject(HandshakeAlert::CertificateExpired),
            None,
        );
        assert!(!client && !server && !flagged);
        assert_eq!(server_received, Some(HandshakeAlert::CertificateExpired));

        // The origin rejects the caller: the caller receives the chosen alert, and the origin
        // does not flag the peer for a silent drop, because the alert has to be sent.
        for alert in [
            HandshakeAlert::NoApplicationProtocol,
            HandshakeAlert::UnknownCa,
            HandshakeAlert::Other(80),
        ] {
            let (origin, caller) = identities();
            let ((client, server, flagged), (client_received, _)) =
                handshake_alerts_between(origin, caller, None, reject(alert));
            assert!(!client && !server && !flagged);
            assert_eq!(client_received, Some(alert));
        }

        // A code BoringSSL cannot send goes out as handshake_failure.
        let (origin, caller) = identities();
        let (_, (client_received, _)) =
            handshake_alerts_between(origin, caller, None, reject(HandshakeAlert::Other(200)));
        assert_eq!(client_received, Some(HandshakeAlert::HandshakeFailure));

        // The origin ignores the caller: it never establishes and flags the peer, which is
        // what stops the driver from sending anything further.
        let (client, server, flagged) =
            handshake_with_checks(None, Some(Box::new(|_, _| HandshakeVerdict::Ignore)));
        assert!(!client);
        assert!(!server);
        assert!(flagged);
    }

    #[test]
    fn handshake_alert_codes_round_trip() {
        for code in 0..=u8::MAX {
            assert_eq!(HandshakeAlert::from_code(code).code(), code);
        }
        assert_eq!(
            HandshakeAlert::AccessDenied.to_string(),
            "access_denied (49)"
        );
        assert_eq!(HandshakeAlert::Other(200).to_string(), "tls_alert (200)");
    }

    /// A leaf issued by an intermediate issued by a root: the identity presents leaf then
    /// intermediate, and the root's DER is returned for the verifying side to trust.
    fn make_ca_issued_identity(cn: &str) -> (TlsIdentity, Vec<u8>) {
        use boring::{
            asn1::Asn1Time,
            bn::BigNum,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            pkey::Private,
            x509::{X509, X509Builder, X509NameBuilder},
        };
        let issue = |cn: &str, issuer: Option<(&X509, &PKey<Private>)>| {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            let name = name.build();
            let mut x509 = X509Builder::new().unwrap();
            x509.set_version(2).unwrap();
            let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
            x509.set_serial_number(&serial).unwrap();
            x509.set_subject_name(&name).unwrap();
            x509.set_pubkey(&key).unwrap();
            x509.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            x509.set_not_after(&Asn1Time::days_from_now(1).unwrap())
                .unwrap();
            match issuer {
                Some((cert, issuer_key)) => {
                    x509.set_issuer_name(cert.subject_name()).unwrap();
                    x509.sign(issuer_key, MessageDigest::sha256()).unwrap();
                }
                None => {
                    x509.set_issuer_name(&name).unwrap();
                    x509.sign(&key, MessageDigest::sha256()).unwrap();
                }
            }
            (x509.build(), key)
        };
        let (root, root_key) = issue("app-root", None);
        let (intermediate, intermediate_key) = issue("app-intermediate", Some((&root, &root_key)));
        let (leaf, leaf_key) = issue(cn, Some((&intermediate, &intermediate_key)));
        let identity = TlsIdentity::from_der_chain(
            vec![leaf.to_der().unwrap(), intermediate.to_der().unwrap()],
            leaf_key.private_key_to_der_pkcs8().unwrap(),
        )
        .unwrap();
        (identity, root.to_der().unwrap())
    }

    #[test]
    fn a_peer_check_is_given_the_chain_the_peer_sent_so_it_can_verify_the_issuer() {
        use boring::x509::X509;

        // Accepts a peer whose leaf chains through what it sent to `root`.
        let issued_by = |root_der: Vec<u8>| -> Option<PeerCertCheck> {
            Some(Box::new(move |leaf: &[u8], rest: &[Vec<u8>]| {
                let refuse = HandshakeVerdict::Reject(HandshakeAlert::UnknownCa);
                let (Ok(leaf), Ok(root)) = (X509::from_der(leaf), X509::from_der(&root_der)) else {
                    return refuse;
                };
                let [intermediate] = rest else {
                    return refuse;
                };
                let Ok(intermediate) = X509::from_der(intermediate) else {
                    return refuse;
                };
                let signed = |cert: &X509, by: &X509| {
                    by.public_key()
                        .and_then(|key| cert.verify(&key))
                        .unwrap_or(false)
                };
                if signed(&leaf, &intermediate) && signed(&intermediate, &root) {
                    HandshakeVerdict::Accept
                } else {
                    refuse
                }
            }))
        };

        // Both sides present CA-issued chains and verify each other's issuer.
        let (origin_id, origin_root) = make_ca_issued_identity("origin-device");
        let (caller_id, caller_root) = make_ca_issued_identity("caller-device");
        assert_eq!(
            handshake_between(
                origin_id,
                caller_id,
                issued_by(origin_root.clone()),
                issued_by(caller_root),
            ),
            (true, true, false)
        );

        // A peer issued by a different authority is refused, on each side.
        let (origin_id, _) = make_ca_issued_identity("origin-device");
        let (caller_id, caller_root) = make_ca_issued_identity("caller-device");
        let (client, server, _) = handshake_between(
            origin_id,
            caller_id,
            issued_by(origin_root.clone()),
            issued_by(caller_root),
        );
        assert!(!client && !server);
        let (origin_id, origin_root) = make_ca_issued_identity("origin-device");
        let (caller_id, _) = make_ca_issued_identity("caller-device");
        let ((client, server, flagged), (client_received, _)) = handshake_alerts_between(
            origin_id,
            caller_id,
            issued_by(origin_root.clone()),
            issued_by(origin_root),
        );
        assert!(!client && !server && !flagged);
        assert_eq!(client_received, Some(HandshakeAlert::UnknownCa));
    }

    #[test]
    fn admission_spki_pinning_succeeds_for_matching_keys_and_rejects_mismatches() {
        let origin_id = make_self_signed_identity("origin-device");
        let caller_id = make_self_signed_identity("caller-device");
        let attacker_id = make_self_signed_identity("attacker-device");

        let origin_spki = origin_id.spki_sha256().unwrap();
        let caller_spki = caller_id.spki_sha256().unwrap();
        let client_addr: std::net::SocketAddr = "127.0.0.1:41011".parse().unwrap();
        let server_addr: std::net::SocketAddr = "127.0.0.1:41012".parse().unwrap();
        let sni = "adm999.relay.tktk.link";

        // 1. Matching pinned SPKIs establish cleanly and emit 1-RTT short header to client.
        {
            let mut client_cfg = build_admission_client_quic_config(
                &caller_id,
                origin_spki,
                None,
                b"tklink-test/1",
                10_000,
                4,
                16,
                16,
            )
            .unwrap();
            let rejected = Arc::new(AtomicBool::new(false));
            let mut server_cfg = build_admission_server_quic_config(
                &origin_id,
                caller_spki,
                None,
                rejected.clone(),
                &[b"tklink-test/1"],
                10_000,
                4,
                16,
                16,
            )
            .unwrap();

            let mut client = quiche::connect(
                Some(sni),
                &quiche::ConnectionId::from_ref(&[0x31; 16]),
                client_addr,
                server_addr,
                &mut client_cfg,
            )
            .unwrap();
            let mut server = quiche::accept(
                &quiche::ConnectionId::from_ref(&[0x32; 17]),
                None,
                server_addr,
                client_addr,
                &mut server_cfg,
            )
            .unwrap();

            let mut client_saw_1rtt = false;
            let mut buf = [0u8; 1500];
            for _ in 0..16 {
                let mut moved = false;
                while let Ok((n, _)) = client.send(&mut buf) {
                    moved = true;
                    let _ = server.recv(
                        buf.get_mut(..n).unwrap(),
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    );
                }
                while let Ok((n, _)) = server.send(&mut buf) {
                    moved = true;
                    let is_short = (buf.first().copied().unwrap_or(0x80) & 0x80) == 0;
                    let res = client.recv(
                        buf.get_mut(..n).unwrap(),
                        quiche::RecvInfo {
                            from: server_addr,
                            to: client_addr,
                        },
                    );
                    if is_short && res.is_ok() && client.is_established() {
                        client_saw_1rtt = true;
                    }
                }
                if !moved {
                    break;
                }
            }

            assert!(!rejected.load(Ordering::Acquire));
            assert!(client.is_established());
            assert!(server.is_established());
            assert!(client_saw_1rtt);
            assert_eq!(
                spki_sha256(client.peer_cert().unwrap()).unwrap(),
                origin_spki
            );
            assert_eq!(
                spki_sha256(server.peer_cert().unwrap()).unwrap(),
                caller_spki
            );
        }

        // 2. Wrong caller key: server sets peer_key_rejected, never establishes, and silently drops
        //    without sending any 1-RTT packet or custom error.
        {
            let mut client_cfg = build_admission_client_quic_config(
                &attacker_id,
                origin_spki,
                None,
                b"tklink-test/1",
                10_000,
                4,
                16,
                16,
            )
            .unwrap();
            let rejected = Arc::new(AtomicBool::new(false));
            let mut server_cfg = build_admission_server_quic_config(
                &origin_id,
                caller_spki,
                None,
                rejected.clone(),
                &[b"tklink-test/1"],
                10_000,
                4,
                16,
                16,
            )
            .unwrap();

            let mut client = quiche::connect(
                Some(sni),
                &quiche::ConnectionId::from_ref(&[0x41; 16]),
                client_addr,
                server_addr,
                &mut client_cfg,
            )
            .unwrap();
            let mut server = quiche::accept(
                &quiche::ConnectionId::from_ref(&[0x42; 17]),
                None,
                server_addr,
                client_addr,
                &mut server_cfg,
            )
            .unwrap();

            let mut client_saw_1rtt = false;
            let mut server_dropped = false;
            let mut buf = [0u8; 1500];
            for _ in 0..16 {
                let mut moved = false;
                while let Ok((n, _)) = client.send(&mut buf) {
                    moved = true;
                    if !server_dropped {
                        let _ = server.recv(
                            buf.get_mut(..n).unwrap(),
                            quiche::RecvInfo {
                                from: client_addr,
                                to: server_addr,
                            },
                        );
                        if rejected.load(Ordering::Acquire) {
                            server_dropped = true;
                            break;
                        }
                    }
                }
                if server_dropped {
                    break;
                }
                while let Ok((n, _)) = server.send(&mut buf) {
                    moved = true;
                    let is_short = (buf.first().copied().unwrap_or(0x80) & 0x80) == 0;
                    let res = client.recv(
                        buf.get_mut(..n).unwrap(),
                        quiche::RecvInfo {
                            from: server_addr,
                            to: client_addr,
                        },
                    );
                    if is_short && res.is_ok() && client.is_established() {
                        client_saw_1rtt = true;
                    }
                }
                if !moved {
                    break;
                }
            }

            assert!(rejected.load(Ordering::Acquire));
            assert!(server_dropped);
            assert!(!server.is_established());
            assert!(
                !client_saw_1rtt,
                "wrong-key caller must never observe a server 1-RTT packet"
            );
        }

        // 3. Wrong origin key: caller rejects origin certificate and never establishes.
        {
            let mut client_cfg = build_admission_client_quic_config(
                &caller_id,
                origin_spki,
                None,
                b"tklink-test/1",
                10_000,
                4,
                16,
                16,
            )
            .unwrap();
            let rejected = Arc::new(AtomicBool::new(false));
            let mut server_cfg = build_admission_server_quic_config(
                &attacker_id, // wrong server key!
                caller_spki,
                None,
                rejected,
                &[b"tklink-test/1"],
                10_000,
                4,
                16,
                16,
            )
            .unwrap();

            let mut client = quiche::connect(
                Some(sni),
                &quiche::ConnectionId::from_ref(&[0x51; 16]),
                client_addr,
                server_addr,
                &mut client_cfg,
            )
            .unwrap();
            let mut server = quiche::accept(
                &quiche::ConnectionId::from_ref(&[0x52; 17]),
                None,
                server_addr,
                client_addr,
                &mut server_cfg,
            )
            .unwrap();

            let mut buf = [0u8; 1500];
            for _ in 0..16 {
                let mut moved = false;
                while let Ok((n, _)) = client.send(&mut buf) {
                    moved = true;
                    let _ = server.recv(
                        buf.get_mut(..n).unwrap(),
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    );
                }
                while let Ok((n, _)) = server.send(&mut buf) {
                    moved = true;
                    let _ = client.recv(
                        buf.get_mut(..n).unwrap(),
                        quiche::RecvInfo {
                            from: server_addr,
                            to: client_addr,
                        },
                    );
                }
                if !moved {
                    break;
                }
            }

            assert!(!client.is_established());
            assert!(client.is_closed() || client.local_error().is_some());
        }
    }

    #[test]
    fn same_key_distinct_client_auth_cert_succeeds_while_wrong_key_fails() {
        use boring::{
            asn1::Asn1Time,
            bn::BigNum,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            x509::{X509Builder, X509NameBuilder},
        };

        let origin_id = make_self_signed_identity("origin-device");
        let origin_spki = origin_id.spki_sha256().unwrap();

        // Generate a control-server key pair and two DISTINCT self-signed certs sharing that
        // exact key: (1) control server cert, (2) gateway clientAuth cert.
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();
        let key_der = pkey.private_key_to_der_pkcs8().unwrap();

        let sign_cert = |cn: &str, serial_num: u32| -> TlsIdentity {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            let name = name.build();
            let mut x509 = X509Builder::new().unwrap();
            x509.set_version(2).unwrap();
            let serial = BigNum::from_u32(serial_num)
                .unwrap()
                .to_asn1_integer()
                .unwrap();
            x509.set_serial_number(&serial).unwrap();
            x509.set_subject_name(&name).unwrap();
            x509.set_issuer_name(&name).unwrap();
            x509.set_pubkey(&pkey).unwrap();
            let not_before = Asn1Time::days_from_now(0).unwrap();
            let not_after = Asn1Time::days_from_now(1).unwrap();
            x509.set_not_before(&not_before).unwrap();
            x509.set_not_after(&not_after).unwrap();
            x509.sign(&pkey, MessageDigest::sha256()).unwrap();
            TlsIdentity::from_der(x509.build().to_der().unwrap(), key_der.clone()).unwrap()
        };

        let control_server_id = sign_cert("devices.tktk.link", 10);
        let gateway_client_id = sign_cert("tklink-oauth-gateway", 11);
        let wrong_key_id = make_self_signed_identity("tklink-oauth-gateway-wrong");

        let control_server_spki = control_server_id.spki_sha256().unwrap();
        assert_eq!(
            gateway_client_id.spki_sha256().unwrap(),
            control_server_spki
        );
        assert_ne!(
            gateway_client_id.leaf_cert_der(),
            control_server_id.leaf_cert_der(),
            "gateway clientAuth cert must be a distinct certificate from the control server cert"
        );
        assert_ne!(wrong_key_id.spki_sha256().unwrap(), control_server_spki);

        let drive = |presented: &TlsIdentity| -> (bool, bool, Vec<u8>) {
            let rejected = Arc::new(AtomicBool::new(false));
            let mut client_cfg = build_admission_client_quic_config(
                presented,
                origin_spki,
                None,
                b"h3",
                10_000,
                4,
                16,
                16,
            )
            .unwrap();
            let mut server_cfg = build_admission_server_quic_config(
                &origin_id,
                control_server_spki,
                None,
                rejected.clone(),
                &[b"h3"],
                10_000,
                4,
                16,
                16,
            )
            .unwrap();
            let client_addr: std::net::SocketAddr = "127.0.0.1:41031".parse().unwrap();
            let server_addr: std::net::SocketAddr = "127.0.0.1:41032".parse().unwrap();
            let sni = "adm99999999999999999999999999999999.relay.tktk.link";

            let mut client = quiche::connect(
                Some(sni),
                &quiche::ConnectionId::from_ref(&[0x61; 16]),
                client_addr,
                server_addr,
                &mut client_cfg,
            )
            .unwrap();
            let mut server = quiche::accept(
                &quiche::ConnectionId::from_ref(&[0x62; 17]),
                None,
                server_addr,
                client_addr,
                &mut server_cfg,
            )
            .unwrap();

            let mut buf = [0u8; 1500];
            for _ in 0..16 {
                let mut moved = false;
                while let Ok((n, _)) = client.send(&mut buf) {
                    moved = true;
                    let _ = server.recv(
                        buf.get_mut(..n).unwrap(),
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    );
                }
                while let Ok((n, _)) = server.send(&mut buf) {
                    moved = true;
                    let _ = client.recv(
                        buf.get_mut(..n).unwrap(),
                        quiche::RecvInfo {
                            from: server_addr,
                            to: client_addr,
                        },
                    );
                }
                if !moved {
                    break;
                }
            }
            (
                server.is_established() && client.is_established(),
                rejected.load(Ordering::Acquire),
                server.peer_cert().unwrap_or(&[]).to_vec(),
            )
        };

        let (ok, rejected, seen_der) = drive(&gateway_client_id);
        assert!(ok, "same-key distinct clientAuth cert must authenticate");
        assert!(!rejected);
        assert_eq!(seen_der, gateway_client_id.leaf_cert_der());
        assert_ne!(seen_der, control_server_id.leaf_cert_der());

        let (ok_wrong, rejected_wrong, _) = drive(&wrong_key_id);
        assert!(!ok_wrong, "wrong-key gateway cert must fail closed");
        assert!(rejected_wrong);
    }
}
