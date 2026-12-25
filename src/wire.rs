//! Wire framing, QUIC header inspection, identity TLV decoding, and broker JSON codecs
//! for the Tk Link native QUIC devices relay (`devices.<base>`).
//!
use crate::{
    error::{Error, Result},
    tls::{constant_time_eq_32, hmac_sha256, parse_spki_sha256_hex},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use zeroize::Zeroizing;

/// Outer control connection ALPN (`h3`).
pub const HTTP3_ALPN: &[u8] = b"h3";

/// 5-byte magic prefix for authenticated admission-bound peer discovery datagrams (`0x00 "TKD1"`).
///
/// Byte 0 (`0x00`) has both the QUIC long-header bit (`0x80`) and QUIC fixed bit (`0x40`) clear,
/// so discovery datagrams never collide with QUIC v1 long/short headers.
pub const DISCOVERY_MAGIC: &[u8; 5] = b"\0TKD1";

/// Wire protocol version for `TKD1` discovery packets.
pub const DISCOVERY_VERSION: u8 = 1;

/// Raw admission ID byte length on the discovery wire (34 hex chars = 17 bytes).
pub const DISCOVERY_ADMISSION_ID_LEN: usize = 17;

/// Per-probe CSPRNG nonce length in bytes (24 lowercase hex chars in control reports).
pub const DISCOVERY_NONCE_LEN: usize = 12;

/// Fixed byte length of every `TKD1` discovery Ping and Pong packet:
/// `5 (magic) + 1 (version) + 1 (kind) + 1 (flags) + 17 (admission_id) + 12 (nonce) + 32 (HMAC-SHA256) = 69`.
/// Identical fixed size for Ping and Pong guarantees a 1:1 (zero amplification) ratio.
pub const DISCOVERY_PACKET_LEN: usize = 69;

const DISCOVERY_MAC_DOMAIN: &[u8] = b"tklink-discovery-v1\0";

/// Minimum padded QUIC v1 Initial datagram length (RFC 9000 §14.1, `Relay.parse_first_flight/1`).
pub const MIN_INITIAL_DATAGRAM_LEN: usize = 1200;

/// Maximum inner datagram size accepted by the relay (`@max_datagram` in `TkLink.HTTP3.Relay`).
pub const MAX_RELAY_DATAGRAM_LEN: usize = 1500;

/// Maximum datagrams buffered while an origin awaits admission for an Initial flight.
pub const MAX_FIRST_FLIGHT_DATAGRAMS: usize = 8;

/// QUIC v1 version field on the wire.
pub const QUIC_VERSION_1: u32 = 1;

/// Opaque per-attempt identifier encoded as 22 lowercase hexadecimal characters in lifecycle reports.
pub type FlowKey = [u8; 11];

/// Validates a 36-character canonical UUID service identifier.
pub fn is_service_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Normalizes and validates a service identifier to lowercase UUID form.
pub fn normalize_service_id(value: &str) -> Result<String> {
    if !is_service_id(value) {
        return Err(Error::InvalidConfig(format!(
            "invalid tunnel service id: {value:?}"
        )));
    }
    Ok(value.to_ascii_lowercase())
}

/// Encodes an 11-byte [`FlowKey`] into its 22-character lowercase hex attempt identifier.
pub fn attempt_id(flow: FlowKey) -> String {
    hex::encode(flow)
}

/// Decodes a 22-character hex attempt identifier into an 11-byte [`FlowKey`].
pub fn parse_attempt_id(id: &str) -> Result<FlowKey> {
    if id.len() != 22 {
        return Err(Error::Protocol(format!(
            "invalid relay attempt id length: expected 22 hex chars, got {}",
            id.len()
        )));
    }
    let bytes = hex::decode(id)
        .map_err(|e| Error::Protocol(format!("invalid relay attempt id hex: {e}")))?;
    let key: FlowKey = bytes
        .try_into()
        .map_err(|_| Error::Protocol("invalid relay attempt id size".into()))?;
    Ok(key)
}

/// Returns `true` if `bytes` begins with the `0x00 "TKD1"` peer discovery prefix.
pub fn is_discovery(bytes: &[u8]) -> bool {
    bytes.starts_with(DISCOVERY_MAGIC)
}

/// Fresh per-admission 32-byte symmetric secret distributed exclusively over authenticated
/// `devices.<base>` mTLS control to the two just-admitted peer E2E participants.
///
/// Zeroized on drop and redacted in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct DiscoverySecret(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for DiscoverySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DiscoverySecret(<redacted>)")
    }
}

impl DiscoverySecret {
    /// Creates a discovery secret from raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Parses a 64-character hex-encoded 32-byte discovery secret.
    pub fn from_hex(encoded: &str) -> Result<Self> {
        if encoded.len() != 64 {
            return Err(Error::Protocol(format!(
                "invalid discovery_secret hex length: expected 64 chars, got {}",
                encoded.len()
            )));
        }
        let bytes = hex::decode(encoded)
            .map_err(|e| Error::Protocol(format!("invalid discovery_secret hex: {e}")))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Protocol("invalid discovery_secret byte length".into()))?;
        Ok(Self(Zeroizing::new(arr)))
    }

    /// Returns the raw 32-byte secret slice.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Role- and direction-bound `TKD1` peer discovery packet kind (covered by HMAC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DiscoveryPacketKind {
    /// Direct probe sent by caller toward an origin candidate.
    CallerPing = 1,
    /// Direct probe sent by origin toward a caller candidate.
    OriginPing = 2,
    /// Authenticated reply from caller echoing an origin ping's nonce.
    CallerPong = 3,
    /// Authenticated reply from origin echoing a caller ping's nonce.
    OriginPong = 4,
}

impl DiscoveryPacketKind {
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::CallerPing),
            2 => Ok(Self::OriginPing),
            3 => Ok(Self::CallerPong),
            4 => Ok(Self::OriginPong),
            other => Err(Error::Protocol(format!(
                "unknown TKD1 discovery packet kind: 0x{other:02x}"
            ))),
        }
    }
}

/// Direction of an authenticated discovery ping reported via `POST /relay/admissions/:id/discovery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DiscoveryDirection {
    /// Caller sent `CallerPing`; origin received and reported it.
    #[serde(rename = "caller_to_origin")]
    CallerToOrigin,
    /// Origin sent `OriginPing`; caller received and reported it.
    #[serde(rename = "origin_to_caller")]
    OriginToCaller,
}

/// Participant role in a `discovery_observed` notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiscoveryRole {
    /// Admitted caller endpoint.
    Caller,
    /// Admitted origin endpoint.
    Origin,
}

/// Decoded `TKD1` peer discovery datagram (HMAC must be verified with [`verify_discovery_packet`]
/// before trusting any field or acting on the packet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryPacket {
    /// Role- and direction-specific packet kind.
    pub kind: DiscoveryPacketKind,
    /// Lowercase 34-char hex admission ID visible on wire (NOT a secret).
    pub admission_id: String,
    /// 17 raw admission ID bytes.
    pub admission_id_bytes: [u8; DISCOVERY_ADMISSION_ID_LEN],
    /// 12-byte per-probe nonce.
    pub nonce: [u8; DISCOVERY_NONCE_LEN],
    /// 32-byte HMAC-SHA256 authentication tag.
    pub tag: [u8; 32],
}

fn compute_discovery_mac(
    secret: &DiscoverySecret,
    kind: DiscoveryPacketKind,
    admission_id_bytes: &[u8; DISCOVERY_ADMISSION_ID_LEN],
    nonce: &[u8; DISCOVERY_NONCE_LEN],
) -> Result<[u8; 32]> {
    let mut input = Vec::with_capacity(
        DISCOVERY_MAC_DOMAIN.len() + 3 + DISCOVERY_ADMISSION_ID_LEN + DISCOVERY_NONCE_LEN,
    );
    input.extend_from_slice(DISCOVERY_MAC_DOMAIN);
    input.push(DISCOVERY_VERSION);
    input.push(kind as u8);
    input.push(0u8); // flags
    input.extend_from_slice(admission_id_bytes);
    input.extend_from_slice(nonce);
    hmac_sha256(secret.as_bytes(), &input)
}

/// Encodes and authenticates a fixed-size 69-byte `TKD1` discovery packet.
pub fn encode_discovery_packet(
    secret: &DiscoverySecret,
    kind: DiscoveryPacketKind,
    admission_id: &str,
    nonce: [u8; DISCOVERY_NONCE_LEN],
) -> Result<[u8; DISCOVERY_PACKET_LEN]> {
    let norm = normalize_admission_id(admission_id)?;
    let id_vec = hex::decode(&norm)
        .map_err(|e| Error::Protocol(format!("invalid admission_id hex: {e}")))?;
    let id_bytes: [u8; DISCOVERY_ADMISSION_ID_LEN] = id_vec
        .try_into()
        .map_err(|_| Error::Protocol("invalid admission_id byte length".into()))?;
    let tag = compute_discovery_mac(secret, kind, &id_bytes, &nonce)?;

    let mut out = [0u8; DISCOVERY_PACKET_LEN];
    if let Some(slot) = out.get_mut(0..5) {
        slot.copy_from_slice(DISCOVERY_MAGIC);
    }
    if let Some(slot) = out.get_mut(5) {
        *slot = DISCOVERY_VERSION;
    }
    if let Some(slot) = out.get_mut(6) {
        *slot = kind as u8;
    }
    if let Some(slot) = out.get_mut(7) {
        *slot = 0;
    }
    if let Some(slot) = out.get_mut(8..25) {
        slot.copy_from_slice(&id_bytes);
    }
    if let Some(slot) = out.get_mut(25..37) {
        slot.copy_from_slice(&nonce);
    }
    if let Some(slot) = out.get_mut(37..69) {
        slot.copy_from_slice(&tag);
    }
    Ok(out)
}

/// Parses a fixed-size 69-byte `TKD1` discovery packet without verifying its HMAC.
pub fn decode_discovery_packet(bytes: &[u8]) -> Result<DiscoveryPacket> {
    if bytes.len() != DISCOVERY_PACKET_LEN || !is_discovery(bytes) {
        return Err(Error::Protocol("invalid TKD1 discovery datagram".into()));
    }
    let version = *bytes
        .get(5)
        .ok_or_else(|| Error::Protocol("truncated TKD1 version".into()))?;
    if version != DISCOVERY_VERSION {
        return Err(Error::Protocol(format!(
            "unsupported TKD1 discovery version: {version}"
        )));
    }
    let kind_byte = *bytes
        .get(6)
        .ok_or_else(|| Error::Protocol("truncated TKD1 kind".into()))?;
    let kind = DiscoveryPacketKind::from_byte(kind_byte)?;
    let flags = *bytes
        .get(7)
        .ok_or_else(|| Error::Protocol("truncated TKD1 flags".into()))?;
    if flags != 0 {
        return Err(Error::Protocol(format!(
            "non-zero TKD1 discovery flags: 0x{flags:02x}"
        )));
    }
    let admission_id_bytes: [u8; DISCOVERY_ADMISSION_ID_LEN] = bytes
        .get(8..25)
        .ok_or_else(|| Error::Protocol("truncated TKD1 admission_id".into()))?
        .try_into()
        .map_err(|_| Error::Protocol("invalid TKD1 admission_id".into()))?;
    let nonce: [u8; DISCOVERY_NONCE_LEN] = bytes
        .get(25..37)
        .ok_or_else(|| Error::Protocol("truncated TKD1 nonce".into()))?
        .try_into()
        .map_err(|_| Error::Protocol("invalid TKD1 nonce".into()))?;
    let tag: [u8; 32] = bytes
        .get(37..69)
        .ok_or_else(|| Error::Protocol("truncated TKD1 tag".into()))?
        .try_into()
        .map_err(|_| Error::Protocol("invalid TKD1 tag".into()))?;
    Ok(DiscoveryPacket {
        kind,
        admission_id: hex::encode(admission_id_bytes),
        admission_id_bytes,
        nonce,
        tag,
    })
}

/// Verifies a decoded `TKD1` discovery packet's HMAC-SHA256 tag in constant time against `secret`.
pub fn verify_discovery_packet(pkt: &DiscoveryPacket, secret: &DiscoverySecret) -> Result<bool> {
    let expected = compute_discovery_mac(secret, pkt.kind, &pkt.admission_id_bytes, &pkt.nonce)?;
    Ok(constant_time_eq_32(&pkt.tag, &expected))
}

/// QUIC v1 long-header packet types (RFC 9000 §17.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicLongPacketType {
    /// Initial (`0b00`).
    Initial,
    /// 0-RTT (`0b01`).
    ZeroRtt,
    /// Handshake (`0b10`).
    Handshake,
    /// Retry (`0b11`).
    Retry,
}

/// Parsed fields from the unencrypted portion of a QUIC packet header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicHeaderInfo {
    /// Whether this packet uses the QUIC long header format.
    pub is_long: bool,
    /// Packet type for QUIC v1 long-header packets.
    pub long_type: Option<QuicLongPacketType>,
    /// Version field for long-header packets.
    pub version: Option<u32>,
    /// Destination Connection ID.
    pub dcid: Vec<u8>,
    /// Source Connection ID (long headers only).
    pub scid: Option<Vec<u8>>,
}

/// Parses the unencrypted QUIC packet header (long or short).
///
/// For short-header packets, `short_dcid_len` must be the local Connection ID length.
pub fn parse_quic_header(datagram: &[u8], short_dcid_len: usize) -> Result<QuicHeaderInfo> {
    let first = *datagram
        .first()
        .ok_or_else(|| Error::Protocol("empty QUIC datagram".into()))?;
    let is_long = (first & 0x80) != 0;
    if is_long {
        if datagram.len() < 7 {
            return Err(Error::Protocol("truncated QUIC long header".into()));
        }
        let version_bytes: [u8; 4] = datagram
            .get(1..5)
            .ok_or_else(|| Error::Protocol("truncated QUIC version".into()))?
            .try_into()
            .map_err(|_| Error::Protocol("invalid QUIC version".into()))?;
        let version = u32::from_be_bytes(version_bytes);
        let dcid_len = *datagram
            .get(5)
            .ok_or_else(|| Error::Protocol("truncated QUIC DCID length".into()))?
            as usize;
        if dcid_len > 20 {
            return Err(Error::Protocol(format!("QUIC DCID too long: {dcid_len}")));
        }
        let dcid_end = 6 + dcid_len;
        let dcid = datagram
            .get(6..dcid_end)
            .ok_or_else(|| Error::Protocol("truncated QUIC DCID".into()))?
            .to_vec();
        let scid_len = *datagram
            .get(dcid_end)
            .ok_or_else(|| Error::Protocol("truncated QUIC SCID length".into()))?
            as usize;
        if scid_len > 20 {
            return Err(Error::Protocol(format!("QUIC SCID too long: {scid_len}")));
        }
        let scid_start = dcid_end + 1;
        let scid_end = scid_start + scid_len;
        let scid = datagram
            .get(scid_start..scid_end)
            .ok_or_else(|| Error::Protocol("truncated QUIC SCID".into()))?
            .to_vec();
        let long_type = if version == QUIC_VERSION_1 {
            match (first & 0x30) >> 4 {
                0 => Some(QuicLongPacketType::Initial),
                1 => Some(QuicLongPacketType::ZeroRtt),
                2 => Some(QuicLongPacketType::Handshake),
                3 => Some(QuicLongPacketType::Retry),
                _ => None,
            }
        } else {
            None
        };
        Ok(QuicHeaderInfo {
            is_long: true,
            long_type,
            version: Some(version),
            dcid,
            scid: Some(scid),
        })
    } else {
        if short_dcid_len > 20 || datagram.len() < 1 + short_dcid_len {
            return Err(Error::Protocol("truncated QUIC short header".into()));
        }
        let dcid = datagram
            .get(1..1 + short_dcid_len)
            .ok_or_else(|| Error::Protocol("truncated QUIC short DCID".into()))?
            .to_vec();
        Ok(QuicHeaderInfo {
            is_long: false,
            long_type: None,
            version: None,
            dcid,
            scid: None,
        })
    }
}

/// Validates that `datagram` satisfies the broker's `Relay.parse_first_flight/1` rules:
/// QUIC v1 long-header Initial with fixed bit set, `1200..=1500` bytes, `8..=20` byte DCID,
/// and `0..=20` byte SCID.
pub fn validate_first_flight_initial(datagram: &[u8]) -> Result<QuicHeaderInfo> {
    if !(MIN_INITIAL_DATAGRAM_LEN..=MAX_RELAY_DATAGRAM_LEN).contains(&datagram.len()) {
        return Err(Error::Protocol(format!(
            "first-flight Initial length {} outside {MIN_INITIAL_DATAGRAM_LEN}..={MAX_RELAY_DATAGRAM_LEN}",
            datagram.len()
        )));
    }
    let first = *datagram
        .first()
        .ok_or_else(|| Error::Protocol("empty Initial datagram".into()))?;
    // Long header bit (0x80) = 1, Fixed bit (0x40) = 1, Long packet type (0x30) = 0b00 (Initial)
    if (first & 0xF0) != 0xC0 {
        return Err(Error::Protocol(format!(
            "first-flight datagram is not a QUIC v1 Initial (first byte 0x{first:02x})"
        )));
    }
    let info = parse_quic_header(datagram, 0)?;
    if info.version != Some(QUIC_VERSION_1) {
        return Err(Error::Protocol(format!(
            "first-flight Initial must be QUIC v1, got {:?}",
            info.version
        )));
    }
    if !(8..=20).contains(&info.dcid.len()) {
        return Err(Error::Protocol(format!(
            "first-flight Initial DCID length {} outside 8..=20",
            info.dcid.len()
        )));
    }
    Ok(info)
}

/// Decoded caller identity from the broker's `0xE0` identity TLV (`lib/tk_link/proxy_protocol.ex`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerIdentity {
    /// Version 2: certificate-authenticated principal.
    Principal {
        /// Registered principal UUID.
        principal_id: String,
    },
    /// Version 4: certificate-authenticated principal acting as a specific service.
    ServicePrincipal {
        /// Registered principal UUID.
        principal_id: String,
        /// Acting service UUID from SAN URI `urn:tklink:service:<uuid>`.
        acting_service_id: String,
    },
    /// Version 3: link bearer token identity (included for wire completeness).
    LinkToken {
        /// Link UUID.
        link_id: String,
        /// Token UUID.
        token_id: String,
        /// Owner principal UUID.
        owner_principal_id: String,
    },
    /// Gateway acting for a member. OAuth delegation belongs to each HTTP request.
    Gateway {
        /// User UUID.
        user_id: String,
        /// Service UUID.
        service_id: String,
    },
    /// Version 5: OAuth-delegated HTTP/3 gateway user identity (`oauth_user`).
    OAuthUser {
        /// Effective delegated user UUID.
        user_id: String,
        /// Target service UUID bound to the OAuth grant.
        service_id: String,
        /// OAuth grant UUID.
        grant_id: String,
        /// OAuth client identifier (CIMD URL or registered client id).
        client_id: String,
    },
}

impl CallerIdentity {
    /// Returns the authenticated principal UUID if this is a certificate identity.
    pub fn principal_id(&self) -> Option<&str> {
        match self {
            Self::Principal { principal_id } | Self::ServicePrincipal { principal_id, .. } => {
                Some(principal_id)
            }
            Self::LinkToken { .. } | Self::OAuthUser { .. } | Self::Gateway { .. } => None,
        }
    }

    /// Returns the acting service UUID if this is a service-certificate identity.
    pub fn acting_service_id(&self) -> Option<&str> {
        match self {
            Self::ServicePrincipal {
                acting_service_id, ..
            } => Some(acting_service_id),
            Self::Principal { .. }
            | Self::LinkToken { .. }
            | Self::OAuthUser { .. }
            | Self::Gateway { .. } => None,
        }
    }

    /// Returns the delegated user UUID if this is an OAuth HTTP gateway identity.
    pub fn oauth_user_id(&self) -> Option<&str> {
        match self {
            Self::OAuthUser { user_id, .. } | Self::Gateway { user_id, .. } => Some(user_id),
            Self::Principal { .. } | Self::ServicePrincipal { .. } | Self::LinkToken { .. } => None,
        }
    }
}

struct SliceReader<'a>(&'a [u8]);

impl<'a> SliceReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(Error::Protocol("truncated identity TLV payload".into()));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8> {
        let b = self.take(1)?;
        b.first()
            .copied()
            .ok_or_else(|| Error::Protocol("truncated identity TLV byte".into()))
    }

    fn u16_be(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        let hi = *b
            .first()
            .ok_or_else(|| Error::Protocol("truncated identity TLV u16".into()))?;
        let lo = *b
            .get(1)
            .ok_or_else(|| Error::Protocol("truncated identity TLV u16".into()))?;
        Ok(u16::from_be_bytes([hi, lo]))
    }

    fn non_empty_string(&mut self, label: &str) -> Result<String> {
        let len = self.u8()? as usize;
        if len == 0 {
            return Err(Error::Protocol(format!(
                "empty {label} field in identity TLV"
            )));
        }
        let raw = self.take(len)?;
        let s = std::str::from_utf8(raw)
            .map_err(|_| Error::Protocol(format!("non-UTF-8 {label} field in identity TLV")))?;
        Ok(s.to_owned())
    }

    fn non_empty_string16(&mut self, label: &str) -> Result<String> {
        let len = self.u16_be()? as usize;
        if len == 0 || len > 2048 {
            return Err(Error::Protocol(format!(
                "invalid {label} length {len} in identity TLV"
            )));
        }
        let raw = self.take(len)?;
        let s = std::str::from_utf8(raw)
            .map_err(|_| Error::Protocol(format!("non-UTF-8 {label} field in identity TLV")))?;
        Ok(s.to_owned())
    }
}

/// Decodes a raw `0xE0` identity TLV value payload (version 2, 3, 4, or 5).
pub fn decode_identity_tlv(bytes: &[u8]) -> Result<CallerIdentity> {
    let mut reader = SliceReader(bytes);
    let version = reader.u8()?;
    let identity = match version {
        2 => {
            let principal_id = reader.non_empty_string("principal_id")?;
            CallerIdentity::Principal { principal_id }
        }
        3 => {
            let kind = reader.non_empty_string("kind")?;
            if kind != "link_token" {
                return Err(Error::Protocol(format!(
                    "unsupported link identity kind in TLV: {kind}"
                )));
            }
            let link_id = reader.non_empty_string("link_id")?;
            let token_id = reader.non_empty_string("token_id")?;
            let owner_principal_id = reader.non_empty_string("owner_principal_id")?;
            CallerIdentity::LinkToken {
                link_id,
                token_id,
                owner_principal_id,
            }
        }
        4 => {
            let principal_id = reader.non_empty_string("principal_id")?;
            let acting_service_id = reader.non_empty_string("acting_service_id")?;
            CallerIdentity::ServicePrincipal {
                principal_id,
                acting_service_id,
            }
        }
        6 => CallerIdentity::Gateway {
            user_id: reader.non_empty_string("user_id")?,
            service_id: reader.non_empty_string("service_id")?,
        },
        5 => {
            let kind = reader.non_empty_string("kind")?;
            if kind != "oauth_user" {
                return Err(Error::Protocol(format!(
                    "unsupported oauth identity kind in TLV v5: {kind}"
                )));
            }
            let user_id = reader.non_empty_string("user_id")?;
            let service_id = reader.non_empty_string("service_id")?;
            let grant_id = reader.non_empty_string("grant_id")?;
            let client_id = reader.non_empty_string16("client_id")?;
            CallerIdentity::OAuthUser {
                user_id,
                service_id,
                grant_id,
                client_id,
            }
        }
        other => {
            return Err(Error::Protocol(format!(
                "unsupported identity TLV version: {other}"
            )));
        }
    };
    if !reader.0.is_empty() {
        return Err(Error::Protocol(
            "trailing bytes in identity TLV payload".into(),
        ));
    }
    Ok(identity)
}

/// Decodes a base64-encoded `0xE0` identity TLV from an origin introduction payload.
pub fn decode_identity_tlv_base64(encoded: &str) -> Result<(Vec<u8>, CallerIdentity)> {
    let raw = STANDARD
        .decode(encoded)
        .map_err(|e| Error::Protocol(format!("invalid base64 identity TLV: {e}")))?;
    let parsed = decode_identity_tlv(&raw)?;
    Ok((raw, parsed))
}

/// A QUIC connection ID paired with its stateless reset token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppliedCid {
    /// Raw Connection ID bytes (1..=20 bytes; 17 bytes on Tk Link).
    pub cid: Vec<u8>,
    /// 16-byte stateless reset token as a big-endian `u128`.
    pub reset_token: u128,
}

#[derive(Deserialize)]
struct RawCaller {
    #[serde(default)]
    principal_id: Option<String>,
    acting_service_id: Option<String>,
}

#[derive(Deserialize)]
struct RawCid {
    cid: String,
    reset_token: String,
}

/// Length of an encoded admission ID in hex characters (17 bytes = 34 lowercase hex chars).
pub const ADMISSION_ID_HEX_LEN: usize = 34;

/// Validates a 34-character hex admission identifier.
pub fn is_admission_id(value: &str) -> bool {
    value.len() == ADMISSION_ID_HEX_LEN && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Normalizes and validates an admission identifier to 34 lowercase hex characters.
pub fn normalize_admission_id(value: &str) -> Result<String> {
    if !is_admission_id(value) {
        return Err(Error::Protocol(format!(
            "invalid admission id: expected {ADMISSION_ID_HEX_LEN} hex chars, got {value:?}"
        )));
    }
    Ok(value.to_ascii_lowercase())
}

/// Derives `relay.<base>` from the configured broker host `devices.<base>`.
pub fn relay_domain_from_devices_host(devices_host: &str) -> Result<String> {
    let trimmed = devices_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let Some(base) = trimmed.strip_prefix("devices.") else {
        return Err(Error::InvalidConfig(format!(
            "broker_server_name must start with 'devices.', got {devices_host:?}"
        )));
    };
    if base.is_empty() {
        return Err(Error::InvalidConfig(format!(
            "broker_server_name missing base domain: {devices_host:?}"
        )));
    }
    Ok(format!("relay.{base}"))
}

/// Parses an admission SNI `<admission_id>.relay.<base>` against `relay_domain` (`relay.<base>`).
///
/// Returns `Some(lowercase_admission_id)` only if `sni` has a single valid 34-hex DNS label
/// directly under `relay_domain`.
pub fn parse_admission_hostname(sni: &str, relay_domain: &str) -> Option<String> {
    let normalized_sni = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    let normalized_domain = relay_domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let suffix = format!(".{normalized_domain}");
    let label = normalized_sni.strip_suffix(&suffix)?;
    if label.contains('.') || !is_admission_id(label) {
        return None;
    }
    Some(label.to_owned())
}

/// Transport path used by a native QUIC admission connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdmissionPath {
    /// Direct UDP QUIC handshake between caller and origin.
    Direct,
    /// Relayed QUIC handshake via `relay_endpoint` and origin device address (including
    Relay,
}

impl AdmissionPath {
    /// Wire string representation (`"direct"` or `"relay"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
        }
    }
}

/// Admission session mode. Current brokers use PeerE2e for every caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SessionMode {
    /// Direct or relayed peer-to-peer end-to-end QUIC session authenticated by peer mTLS.
    #[default]
    #[serde(rename = "peer_e2e")]
    PeerE2e,
    /// Legacy gateway mode accepted from older brokers.
    #[serde(rename = "gateway_http_oauth")]
    GatewayHttpOAuth,
}

/// Control metadata retained for compatibility. Negotiated ALPN selects the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ListenerKind {
    /// Peer-to-peer end-to-end QUIC listener.
    #[default]
    #[serde(rename = "peer_e2e_quic")]
    PeerE2eQuic,
    /// Legacy gateway listener accepted from older brokers.
    #[serde(rename = "http_gateway_h3")]
    HttpGatewayH3,
}

/// Enforced authentication method on a service membership.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// Registered device or service TLS client certificate (mTLS).
    Mtls,
    /// Web principal with a session-authorized, per-admission mTLS transport key.
    WebSession,
    /// OAuth 2.1 delegated user access via the OAuth HTTP/3 gateway.
    Oauth,
}

/// Role of the certificate-authenticated QUIC transport peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportPeerRole {
    /// Direct or relayed peer-to-peer caller presenting its own registered certificate.
    Caller,
    /// Tk Link OAuth HTTP/3 gateway presenting its gateway transport certificate (distinct from end-user identity).
    Gateway,
}

/// Verified certificate-authenticated QUIC transport peer context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportPeerContext {
    /// Whether the QUIC transport peer is the caller itself or the OAuth gateway.
    pub role: TransportPeerRole,
    /// 64-char lowercase hex SHA-256 of the verified transport peer's DER SPKI.
    pub spki_sha256: String,
    /// Verified registered principal UUID (present for `Caller`; `None` for `Gateway`).
    #[serde(default)]
    pub principal_id: Option<String>,
    /// Verified acting service UUID for service certificates (`None` for device principals or `Gateway`).
    #[serde(default)]
    pub acting_service_id: Option<String>,
    /// Certificate expiration timestamp in Unix seconds when verified on a peer certificate.
    #[serde(default)]
    pub cert_expires_at: Option<u64>,
}

/// Standard RFC 7662 / RFC 8707 verified OAuth context (never carries private consent UUIDs,
/// invented Tk Link auth claims, bearer/refresh tokens, or authorization codes).
///
/// At consent time (`oauth_authorized` notice), only grant-time facts (`iss`, `sub`, `client_id`,
/// `resource`, and verified `scope`) are present; token-only fields (`active`, `aud`, `token_type`,
/// `exp`) are populated only when describing a verified token on an admission or request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthAuthContext {
    /// RFC 7662 token active indicator (present on token-time admissions/requests; `None` at consent time).
    #[serde(default)]
    pub active: Option<bool>,
    /// RFC 7662 authorization server issuer identifier.
    pub iss: String,
    /// RFC 7662 subject identifier (verified Tk Link user UUID).
    pub sub: String,
    /// RFC 7662 OAuth client identifier (identifies the OAuth registration, not a unique installation).
    pub client_id: String,
    /// RFC 7662 granted space-delimited scope string when verified.
    #[serde(default)]
    pub scope: Option<String>,
    /// RFC 7662 token audience (present on token-time admissions/requests when bound).
    #[serde(default)]
    pub aud: Option<String>,
    /// RFC 8707 canonical protected resource indicator URI for the HTTP membership or service.
    #[serde(default)]
    pub resource: Option<String>,
    /// RFC 7662 token type (e.g. `"Bearer"`, present on token-time admissions/requests).
    #[serde(default)]
    pub token_type: Option<String>,
    /// RFC 7662 access token expiration timestamp in Unix seconds when verified.
    #[serde(default)]
    pub exp: Option<u64>,
}

/// Verified broker-authoritative layered authentication context carried on every admission
/// notice, attempt authorization, HTTP/3 request, and origin native stream.
///
/// Tk Link's `membership_id` envelope metadata is kept strictly separate from the standard
/// RFC 7662 / RFC 8707 `oauth` object, and the certificate-authenticated `transport_peer` layer
/// is kept distinct from end-user OAuth identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthContext {
    /// Target Tk Link service UUID.
    pub service: String,
    /// The caller's membership of the service (`membership_id`).
    pub membership_id: String,
    /// HTTP membership UUID for a login on a membership hostname.
    #[serde(default)]
    pub http_membership_id: Option<String>,
    /// Directory mounted at the hostname root. Absent for consent-only notices and native calls.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Enforced authentication method on the membership (`Mtls` or `Oauth`).
    pub auth_method: AuthMethod,
    /// Authenticated caller subject kind (`Principal`, `Service`, or `OauthUser`).
    pub subject_kind: SubjectKind,
    /// Canonical subject identifier (`principal_id`, `acting_service_id`, or OAuth `sub`).
    pub subject_id: String,
    /// Verified QUIC transport peer certificate context (`None` on consent-time notices with no transport yet).
    #[serde(default)]
    pub transport_peer: Option<TransportPeerContext>,
    /// The user the caller acts as: the owner of the caller's principal for `Mtls` (`None`
    /// when the principal has no owner), and the signed-in user (the OAuth `sub`) for `Oauth`.
    #[serde(default)]
    pub user_id: Option<String>,
    /// The caller's registered principal (`None` for `Oauth`, where no principal certificate
    /// reaches the origin).
    #[serde(default)]
    pub principal_id: Option<String>,
    /// 64-char lowercase hex SHA-256 of the caller principal's public key (DER SPKI): the key
    /// the inner handshake is pinned to. `None` for `Oauth`.
    #[serde(default)]
    pub principal_key: Option<String>,
    /// OAuth consent metadata. Read `H3OriginRequest::oauth()` for per-request delegation.
    #[serde(default)]
    pub oauth: Option<OAuthAuthContext>,
    /// Anything else the broker attests that this SDK version does not interpret, keyed by
    /// JSON name. New attested facts arrive here without an SDK update.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Authenticated subject kind derived solely from `devices.<base>` control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    /// Ordinary registered principal certificate (`acting_service_id == None`).
    Principal,
    /// Service certificate acting as a specific service (`acting_service_id == Some(_)`).
    Service,
    /// OAuth-delegated user arriving via the OAuth HTTP/3 gateway.
    OauthUser,
}

/// Authenticated caller subject delivered over `devices.<base>` control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionSubject {
    /// Whether this caller authenticated as a principal, acting service, or OAuth user.
    pub kind: SubjectKind,
    /// Canonical subject identifier (`principal_id`, `acting_service_id`, or OAuth `sub`).
    pub id: String,
    /// Authenticated principal UUID (empty string for `SubjectKind::OauthUser`).
    pub principal_id: String,
    /// Optional acting service UUID when authenticated with a service certificate.
    pub acting_service_id: Option<String>,
    /// Verified standard OAuth context when `kind == SubjectKind::OauthUser`.
    pub oauth: Option<OAuthAuthContext>,
}

/// Parsed response from `PUT /services/:service/relay`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionRegistration {
    /// Registered service UUID.
    pub service_id: String,
    /// Whether this `PUT` created a new registration (`false` on idempotent repeat).
    pub created: bool,
    /// Validated origin control/pinhole UDP endpoint observed by the broker, or `0.0.0.0:0`
    /// when attached over a non-UDP carrier (check `udp_endpoint`).
    pub endpoint: SocketAddr,
    /// Validated public UDP candidate observed by the broker, or `None` when attached over a
    /// non-UDP/virtual carrier (e.g. WebTransport/WSS).
    pub udp_endpoint: Option<SocketAddr>,
    /// Whether peer E2E native QUIC admissions are active on this registration.
    pub admissions: bool,
    /// SHA-256 of the origin's DER SPKI advertised to callers for peer pinning.
    pub origin_spki: [u8; 32],
}

#[derive(Deserialize)]
struct RawAdmissionRegistration {
    service: String,
    state: String,
    created: bool,
    #[serde(default)]
    endpoint: Option<String>,
    admissions: Option<bool>,
    origin_spki: Option<String>,
}

/// Parses and validates a `PUT /services/:service/relay` `200` response for an admissions-enabled origin.
pub fn parse_admission_registration_response(
    body: &[u8],
    expected_service: &str,
) -> Result<AdmissionRegistration> {
    let raw: RawAdmissionRegistration = serde_json::from_slice(body)
        .map_err(|e| Error::Protocol(format!("invalid admission registration JSON: {e}")))?;
    if raw.state != "registered" {
        return Err(Error::Protocol(format!(
            "unexpected registration state: {}",
            raw.state
        )));
    }
    if !raw.service.eq_ignore_ascii_case(expected_service) {
        return Err(Error::Protocol(format!(
            "registration service mismatch: expected {expected_service}, got {}",
            raw.service
        )));
    }
    if raw.admissions != Some(true) {
        return Err(Error::Protocol(
            "broker did not confirm admissions=true on origin registration".into(),
        ));
    }
    let udp_endpoint =
        parse_optional_ipv4_socket_addr(raw.endpoint.as_deref(), "registration endpoint")?;
    let endpoint =
        udp_endpoint.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
    let origin_spki_hex = raw
        .origin_spki
        .as_deref()
        .ok_or_else(|| Error::Protocol("missing origin_spki in admission registration".into()))?;
    let origin_spki = parse_spki_sha256_hex(origin_spki_hex)?;
    Ok(AdmissionRegistration {
        service_id: raw.service.to_ascii_lowercase(),
        created: raw.created,
        endpoint,
        udp_endpoint,
        admissions: true,
        origin_spki,
    })
}

/// Live peer routes returned by `POST /services/:service/routes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    /// Stable service membership selected by the broker.
    pub membership_id: Option<String>,
    /// Numeric identity of the device hosting the admitted service.
    pub origin_device_service_id: u32,
    /// Live route key for discovery and cancellation.
    pub admission_id: String,
    /// Native membership SNI `<membership_id>.relay.<base>`.
    pub hostname: String,
    /// Target service UUID.
    pub service_id: String,
    /// Legacy expiry in Unix seconds. Membership routes have no deadline.
    pub expires_at: Option<u64>,
    /// Raw relay UDP endpoint advertised by the broker.
    pub advertised_relay_endpoint: SocketAddr,
    /// Effective relay UDP endpoint (falls back to `control_remote` if unspecified/port 0).
    pub relay_endpoint: SocketAddr,
    /// Optional direct UDP candidate (validated origin control tuple).
    pub direct_endpoint: Option<SocketAddr>,
    /// Validated UDP hints paired with each independent origin route.
    pub direct_candidates: Vec<(SocketAddr, u32)>,
    /// Alternative relay routes, in broker preference order.
    pub relay_routes: Vec<u32>,
    /// SHA-256 of the origin's DER SPKI for pinned TLS 1.3 verification.
    pub origin_spki: [u8; 32],
    /// Optional validated caller UDP address observed by the broker (`None` when the caller
    /// attached over a non-UDP/TCP carrier with no observed public UDP tuple).
    pub client_endpoint: Option<SocketAddr>,
    /// Fresh per-admission 32-byte secret for authenticated direct peer discovery (present on
    /// peer E2E admissions issued by discovery-capable brokers; `None` otherwise).
    pub discovery_secret: Option<DiscoverySecret>,
}

#[derive(Deserialize)]
struct RawCandidate {
    address: String,
    route_id: std::num::NonZeroU32,
}

#[derive(Deserialize)]
struct RawAdmission {
    origin_device_service_id: std::num::NonZeroU32,
    membership_id: Option<String>,
    #[serde(alias = "route_key")]
    admission_id: String,
    hostname: String,
    service: String,
    expires_at: Option<u64>,
    relay_endpoint: String,
    direct_endpoint: Option<String>,
    #[serde(default)]
    direct_candidates: Vec<RawCandidate>,
    #[serde(default)]
    relay_routes: Vec<std::num::NonZeroU32>,
    origin_spki: String,
    client_endpoint: Option<String>,
    #[serde(default)]
    discovery_secret: Option<String>,
}

/// Parses and validates a `201 Created` JSON body from `POST /services/:service/admissions`.
pub fn parse_admission_response(
    body: &[u8],
    expected_service: &str,
    control_remote: SocketAddr,
) -> Result<Admission> {
    let raw: RawAdmission = serde_json::from_slice(body)
        .map_err(|e| Error::Protocol(format!("invalid admission JSON: {e}")))?;
    let admission_id = normalize_admission_id(&raw.admission_id)?;
    let hostname = raw
        .hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let expected_prefix = format!("{admission_id}.relay.");
    let persistent = raw
        .membership_id
        .as_ref()
        .is_some_and(|mid| !mid.is_empty() && hostname.starts_with(&format!("{mid}.relay.")));
    if !persistent && !hostname.starts_with(&expected_prefix) {
        return Err(Error::Protocol(format!(
            "admission hostname {hostname:?} does not match admission_id {admission_id}"
        )));
    }
    let service_id = normalize_service_id(&raw.service).map_err(|_| {
        Error::Protocol(format!("invalid service id in admission: {}", raw.service))
    })?;
    if !service_id.eq_ignore_ascii_case(expected_service) {
        return Err(Error::Protocol(format!(
            "admission service mismatch: expected {expected_service}, got {service_id}"
        )));
    }
    let advertised_relay_endpoint =
        parse_ipv4_socket_addr(&raw.relay_endpoint, "admission relay_endpoint")?;
    let relay_endpoint = if advertised_relay_endpoint.ip().is_unspecified()
        || advertised_relay_endpoint.port() == 0
    {
        control_remote
    } else {
        advertised_relay_endpoint
    };
    let direct_endpoint = match raw.direct_endpoint.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            let addr = parse_ipv4_socket_addr(s, "admission direct_endpoint")?;
            if addr.ip().is_unspecified() || addr.port() == 0 {
                None
            } else {
                Some(addr)
            }
        }
        _ => None,
    };
    let client_endpoint = match raw.client_endpoint.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            let addr = parse_ipv4_socket_addr(s, "admission client_endpoint")?;
            if addr.ip().is_unspecified() || addr.port() == 0 {
                None
            } else {
                Some(addr)
            }
        }
        _ => None,
    };
    let origin_spki = parse_spki_sha256_hex(&raw.origin_spki)?;
    let discovery_secret = match raw.discovery_secret.as_deref() {
        Some(hex_str) if !hex_str.is_empty() => Some(DiscoverySecret::from_hex(hex_str)?),
        _ => None,
    };
    let mut direct_candidates = Vec::new();
    for candidate in raw.direct_candidates {
        let addr = parse_ipv4_socket_addr(&candidate.address, "direct candidate")?;
        if !addr.ip().is_unspecified()
            && addr.port() != 0
            && !direct_candidates.iter().any(|(a, _)| *a == addr)
        {
            direct_candidates.push((addr, candidate.route_id.get()));
        }
    }
    let relay_routes = raw.relay_routes.into_iter().map(|id| id.get()).collect();
    Ok(Admission {
        direct_candidates,
        relay_routes,
        origin_device_service_id: raw.origin_device_service_id.get(),
        admission_id,
        hostname,
        service_id,
        membership_id: raw.membership_id,
        expires_at: if persistent {
            None
        } else {
            Some(
                raw.expires_at
                    .ok_or_else(|| Error::Protocol("missing expiry".into()))?,
            )
        },
        advertised_relay_endpoint,
        relay_endpoint,
        direct_endpoint,
        origin_spki,
        client_endpoint,
        discovery_secret,
    })
}

/// Authenticated issuance notice delivered to an origin on the control stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedNotice {
    /// Live native caller route. Gateways use their verified transport key.
    pub caller_device_service_id: Option<u32>,
    /// Shared profile at admission time.
    pub member: Option<MemberProfile>,
    /// Monotonic sequence number for cursor acknowledgement.
    pub seq: u64,
    /// Admission mode reported by the broker. Current brokers use `PeerE2e`.
    pub session_mode: SessionMode,
    /// Listener metadata for compatibility with older brokers.
    pub listener_kind: ListenerKind,
    /// Explicit inner protocol when advertised (e.g. `Some("h3")` for gateway).
    pub protocol: Option<String>,
    /// 34-char lowercase hex admission identifier.
    pub admission_id: String,
    /// Expected membership SNI, or a legacy detached hostname.
    pub hostname: String,
    /// Target service UUID.
    pub service_id: String,
    /// The caller's membership of the service (`membership_id`).
    pub membership_id: String,
    /// Owner principal UUID authenticated on the origin control connection.
    pub owner_principal_id: String,
    /// Legacy expiry in Unix seconds. Membership routes have no deadline.
    pub expires_at: Option<u64>,
    /// Expected caller subject from the control plane. Peer proof occurs during TLS.
    pub subject: AdmissionSubject,
    /// Verified layered authentication context for origin policy dispatch.
    pub auth_context: AuthContext,
    /// Attested caller key, independent of any gateway key.
    pub peer_spki: Option<[u8; 32]>,
    /// Attested gateway key, when present.
    pub gateway_spki: Option<[u8; 32]>,
    /// Pin selected by the authenticated transport peer role.
    pub transport_spki: [u8; 32],
    /// Raw `0xE0` identity TLV bytes.
    pub identity_tlv: Vec<u8>,
    /// Decoded and cross-checked `0xE0` caller identity.
    pub caller_identity: CallerIdentity,
    /// Optional validated caller UDP address observed by the broker (`None` when the caller
    /// attached over a non-UDP/TCP carrier with no observed public UDP tuple).
    pub client_endpoint: Option<SocketAddr>,
    /// Fresh per-admission 32-byte discovery secret (present ONLY on peer E2E admissions;
    /// always `None` on OAuth HTTP/3 gateway admissions).
    pub discovery_secret: Option<DiscoverySecret>,
    /// Fields the broker sent that this SDK version does not interpret, keyed by JSON name.
    /// New broker fields arrive here without an SDK update.
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Authenticated peer discovery ping receipt relayed by the broker from the receiving peer
/// to the sending peer on the control stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryObservedNotice {
    /// Monotonic sequence number for cursor acknowledgement.
    pub seq: u64,
    /// Admission identifier this discovery report is strictly bound to.
    pub admission_id: String,
    /// Target service UUID.
    pub service_id: String,
    /// The membership of the service, when included.
    pub membership_id: Option<String>,
    /// Direction of the authenticated UDP ping that was received.
    pub direction: DiscoveryDirection,
    /// Role of the peer that received the ping and reported it.
    pub reporter_role: DiscoveryRole,
    /// Role of the peer that sent the ping (the recipient of this notice; MUST NOT dial `observed_source`).
    pub sender_role: DiscoveryRole,
    /// Exact 12-byte nonce echoed from the authenticated ping.
    pub nonce: [u8; DISCOVERY_NONCE_LEN],
    /// Actual UDP `IP:port` observed by the receiver (sender's reflected source tuple).
    pub observed_source: SocketAddr,
    /// Unix timestamp in seconds when recorded by the broker.
    pub observed_at: u64,
}

/// JSON body posted by a peer to `POST /relay/admissions/:id/discovery` upon verifying an
/// incoming authenticated `TKD1` ping.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryReportRequest {
    /// Use device routes for membership discovery.
    pub membership_route: bool,
    /// Direction of the received ping (`"caller_to_origin"` or `"origin_to_caller"`).
    pub direction: DiscoveryDirection,
    /// 24-char lowercase hex encoding of the ping's 12-byte nonce.
    pub nonce: String,
    /// Actual observed UDP source `ip:port` of the authenticated ping.
    pub observed_source: String,
}

/// Authenticated cancellation/revocation/expiry notice delivered to an origin on the control stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelledNotice {
    /// Monotonic sequence number for cursor acknowledgement.
    pub seq: u64,
    /// Cancelled admission identifier.
    pub admission_id: String,
    /// Target service UUID.
    pub service_id: String,
    /// The membership of the service (`membership_id`) preserved before cleanup.
    pub membership_id: String,
    /// Verified layered authentication context preserved before cleanup.
    pub auth_context: AuthContext,
    /// Caller and gateway keys from the cancelled admission.
    pub peer_spki: Option<[u8; 32]>,
    /// Gateway key when attested.
    pub gateway_spki: Option<[u8; 32]>,
    /// Cancellation reason (`"grant_revoked"`, `"oauth_grant_revoked"`, `"service_revoked"`,
    /// `"caller_disconnected"`, `"origin_cancelled"`, `"expired"`, etc.).
    pub reason: String,
    /// Fields the broker sent that this SDK version does not interpret, keyed by JSON name.
    /// New broker fields arrive here without an SDK update.
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Verified consent-time OAuth authorization notice delivered down the origin's authenticated
/// control channel after a user commits an OAuth client authorization for a served service.
///
/// Distinct from login attempts and from later admission/handshake/request events; carries only
/// facts established at consent commit time (no access/refresh tokens, auth codes, secrets, or PKCE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthAuthorizedNotice {
    /// Monotonic sequence number for cursor acknowledgement.
    pub seq: u64,
    /// Target service UUID.
    pub service_id: String,
    /// The membership of the service (`membership_id`) that authorized the consent.
    pub membership_id: String,
    /// Unix timestamp in seconds when consent was committed.
    pub authorized_at: u64,
    /// Verified consent-time layered authentication context (`transport_peer == None`, standard `oauth` grant facts).
    pub auth_context: AuthContext,
    /// Fields the broker sent that this SDK version does not interpret, keyed by JSON name.
    /// New broker fields arrive here without an SDK update.
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// A service invitation: the `ServiceInvite` object of `/api.json`, exactly as
/// `GET /v1/service-invites/:invite_id` returns it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ServiceInvite {
    /// Non-secret invitation identifier.
    pub id: String,
    /// Grant scope (`principal`, `user`, or `managing_user`).
    pub scope: String,
    /// Authenticated user who redeemed the invitation (`None` until redeemed).
    #[serde(default)]
    pub redeemer_user_id: Option<String>,
    /// Principal or user the grants target (`None` until redeemed).
    #[serde(default)]
    pub grantee_id: Option<String>,
    /// Redemption time, RFC 3339 (`None` until redeemed).
    #[serde(default)]
    pub accepted_at: Option<String>,
    /// The invited services. In an `invite_redeemed` notice this holds only the notice's service.
    #[serde(default)]
    pub services: Vec<ServiceInviteItem>,
    /// Every other field of the object (`onboarding`, `expires_at`, `revoked_at`, ...).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// One service of a [`ServiceInvite`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ServiceInviteItem {
    /// Invited service UUID.
    pub service: String,
    /// Exact grant request ID created or reused at redemption (`None` until redeemed).
    #[serde(default)]
    pub membership_id: Option<String>,
    /// HTTP membership UUID reserved for this service by the invite.
    pub http_membership_id: Option<String>,
    /// Public HTTPS URL for this HTTP membership.
    pub http_url: Option<String>,
    /// DNS label of the HTTP membership hostname.
    pub shortcode: Option<String>,
    /// Directory mounted at the hostname root.
    pub path_prefix: Option<String>,
    /// Every other field of the item (`label`, `description`, `access_mode`, `mcp_url`).
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// An HTTP membership bound to the user who redeemed the invite.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HttpMembership {
    pub http_membership_id: String,
    pub membership_id: String,
    pub service: String,
    pub user_id: String,
    pub invite_id: String,
    pub url: String,
    pub shortcode: String,
    pub path_prefix: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Profile shared with the service owner when the notice was issued.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MemberProfile {
    pub user_id: String,
    /// Consented fields, including those without a value on file.
    pub shared: Vec<String>,
    pub name: Option<String>,
    pub email: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// A hint to refresh GET /v1/grants using the recipient principal's certificate.
/// Also refresh on each bind. Delivery is best effort and grants no authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipChangedNotice {
    /// Sequence local to this control stream.
    pub seq: u64,
    /// Destination service, independent of this device's binding.
    pub service_id: String,
    /// Generation of the affected grant.
    pub membership_id: String,
    /// Additional fields from the broker.
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Committed redemption of one service in an invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteRedeemedNotice {
    /// Monotonic control notice sequence.
    pub seq: u64,
    /// Service served by the receiving origin.
    pub service_id: String,
    /// Exact new or reused grant request ID for `service_id`, taken from `invite.services`.
    pub membership_id: String,
    /// Bound HTTP membership for an HTTP invite.
    pub http_membership: Option<HttpMembership>,
    /// Shared profile at redemption.
    pub member: Option<MemberProfile>,
    /// The redeemed invitation, in the same shape as the REST lookup. `services` holds only
    /// this notice's service.
    pub invite: ServiceInvite,
    /// Fields the broker sent that this SDK version does not interpret, keyed by JSON name.
    /// New broker fields arrive here without an SDK update.
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// A control notice this SDK version has no type for, or a known type it could not validate.
///
/// The broker can add notice types without an SDK update: they arrive here with their whole
/// JSON object. The SDK never acts on one; it only hands it to the application.
#[derive(Clone, PartialEq, Eq)]
pub struct UnknownNotice {
    /// Monotonic control notice sequence (`0` when the item carried none).
    pub seq: u64,
    /// The item's `type` string (empty when absent).
    pub kind: String,
    /// The complete notice object exactly as the broker sent it.
    pub body: serde_json::Value,
    /// `None` for a type this SDK does not know. `Some(reason)` when the type is known but the
    /// item failed validation, in which case the SDK ignored it.
    pub error: Option<String>,
}

// `body` can hold per-admission secrets when a known type failed validation, so it stays out
// of `Debug` output.
impl std::fmt::Debug for UnknownNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnknownNotice")
            .field("seq", &self.seq)
            .field("kind", &self.kind)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// One notice from the control stream.
///
/// Non-exhaustive: match with a wildcard arm. Types this SDK does not know arrive as
/// [`AdmissionNotice::Unknown`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdmissionNotice {
    /// A notice type newer than this SDK, or a known type that failed validation.
    Unknown(Box<UnknownNotice>),
    /// A direct grant to this principal changed.
    MembershipChanged(Box<MembershipChangedNotice>),
    /// One invitation item was redeemed for a served service.
    InviteRedeemed(Box<InviteRedeemedNotice>),
    /// New reusable admission issued for a service owned by this origin.
    Admitted(Box<AdmittedNotice>),
    /// Existing admission cancelled, revoked, or expired.
    Cancelled(Box<CancelledNotice>),
    /// User committed an OAuth client authorization for a service currently served by this origin.
    OAuthAuthorized(Box<OAuthAuthorizedNotice>),
}

/// The notices one control stream event carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticesBatch {
    /// Ordered lifecycle/consent notices (`Admitted`, `Cancelled`, `OAuthAuthorized`) with `seq > after`.
    pub notices: Vec<AdmissionNotice>,
    /// Ordered authenticated peer discovery receipt notices (`discovery_observed`) delivered by control.
    pub discovery_observations: Vec<DiscoveryObservedNotice>,
}

#[derive(Deserialize)]
struct RawNoticeItem {
    caller_device_service_id: Option<u32>,
    #[serde(default)]
    seq: u64,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    session_mode: Option<SessionMode>,
    #[serde(default)]
    listener_kind: Option<ListenerKind>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    #[serde(alias = "route_key")]
    admission_id: Option<String>,
    hostname: Option<String>,
    service: String,
    #[serde(default)]
    membership_id: Option<String>,
    owner_principal_id: Option<String>,
    expires_at: Option<u64>,
    authorized_at: Option<u64>,
    invite: Option<ServiceInvite>,
    http_membership: Option<HttpMembership>,
    member: Option<MemberProfile>,
    subject_kind: Option<SubjectKind>,
    subject_id: Option<String>,
    peer_spki: Option<String>,
    gateway_spki: Option<String>,
    caller: Option<RawCaller>,
    #[serde(default)]
    auth_context: Option<AuthContext>,
    identity: Option<String>,
    client_endpoint: Option<String>,
    #[serde(default)]
    discovery_secret: Option<String>,
    #[serde(default)]
    direction: Option<DiscoveryDirection>,
    #[serde(default)]
    reporter_role: Option<DiscoveryRole>,
    #[serde(default)]
    sender_role: Option<DiscoveryRole>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    observed_source: Option<String>,
    #[serde(default)]
    observed_at: Option<u64>,
    reason: Option<String>,
    /// Every field not named above.
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

/// Parses the `data` of one event on the control notice stream: a single notice object.
/// A notice of a known type that fails validation, or of a type this SDK does not know,
/// is kept as `Unknown`, so one unusable notice never hides the rest.
pub fn parse_notice_event(data: &[u8]) -> Result<NoticesBatch> {
    let body: serde_json::Value = serde_json::from_slice(data)
        .map_err(|e| Error::Protocol(format!("invalid notice JSON: {e}")))?;
    let mut batch = NoticesBatch {
        notices: Vec::with_capacity(1),
        discovery_observations: Vec::new(),
    };
    let seq = body
        .get("seq")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let kind = body
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let error = if KNOWN_NOTICE_TYPES.contains(&kind.as_str()) {
        let parsed = serde_json::from_value::<RawNoticeItem>(body.clone())
            .map_err(|e| Error::Protocol(format!("invalid {kind} notice: {e}")))
            .and_then(|item| {
                parse_known_notice(item, &mut batch.notices, &mut batch.discovery_observations)
            });
        match parsed {
            Ok(()) => return Ok(batch),
            Err(e) => Some(e.to_string()),
        }
    } else {
        None
    };
    batch
        .notices
        .push(AdmissionNotice::Unknown(Box::new(UnknownNotice {
            seq,
            kind,
            body,
            error,
        })));
    Ok(batch)
}

const KNOWN_NOTICE_TYPES: [&str; 7] = [
    "membership",
    "membership_changed",
    "admitted",
    "cancelled",
    "invite_redeemed",
    "oauth_authorized",
    "discovery_observed",
];

/// Validates one notice of a known type and appends it. Appends nothing on error.
fn parse_known_notice(
    item: RawNoticeItem,
    notices: &mut Vec<AdmissionNotice>,
    discovery_observations: &mut Vec<DiscoveryObservedNotice>,
) -> Result<()> {
    {
        let service_id = normalize_service_id(&item.service).map_err(|_| {
            Error::Protocol(format!("invalid service id in notice: {}", item.service))
        })?;
        match item.kind.as_str() {
            "membership" | "admitted" => {
                let persistent = item.kind == "membership";
                let raw_adm_id = item.admission_id.as_deref().ok_or_else(|| {
                    Error::Protocol("missing admission_id in admitted notice".into())
                })?;
                let admission_id = normalize_admission_id(raw_adm_id)?;
                let hostname = item
                    .hostname
                    .as_deref()
                    .ok_or_else(|| Error::Protocol("missing hostname in admitted notice".into()))?
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                let expected_prefix = format!("{admission_id}.relay.");
                if !persistent && !hostname.starts_with(&expected_prefix) {
                    return Err(Error::Protocol(format!(
                        "admitted notice hostname {hostname:?} disagrees with admission_id {admission_id}"
                    )));
                }
                let membership_id =
                    item.membership_id
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            Error::Protocol("missing membership_id in admitted notice".into())
                        })?;
                let owner_principal_id = item
                    .owner_principal_id
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::Protocol("missing owner_principal_id in admitted notice".into())
                    })?;
                let expires_at = if persistent {
                    None
                } else {
                    Some(item.expires_at.ok_or_else(|| {
                        Error::Protocol("missing expires_at in admitted notice".into())
                    })?)
                };
                let subject_kind = item.subject_kind.ok_or_else(|| {
                    Error::Protocol("missing subject_kind in admitted notice".into())
                })?;
                let subject_id = item.subject_id.filter(|s| !s.is_empty()).ok_or_else(|| {
                    Error::Protocol("missing subject_id in admitted notice".into())
                })?;
                let caller = item.caller.ok_or_else(|| {
                    Error::Protocol("missing caller metadata in admitted notice".into())
                })?;
                let auth_context = item.auth_context.ok_or_else(|| {
                    Error::Protocol("missing auth_context in admitted notice".into())
                })?;
                if persistent {
                    let label = match auth_context.auth_method {
                        AuthMethod::Mtls => membership_id.clone(),
                        AuthMethod::WebSession => {
                            return Err(Error::Protocol(
                                "a Web transport key requires a single admission".into(),
                            ));
                        }
                        AuthMethod::Oauth => {
                            let id = auth_context
                                .http_membership_id
                                .clone()
                                .unwrap_or_else(|| format!("{subject_id}.{membership_id}"));
                            format!("{id}.http")
                        }
                    };
                    if !hostname.starts_with(&format!("{label}.relay."))
                        || auth_context.oauth.is_some()
                    {
                        return Err(Error::Protocol(
                            "invalid membership hostname or connection claims".into(),
                        ));
                    }
                }
                let identity_b64 = item.identity.as_deref().ok_or_else(|| {
                    Error::Protocol("missing identity TLV in admitted notice".into())
                })?;
                let session_mode = item.session_mode.unwrap_or_default();
                let listener_kind = item.listener_kind.unwrap_or(match session_mode {
                    SessionMode::PeerE2e => ListenerKind::PeerE2eQuic,
                    SessionMode::GatewayHttpOAuth => ListenerKind::HttpGatewayH3,
                });
                let peer_spki = item
                    .peer_spki
                    .as_deref()
                    .map(parse_spki_sha256_hex)
                    .transpose()?;
                let gateway_spki = item
                    .gateway_spki
                    .as_deref()
                    .map(parse_spki_sha256_hex)
                    .transpose()?;
                let transport_spki =
                    transport_pin(&auth_context, session_mode, peer_spki, gateway_spki)?;
                let (identity_tlv, caller_identity, subject, auth_context) =
                    validate_subject_tlv_and_context(
                        session_mode,
                        listener_kind,
                        &service_id,
                        &membership_id,
                        subject_kind,
                        subject_id,
                        &transport_spki,
                        caller,
                        auth_context,
                        identity_b64,
                    )?;
                let client_endpoint = match item.client_endpoint.as_deref() {
                    Some(s) if !s.trim().is_empty() => {
                        let addr = parse_ipv4_socket_addr(s, "admitted notice client_endpoint")?;
                        if addr.ip().is_unspecified() || addr.port() == 0 {
                            None
                        } else {
                            Some(addr)
                        }
                    }
                    _ => None,
                };
                let discovery_secret = match item.discovery_secret.as_deref() {
                    Some(hex_str) if !hex_str.is_empty() => {
                        if subject.kind == SubjectKind::OauthUser {
                            return Err(Error::Protocol(
                                "gateway admitted notice must not carry discovery_secret".into(),
                            ));
                        }
                        Some(DiscoverySecret::from_hex(hex_str)?)
                    }
                    _ => None,
                };
                notices.push(AdmissionNotice::Admitted(Box::new(AdmittedNotice {
                    caller_device_service_id: item.caller_device_service_id,
                    member: item.member,
                    seq: item.seq,
                    session_mode,
                    listener_kind,
                    protocol: item.protocol,
                    admission_id,
                    hostname,
                    service_id,
                    membership_id,
                    owner_principal_id,
                    expires_at,
                    subject,
                    auth_context,
                    peer_spki,
                    gateway_spki,
                    transport_spki,
                    identity_tlv,
                    caller_identity,
                    client_endpoint,
                    discovery_secret,
                    extra: item.extra,
                })));
            }
            "cancelled" => {
                let raw_adm_id = item.admission_id.as_deref().ok_or_else(|| {
                    Error::Protocol("missing admission_id in cancelled notice".into())
                })?;
                let admission_id = normalize_admission_id(raw_adm_id)?;
                let membership_id =
                    item.membership_id
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            Error::Protocol("missing membership_id in cancelled notice".into())
                        })?;
                let auth_context = item.auth_context.ok_or_else(|| {
                    Error::Protocol("missing auth_context in cancelled notice".into())
                })?;
                validate_auth_context_envelope(&auth_context, &service_id, &membership_id)?;
                notices.push(AdmissionNotice::Cancelled(Box::new(CancelledNotice {
                    seq: item.seq,
                    admission_id,
                    service_id,
                    membership_id,
                    auth_context,
                    peer_spki: item
                        .peer_spki
                        .as_deref()
                        .map(parse_spki_sha256_hex)
                        .transpose()?,
                    gateway_spki: item
                        .gateway_spki
                        .as_deref()
                        .map(parse_spki_sha256_hex)
                        .transpose()?,
                    reason: item.reason.unwrap_or_else(|| "cancelled".into()),
                    extra: item.extra,
                })));
            }
            "membership_changed" => {
                let membership_id =
                    item.membership_id
                        .filter(|id| !id.is_empty())
                        .ok_or_else(|| {
                            Error::Protocol(
                                "missing membership_id in membership_changed notice".into(),
                            )
                        })?;
                notices.push(AdmissionNotice::MembershipChanged(Box::new(
                    MembershipChangedNotice {
                        seq: item.seq,
                        service_id,
                        membership_id,
                        extra: item.extra,
                    },
                )));
            }
            "invite_redeemed" => {
                let invite = item.invite.ok_or_else(|| {
                    Error::Protocol("missing invite in invite_redeemed notice".into())
                })?;
                if !matches!(
                    invite.scope.as_str(),
                    "principal" | "user" | "managing_user"
                ) {
                    return Err(Error::Protocol("invalid invite_redeemed scope".into()));
                }
                let present =
                    |value: &Option<String>| value.as_deref().is_some_and(|s| !s.is_empty());
                if invite.id.is_empty()
                    || !present(&invite.redeemer_user_id)
                    || !present(&invite.grantee_id)
                {
                    return Err(Error::Protocol(
                        "invite_redeemed notice carries an unredeemed invite".into(),
                    ));
                }
                // The broker narrows `services` to this notice's service; anything else is
                // not a redemption of it.
                let membership_id = match invite.services.as_slice() {
                    [only]
                        if normalize_service_id(&only.service).ok().as_deref()
                            == Some(service_id.as_str()) =>
                    {
                        only.membership_id.clone().filter(|s| !s.is_empty())
                    }
                    _ => None,
                }
                .ok_or_else(|| {
                    Error::Protocol(
                        "invite_redeemed invite does not name this service's grant".into(),
                    )
                })?;
                notices.push(AdmissionNotice::InviteRedeemed(Box::new(
                    InviteRedeemedNotice {
                        seq: item.seq,
                        service_id,
                        membership_id,
                        invite,
                        http_membership: item.http_membership,
                        member: item.member,
                        extra: item.extra,
                    },
                )));
            }
            "oauth_authorized" => {
                let membership_id =
                    item.membership_id
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            Error::Protocol(
                                "missing membership_id in oauth_authorized notice".into(),
                            )
                        })?;
                let authorized_at = item.authorized_at.ok_or_else(|| {
                    Error::Protocol("missing authorized_at in oauth_authorized notice".into())
                })?;
                let auth_context = item.auth_context.ok_or_else(|| {
                    Error::Protocol("missing auth_context in oauth_authorized notice".into())
                })?;
                validate_oauth_authorized_context(&auth_context, &service_id, &membership_id)?;
                notices.push(AdmissionNotice::OAuthAuthorized(Box::new(
                    OAuthAuthorizedNotice {
                        seq: item.seq,
                        service_id,
                        membership_id,
                        authorized_at,
                        auth_context,
                        extra: item.extra,
                    },
                )));
            }
            "discovery_observed" => {
                let raw_adm_id = item.admission_id.as_deref().ok_or_else(|| {
                    Error::Protocol("missing admission_id in discovery_observed notice".into())
                })?;
                let admission_id = normalize_admission_id(raw_adm_id)?;
                let direction = item.direction.ok_or_else(|| {
                    Error::Protocol("missing direction in discovery_observed notice".into())
                })?;
                let (expected_reporter, expected_sender) = match direction {
                    DiscoveryDirection::CallerToOrigin => {
                        (DiscoveryRole::Origin, DiscoveryRole::Caller)
                    }
                    DiscoveryDirection::OriginToCaller => {
                        (DiscoveryRole::Caller, DiscoveryRole::Origin)
                    }
                };
                let reporter_role = item.reporter_role.unwrap_or(expected_reporter);
                let sender_role = item.sender_role.unwrap_or(expected_sender);
                if reporter_role != expected_reporter || sender_role != expected_sender {
                    return Err(Error::Protocol(
                        "discovery_observed role metadata disagrees with direction".into(),
                    ));
                }
                let nonce_hex = item.nonce.as_deref().ok_or_else(|| {
                    Error::Protocol("missing nonce in discovery_observed notice".into())
                })?;
                if nonce_hex.len() != DISCOVERY_NONCE_LEN * 2 {
                    return Err(Error::Protocol(format!(
                        "invalid discovery_observed nonce length: {}",
                        nonce_hex.len()
                    )));
                }
                let nonce_vec = hex::decode(nonce_hex).map_err(|e| {
                    Error::Protocol(format!("invalid discovery_observed nonce hex: {e}"))
                })?;
                let nonce: [u8; DISCOVERY_NONCE_LEN] = nonce_vec
                    .try_into()
                    .map_err(|_| Error::Protocol("invalid discovery_observed nonce size".into()))?;
                let observed_source = parse_ipv4_socket_addr(
                    item.observed_source.as_deref().ok_or_else(|| {
                        Error::Protocol(
                            "missing observed_source in discovery_observed notice".into(),
                        )
                    })?,
                    "discovery_observed observed_source",
                )?;
                if observed_source.ip().is_unspecified() || observed_source.port() == 0 {
                    return Err(Error::Protocol(
                        "discovery_observed observed_source must be non-unspecified with non-zero port"
                            .into(),
                    ));
                }
                discovery_observations.push(DiscoveryObservedNotice {
                    seq: item.seq,
                    admission_id,
                    service_id,
                    membership_id: item.membership_id.filter(|s| !s.is_empty()),
                    direction,
                    reporter_role,
                    sender_role,
                    nonce,
                    observed_source,
                    observed_at: item.observed_at.unwrap_or(0),
                });
            }
            other => {
                return Err(Error::Protocol(format!(
                    "unsupported admission notice type: {other:?}"
                )));
            }
        }
    }
    Ok(())
}

/// Lifecycle event reported by the origin via `POST /relay/admissions/:id/handshakes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HandshakeEvent {
    /// Incoming QUIC Initial observed; requests per-attempt authorization and routable CIDs.
    Started,
    /// Mutual TLS + SPKI pin proof succeeded and QUIC connection established.
    Established,
    /// Handshake failed (wrong key, TLS failure, timeout, or rejected before established).
    Failed,
    /// Previously established session closed cleanly or timed out.
    Closed,
}

/// JSON body sent by the origin to `POST /relay/admissions/:id/handshakes`.
#[derive(Debug, Clone, Serialize)]
pub struct HandshakeReportRequest {
    /// Lifecycle event.
    pub event: HandshakeEvent,
    /// Unique per-attempt reference string (1..=128 printable ASCII chars).
    pub connection_ref: String,
    /// Transport path (`direct` or `relay`).
    pub path: AdmissionPath,
    /// Observed peer UDP address when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    /// Optional attempt identifier for lifecycle reports after authorization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    /// Optional lowercase hex initial DCID from the client's first Initial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_dcid: Option<String>,
    /// Optional lowercase hex initial SCID from the client's first Initial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_scid: Option<String>,
    /// Optional 64-char lowercase hex verified peer SPKI (sent on `established`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_spki: Option<String>,
    /// Optional diagnostic reason (sent on `failed` or `closed`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Synchronous per-connection authorization returned by `POST /relay/admissions/:id/handshakes`
/// for `event: "started"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptAuthorization {
    /// Admission mode reported by the broker. Current brokers use `PeerE2e`.
    pub session_mode: SessionMode,
    /// Listener metadata for compatibility with older brokers.
    pub listener_kind: ListenerKind,
    /// Explicit inner protocol when advertised (e.g. `Some("h3")` for gateway).
    pub protocol: Option<String>,
    /// 34-char lowercase hex admission identifier.
    pub admission_id: String,
    /// Expected SNI hostname.
    pub hostname: String,
    /// Target service UUID.
    pub service_id: String,
    /// The membership of the service (`membership_id`).
    pub membership_id: String,
    /// Owner principal UUID authenticated on the origin control connection.
    pub owner_principal_id: String,
    /// Admission expiry in Unix seconds.
    pub expires_at: Option<u64>,
    /// Authenticated caller subject derived solely from control plane.
    pub subject: AdmissionSubject,
    /// Verified layered authentication context for origin policy dispatch.
    pub auth_context: AuthContext,
    /// Attested caller key, independent of any gateway key.
    pub peer_spki: Option<[u8; 32]>,
    /// Attested gateway key, when present.
    pub gateway_spki: Option<[u8; 32]>,
    /// Pin selected by the authenticated transport peer role.
    pub transport_spki: [u8; 32],
    /// Raw `0xE0` identity TLV bytes.
    pub identity_tlv: Vec<u8>,
    /// Decoded and cross-checked caller identity.
    pub caller_identity: CallerIdentity,
    /// Echoed per-attempt reference string.
    pub connection_ref: String,
    /// Path (`direct` or `relay`).
    pub path: AdmissionPath,
    /// Peer address validated/recorded for this attempt.
    pub client_addr: SocketAddr,
    /// Allocated 11-byte flow key.
    pub flow: FlowKey,
    /// Allocated routable CIDs and stateless reset tokens (`cids[0]` is server Initial SCID).
    pub cids: Vec<SuppliedCid>,
    /// Broker abandoned-attempt timer hint in milliseconds.
    pub attempt_expires_in_ms: u64,
}

#[derive(Deserialize)]
struct RawAttemptAuthorization {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    session_mode: Option<SessionMode>,
    #[serde(default)]
    listener_kind: Option<ListenerKind>,
    #[serde(default)]
    protocol: Option<String>,
    admission_id: String,
    hostname: String,
    service: String,
    membership_id: String,
    owner_principal_id: String,
    expires_at: u64,
    subject_kind: SubjectKind,
    subject_id: String,
    peer_spki: Option<String>,
    gateway_spki: Option<String>,
    caller: RawCaller,
    auth_context: AuthContext,
    identity: String,
    connection_ref: String,
    path: AdmissionPath,
    client_addr: String,
    flow: String,
    cids: Vec<RawCid>,
    attempt_expires_in_ms: u64,
}

/// Parses and cross-checks a `200 OK` JSON response to `POST /relay/admissions/:id/handshakes` (`started`).
pub fn parse_attempt_authorization(
    body: &[u8],
    expected_admission_id: &str,
    expected_connection_ref: &str,
    expected_path: AdmissionPath,
) -> Result<AttemptAuthorization> {
    let raw: RawAttemptAuthorization = serde_json::from_slice(body)
        .map_err(|e| Error::Protocol(format!("invalid attempt_authorized JSON: {e}")))?;
    if raw.kind != "attempt_authorized" {
        return Err(Error::Protocol(format!(
            "unexpected handshake started response type: {:?}",
            raw.kind
        )));
    }
    let admission_id = normalize_admission_id(&raw.admission_id)?;
    if !admission_id.eq_ignore_ascii_case(expected_admission_id) {
        return Err(Error::Protocol(format!(
            "attempt_authorized admission_id mismatch: expected {expected_admission_id}, got {admission_id}"
        )));
    }
    if raw.connection_ref != expected_connection_ref {
        return Err(Error::Protocol(format!(
            "attempt_authorized connection_ref mismatch: expected {expected_connection_ref}, got {}",
            raw.connection_ref
        )));
    }
    if raw.path != expected_path {
        return Err(Error::Protocol(format!(
            "attempt_authorized path mismatch: expected {:?}, got {:?}",
            expected_path, raw.path
        )));
    }
    let hostname = raw
        .hostname
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let expected_prefix = format!("{admission_id}.relay.");
    if !hostname.starts_with(&expected_prefix) {
        return Err(Error::Protocol(format!(
            "attempt_authorized hostname {hostname:?} disagrees with admission_id {admission_id}"
        )));
    }
    let service_id = normalize_service_id(&raw.service).map_err(|_| {
        Error::Protocol(format!(
            "invalid service id in attempt_authorized: {}",
            raw.service
        ))
    })?;
    if raw.membership_id.is_empty() {
        return Err(Error::Protocol(
            "missing membership_id in attempt_authorized".into(),
        ));
    }
    let session_mode = raw.session_mode.unwrap_or_default();
    let listener_kind = raw.listener_kind.unwrap_or(match session_mode {
        SessionMode::PeerE2e => ListenerKind::PeerE2eQuic,
        SessionMode::GatewayHttpOAuth => ListenerKind::HttpGatewayH3,
    });
    let peer_spki = raw
        .peer_spki
        .as_deref()
        .map(parse_spki_sha256_hex)
        .transpose()?;
    let gateway_spki = raw
        .gateway_spki
        .as_deref()
        .map(parse_spki_sha256_hex)
        .transpose()?;
    let transport_spki = transport_pin(&raw.auth_context, session_mode, peer_spki, gateway_spki)?;
    let (identity_tlv, caller_identity, subject, auth_context) = validate_subject_tlv_and_context(
        session_mode,
        listener_kind,
        &service_id,
        &raw.membership_id,
        raw.subject_kind,
        raw.subject_id,
        &transport_spki,
        raw.caller,
        raw.auth_context,
        &raw.identity,
    )?;
    let client_addr = parse_ipv4_socket_addr(&raw.client_addr, "attempt_authorized client_addr")?;
    let flow = parse_attempt_id(&raw.flow)?;
    let cids = parse_supplied_cids(raw.cids)?;
    Ok(AttemptAuthorization {
        session_mode,
        listener_kind,
        protocol: raw.protocol,
        admission_id,
        hostname,
        service_id,
        membership_id: raw.membership_id,
        owner_principal_id: raw.owner_principal_id,
        expires_at: Some(raw.expires_at),
        subject,
        auth_context,
        peer_spki,
        gateway_spki,
        transport_spki,
        identity_tlv,
        caller_identity,
        connection_ref: raw.connection_ref,
        path: raw.path,
        client_addr,
        flow,
        cids,
        attempt_expires_in_ms: raw.attempt_expires_in_ms,
    })
}

fn parse_ipv4_socket_addr(raw: &str, label: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|e| Error::Protocol(format!("invalid {label}: {e}")))?;
    if !addr.is_ipv4() {
        return Err(Error::Protocol(format!(
            "{label} must be an IPv4 socket address"
        )));
    }
    Ok(addr)
}

fn parse_optional_ipv4_socket_addr(raw: Option<&str>, label: &str) -> Result<Option<SocketAddr>> {
    match raw {
        Some(s) if !s.trim().is_empty() => {
            let addr = parse_ipv4_socket_addr(s, label)?;
            if addr.ip().is_unspecified() || addr.port() == 0 {
                Ok(None)
            } else {
                Ok(Some(addr))
            }
        }
        _ => Ok(None),
    }
}

pub(crate) fn validate_device_binding(body: &[u8], expected: &str) -> Result<u32> {
    #[derive(Deserialize)]
    struct Binding {
        service: String,
        service_id: i32,
        ctl_id: String,
    }
    let verified: Binding = serde_json::from_slice(body)
        .map_err(|e| Error::Protocol(format!("invalid device registration: {e}")))?;
    if verified.service != expected || verified.service_id <= 0 || verified.ctl_id.is_empty() {
        return Err(Error::Protocol(
            "device registration did not match request".into(),
        ));
    }
    Ok(verified.service_id as u32)
}
fn parse_supplied_cids(raw_cids: Vec<RawCid>) -> Result<Vec<SuppliedCid>> {
    if raw_cids.is_empty() {
        return Err(Error::Protocol(
            "broker response contained no supplied CIDs".into(),
        ));
    }
    let mut cids = Vec::with_capacity(raw_cids.len());
    for entry in raw_cids {
        let cid = hex::decode(&entry.cid)
            .map_err(|e| Error::Protocol(format!("invalid supplied CID hex: {e}")))?;
        if !(1..=20).contains(&cid.len()) {
            return Err(Error::Protocol(format!(
                "invalid supplied CID length: {}",
                cid.len()
            )));
        }
        let token_bytes = hex::decode(&entry.reset_token)
            .map_err(|e| Error::Protocol(format!("invalid reset_token hex: {e}")))?;
        let token_arr: [u8; 16] = token_bytes
            .try_into()
            .map_err(|_| Error::Protocol("supplied reset_token must be 16 bytes".into()))?;
        cids.push(SuppliedCid {
            cid,
            reset_token: u128::from_be_bytes(token_arr),
        });
    }
    Ok(cids)
}

fn validate_auth_context_envelope(
    ctx: &AuthContext,
    expected_service: &str,
    expected_membership_id: &str,
) -> Result<()> {
    if !ctx.service.eq_ignore_ascii_case(expected_service) {
        return Err(Error::Protocol(
            "auth_context.service disagrees with notice service".into(),
        ));
    }
    if ctx.membership_id != expected_membership_id || ctx.membership_id.is_empty() {
        return Err(Error::Protocol(
            "auth_context.membership_id disagrees with notice membership_id".into(),
        ));
    }
    if ctx.subject_id.is_empty() {
        return Err(Error::Protocol(
            "auth_context.subject_id must be non-empty".into(),
        ));
    }
    match ctx.auth_method {
        AuthMethod::WebSession => {
            if ctx.oauth.is_some()
                || ctx.subject_kind != SubjectKind::Principal
                || ctx.principal_key.is_some()
                || ctx.principal_id.as_deref() != Some(ctx.subject_id.as_str())
                || ctx.user_id.as_deref().is_none_or(str::is_empty)
            {
                return Err(Error::Protocol("invalid Web principal admission".into()));
            }
        }
        AuthMethod::Mtls => {
            if ctx.oauth.is_some() {
                return Err(Error::Protocol(
                    "mtls auth_context must not carry oauth object".into(),
                ));
            }
            if !matches!(
                ctx.subject_kind,
                SubjectKind::Principal | SubjectKind::Service
            ) {
                return Err(Error::Protocol(
                    "mtls auth_context requires principal or service subject_kind".into(),
                ));
            }
        }
        AuthMethod::Oauth => {
            if ctx.subject_kind != SubjectKind::OauthUser {
                return Err(Error::Protocol(
                    "oauth auth_context requires oauth_user subject_kind".into(),
                ));
            }
            if ctx
                .user_id
                .as_deref()
                .is_some_and(|user| user != ctx.subject_id)
            {
                return Err(Error::Protocol(
                    "oauth auth_context user_id disagrees with subject_id".into(),
                ));
            }
            if ctx
                .oauth
                .as_ref()
                .map_or(ctx.transport_peer.is_none(), |oauth| {
                    oauth.iss.is_empty()
                        || oauth.sub != ctx.subject_id
                        || oauth.client_id.is_empty()
                })
            {
                return Err(Error::Protocol(
                    "oauth auth_context missing required standard claims or sub mismatch".into(),
                ));
            }
            if let Some(ref peer) = ctx.transport_peer {
                if peer.role != TransportPeerRole::Gateway
                    || peer.principal_id.is_some()
                    || peer.acting_service_id.is_some()
                {
                    return Err(Error::Protocol(
                        "oauth transport_peer must have role=gateway and no synthetic principal"
                            .into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_oauth_authorized_context(
    ctx: &AuthContext,
    expected_service: &str,
    expected_membership_id: &str,
) -> Result<()> {
    validate_auth_context_envelope(ctx, expected_service, expected_membership_id)?;
    if ctx.auth_method != AuthMethod::Oauth || ctx.transport_peer.is_some() {
        return Err(Error::Protocol(
            "oauth_authorized notice must have auth_method=oauth and no transport_peer".into(),
        ));
    }
    let oauth = ctx
        .oauth
        .as_ref()
        .ok_or_else(|| Error::Protocol("oauth_authorized missing oauth object".into()))?;
    if oauth.active.is_some() || oauth.token_type.is_some() || oauth.exp.is_some() {
        return Err(Error::Protocol(
            "consent-time oauth_authorized notice must not include token-only fields".into(),
        ));
    }
    Ok(())
}

// Only the authenticated transport role selects the TLS pin. Other attested
// keys can coexist and are available to policy without proving possession.
fn transport_pin(
    context: &AuthContext,
    mode: SessionMode,
    caller: Option<[u8; 32]>,
    gateway: Option<[u8; 32]>,
) -> Result<[u8; 32]> {
    match context.transport_peer.as_ref().map(|p| p.role) {
        Some(TransportPeerRole::Caller) => caller,
        // Older brokers used peer_spki for the gateway's transport key.
        Some(TransportPeerRole::Gateway) if mode == SessionMode::GatewayHttpOAuth => {
            gateway.or(caller)
        }
        Some(TransportPeerRole::Gateway) => gateway,
        None => None,
    }
    .ok_or_else(|| Error::Protocol("missing admission transport key".into()))
}

#[allow(clippy::too_many_arguments)]
fn validate_subject_tlv_and_context(
    session_mode: SessionMode,
    listener_kind: ListenerKind,
    expected_service: &str,
    expected_membership_id: &str,
    subject_kind: SubjectKind,
    subject_id: String,
    expected_peer_spki: &[u8; 32],
    caller: RawCaller,
    auth_context: AuthContext,
    identity_b64: &str,
) -> Result<(Vec<u8>, CallerIdentity, AdmissionSubject, AuthContext)> {
    validate_auth_context_envelope(&auth_context, expected_service, expected_membership_id)?;
    if auth_context.subject_kind != subject_kind || auth_context.subject_id != subject_id {
        return Err(Error::Protocol(
            "auth_context subject disagrees with top-level subject".into(),
        ));
    }
    let peer = auth_context
        .transport_peer
        .as_ref()
        .ok_or_else(|| Error::Protocol("admission auth_context missing transport_peer".into()))?;
    let peer_spki = parse_spki_sha256_hex(&peer.spki_sha256)?;
    if peer_spki != *expected_peer_spki {
        return Err(Error::Protocol(
            "auth_context.transport_peer.spki_sha256 disagrees with admission transport key".into(),
        ));
    }

    let (identity_tlv, caller_identity) = decode_identity_tlv_base64(identity_b64)?;
    match subject_kind {
        SubjectKind::Principal => {
            if session_mode != SessionMode::PeerE2e
                || listener_kind != ListenerKind::PeerE2eQuic
                || !matches!(
                    auth_context.auth_method,
                    AuthMethod::Mtls | AuthMethod::WebSession
                )
                || peer.role != TransportPeerRole::Caller
            {
                return Err(Error::Protocol(
                    "principal subject requires peer QUIC with a pinned caller key".into(),
                ));
            }
            let principal_id = caller
                .principal_id
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Error::Protocol("missing caller.principal_id for principal subject".into())
                })?;
            if caller_identity.principal_id() != Some(principal_id.as_str())
                || caller_identity.acting_service_id() != caller.acting_service_id.as_deref()
                || caller.acting_service_id.is_some()
                || peer.principal_id.as_deref() != Some(principal_id.as_str())
                || peer.acting_service_id.is_some()
                || subject_id != principal_id
            {
                return Err(Error::Protocol(
                    "principal subject_kind disagrees with caller/transport_peer/TLV".into(),
                ));
            }
            let subject = AdmissionSubject {
                kind: subject_kind,
                id: subject_id,
                principal_id,
                acting_service_id: None,
                oauth: None,
            };
            Ok((identity_tlv, caller_identity, subject, auth_context))
        }
        SubjectKind::Service => {
            if session_mode != SessionMode::PeerE2e
                || listener_kind != ListenerKind::PeerE2eQuic
                || auth_context.auth_method != AuthMethod::Mtls
                || peer.role != TransportPeerRole::Caller
            {
                return Err(Error::Protocol(
                    "service subject_kind requires peer_e2e / peer_e2e_quic / mtls mode".into(),
                ));
            }
            let principal_id = caller
                .principal_id
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Error::Protocol("missing caller.principal_id for service subject".into())
                })?;
            if caller_identity.principal_id() != Some(principal_id.as_str())
                || caller_identity.acting_service_id() != caller.acting_service_id.as_deref()
                || caller.acting_service_id.as_deref() != Some(subject_id.as_str())
                || peer.principal_id.as_deref() != Some(principal_id.as_str())
                || peer.acting_service_id.as_deref() != Some(subject_id.as_str())
            {
                return Err(Error::Protocol(
                    "service subject_kind disagrees with caller/transport_peer/TLV".into(),
                ));
            }
            let subject = AdmissionSubject {
                kind: subject_kind,
                id: subject_id,
                principal_id,
                acting_service_id: caller.acting_service_id,
                oauth: None,
            };
            Ok((identity_tlv, caller_identity, subject, auth_context))
        }
        SubjectKind::OauthUser => {
            if !matches!(
                (session_mode, listener_kind),
                (SessionMode::PeerE2e, ListenerKind::PeerE2eQuic)
                    | (SessionMode::GatewayHttpOAuth, ListenerKind::HttpGatewayH3)
            ) || auth_context.auth_method != AuthMethod::Oauth
                || peer.role != TransportPeerRole::Gateway
            {
                return Err(Error::Protocol(
                    "oauth_user subject_kind requires OAuth and a gateway transport peer".into(),
                ));
            }
            if let CallerIdentity::Gateway {
                user_id,
                service_id,
            } = &caller_identity
            {
                if user_id != &subject_id
                    || auth_context.user_id.as_ref() != Some(user_id)
                    || service_id != expected_service
                    || auth_context.oauth.is_some()
                {
                    return Err(Error::Protocol(
                        "gateway membership identity mismatch".into(),
                    ));
                }
                return Ok((
                    identity_tlv,
                    caller_identity,
                    AdmissionSubject {
                        kind: subject_kind,
                        id: subject_id,
                        principal_id: String::new(),
                        acting_service_id: None,
                        oauth: None,
                    },
                    auth_context,
                ));
            }
            let oauth = auth_context.oauth.clone().ok_or_else(|| {
                Error::Protocol("missing oauth metadata for oauth_user subject".into())
            })?;
            match &caller_identity {
                CallerIdentity::OAuthUser {
                    user_id,
                    service_id,
                    client_id,
                    ..
                } if user_id == &subject_id
                    && user_id == &oauth.sub
                    && service_id.eq_ignore_ascii_case(expected_service)
                    && client_id == &oauth.client_id => {}
                _ => {
                    return Err(Error::Protocol(
                        "oauth_user auth_context disagrees with decoded 0xE0 TLV v5".into(),
                    ));
                }
            }
            let subject = AdmissionSubject {
                kind: subject_kind,
                id: subject_id,
                principal_id: String::new(),
                acting_service_id: None,
                oauth: Some(oauth),
            };
            Ok((identity_tlv, caller_identity, subject, auth_context))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// Feeds each notice of a `{"notices": [...]}` fixture through the event parser, as the
    /// control stream delivers them.
    fn parse_notices_response(body: &[u8]) -> Result<NoticesBatch> {
        let fixture: serde_json::Value = serde_json::from_slice(body).unwrap();
        let mut batch = NoticesBatch {
            notices: Vec::new(),
            discovery_observations: Vec::new(),
        };
        for notice in fixture["notices"].as_array().unwrap() {
            let one = parse_notice_event(notice.to_string().as_bytes())?;
            batch.notices.extend(one.notices);
            batch
                .discovery_observations
                .extend(one.discovery_observations);
        }
        Ok(batch)
    }

    #[test]
    fn device_registration_matches_the_requested_service() {
        let registration = br#"{"service":"my-service","service_id":42,"ctl_id":"connection"}"#;
        assert!(validate_device_binding(registration, "my-service").is_ok());
        assert!(validate_device_binding(registration, "other-service").is_err());
    }

    #[test]
    fn quic_header_and_first_flight_validation() {
        let mut pkt = vec![0u8; 1200];
        pkt[0] = 0xC3; // long header, fixed bit, Initial
        pkt[1..5].copy_from_slice(&1u32.to_be_bytes());
        pkt[5] = 8; // dcid_len
        pkt[6..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        pkt[14] = 16; // scid_len
        pkt[15..31].copy_from_slice(&[0xaa; 16]);

        let info = validate_first_flight_initial(&pkt).unwrap();
        assert!(info.is_long);
        assert_eq!(info.long_type, Some(QuicLongPacketType::Initial));
        assert_eq!(info.dcid, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(info.scid, Some(vec![0xaa; 16]));

        // Unpadded Initial rejected
        assert!(validate_first_flight_initial(&pkt[..1199]).is_err());
        // Handshake packet rejected as first flight
        let mut hs = pkt.clone();
        hs[0] = 0xE0;
        assert!(validate_first_flight_initial(&hs).is_err());

        // Short header parsing
        let mut short = vec![0x40];
        short.extend_from_slice(&[0x77; 16]);
        short.extend_from_slice(&[1, 2, 3, 4]);
        let sinfo = parse_quic_header(&short, 16).unwrap();
        assert!(!sinfo.is_long);
        assert_eq!(sinfo.dcid, vec![0x77; 16]);
    }

    #[test]
    fn identity_tlv_decodes_v2_v3_v4_and_rejects_bad_versions() {
        let pid = "5480e877-3969-43ff-b34d-bdbd34344b6f";
        let sid = "a8824611-c79e-4c37-b280-9c477a1bb550";

        let mut v2 = vec![2u8, pid.len() as u8];
        v2.extend_from_slice(pid.as_bytes());
        assert_eq!(
            decode_identity_tlv(&v2).unwrap(),
            CallerIdentity::Principal {
                principal_id: pid.into()
            }
        );

        let mut v4 = vec![4u8, pid.len() as u8];
        v4.extend_from_slice(pid.as_bytes());
        v4.push(sid.len() as u8);
        v4.extend_from_slice(sid.as_bytes());
        assert_eq!(
            decode_identity_tlv(&v4).unwrap(),
            CallerIdentity::ServicePrincipal {
                principal_id: pid.into(),
                acting_service_id: sid.into(),
            }
        );

        // Trailing byte rejected
        v2.push(0);
        assert!(decode_identity_tlv(&v2).is_err());
        // Unknown version 1 rejected
        assert!(decode_identity_tlv(&[1, 1, b'a']).is_err());
    }

    #[test]
    fn admission_hostname_and_domain_derivation() {
        let domain = relay_domain_from_devices_host("devices.tktk.link").unwrap();
        assert_eq!(domain, "relay.tktk.link");
        assert!(relay_domain_from_devices_host("api.tktk.link").is_err());

        let id = "0123456789abcdef0123456789abcdef01";
        assert_eq!(
            parse_admission_hostname(&format!("{id}.relay.tktk.link"), &domain).as_deref(),
            Some(id)
        );
        // Multi-label or wrong-length or wrong-base hostnames must be rejected.
        assert_eq!(
            parse_admission_hostname(&format!("sub.{id}.relay.tktk.link"), &domain),
            None
        );
        assert_eq!(
            parse_admission_hostname("short.relay.tktk.link", &domain),
            None
        );
        assert_eq!(
            parse_admission_hostname(&format!("{id}.relay.other.link"), &domain),
            None
        );
    }

    #[test]
    fn admission_json_codecs_roundtrip_and_cross_check() {
        let adm_id = "0123456789abcdef0123456789abcdef01";
        let svc = "a8824611-c79e-4c37-b280-9c477a1bb550";
        let owner = "5480e877-3969-43ff-b34d-bdbd34344b6f";
        let caller = "11111111-2222-4333-8444-555555555555";
        let spki = "aa".repeat(32);

        // Registration with admissions=true
        let reg_json = serde_json::json!({
            "service": svc,
            "state": "registered",
            "created": true,
            "endpoint": "203.0.113.10:51820",
            "admissions": true,
            "origin_spki": spki,
        });
        let reg =
            parse_admission_registration_response(reg_json.to_string().as_bytes(), svc).unwrap();
        assert!(reg.admissions);
        assert_eq!(reg.origin_spki, [0xaa; 32]);

        // POST /services/:service/admissions with unspecified relay fallback
        let adm_json = serde_json::json!({
            "admission_id": adm_id,
            "hostname": format!("{adm_id}.relay.tktk.link"),
            "service": svc,
            "expires_at": 1_765_000_300u64,
            "origin_device_service_id": 123,
            "relay_endpoint": "0.0.0.0:443",
            "direct_endpoint": "203.0.113.10:51820",
            "direct_candidates": [
                {"address": "203.0.113.10:51820", "route_id": 123},
                {"address": "203.0.113.11:51821", "route_id": 124}
            ],
            "relay_routes": [123, 124],
            "origin_spki": spki,
            "client_endpoint": "198.51.100.7:51820",
        });
        let control_remote: SocketAddr = "203.0.113.1:443".parse().unwrap();
        let adm =
            parse_admission_response(adm_json.to_string().as_bytes(), svc, control_remote).unwrap();
        assert_eq!(adm.relay_endpoint, control_remote);
        assert_eq!(
            adm.direct_candidates.last(),
            Some(&("203.0.113.11:51821".parse().unwrap(), 124))
        );
        assert_eq!(adm.relay_routes, [123, 124]);
        assert_eq!(
            adm.direct_endpoint,
            Some("203.0.113.10:51820".parse().unwrap())
        );

        // Notices batch (admitted + cancelled)
        let sg_id = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
        let mut tlv = vec![2u8, caller.len() as u8];
        tlv.extend_from_slice(caller.as_bytes());
        let tlv_b64 = STANDARD.encode(&tlv);
        let mtls_ctx = serde_json::json!({
            "service": svc,
            "membership_id": sg_id,
            "auth_method": "mtls",
            "subject_kind": "principal",
            "subject_id": caller,
            "transport_peer": {
                "role": "caller",
                "spki_sha256": spki,
                "principal_id": caller,
                "acting_service_id": null
            },
            "oauth": null
        });
        let notices_json = serde_json::json!({
            "notices": [
                {
                    "seq": 1,
                    "type": "admitted",
                    "admission_id": adm_id,
                    "hostname": format!("{adm_id}.relay.tktk.link"),
                    "service": svc,
                    "membership_id": sg_id,
                    "owner_principal_id": owner,
                    "expires_at": 1_765_000_300u64,
                    "subject_kind": "principal",
                    "subject_id": caller,
                    "peer_spki": spki,
                    "caller": {"principal_id": caller, "acting_service_id": null},
                    "auth_context": mtls_ctx,
                    "identity": tlv_b64,
                    "client_endpoint": "198.51.100.7:51820"
                },
                {
                    "seq": 2,
                    "type": "cancelled",
                    "admission_id": adm_id,
                    "service": svc,
                    "membership_id": sg_id,
                    "auth_context": mtls_ctx,
                    "reason": "grant_revoked"
                }
            ],
            "next_cursor": 2
        });
        let batch = parse_notices_response(notices_json.to_string().as_bytes()).unwrap();
        assert_eq!(batch.notices.len(), 2);

        // Mismatched TLV vs subject must fail closed.
        let bad_notices = serde_json::json!({
            "notices": [
                {
                    "seq": 1,
                    "type": "admitted",
                    "admission_id": adm_id,
                    "hostname": format!("{adm_id}.relay.tktk.link"),
                    "service": svc,
                    "membership_id": sg_id,
                    "owner_principal_id": owner,
                    "expires_at": 1_765_000_300u64,
                    "subject_kind": "principal",
                    "subject_id": owner, // disagrees with caller!
                    "peer_spki": spki,
                    "caller": {"principal_id": caller, "acting_service_id": null},
                    "auth_context": mtls_ctx,
                    "identity": tlv_b64,
                    "client_endpoint": "198.51.100.7:51820"
                }
            ],
            "next_cursor": 1
        });
        assert_rejected_notice(&bad_notices);

        // attempt_authorized response
        let flow_hex = "0102030405060708090a0b";
        let cid_hex = "11".repeat(17);
        let tok_hex = "22".repeat(16);
        let auth_json = serde_json::json!({
            "type": "attempt_authorized",
            "admission_id": adm_id,
            "hostname": format!("{adm_id}.relay.tktk.link"),
            "service": svc,
            "membership_id": sg_id,
            "owner_principal_id": owner,
            "expires_at": 1_765_000_300u64,
            "subject_kind": "principal",
            "subject_id": caller,
            "peer_spki": spki,
            "caller": {"principal_id": caller, "acting_service_id": null},
            "auth_context": mtls_ctx,
            "identity": tlv_b64,
            "connection_ref": "d-aabbccdd-198.51.100.7-51820",
            "path": "direct",
            "client_addr": "198.51.100.7:51820",
            "flow": flow_hex,
            "cids": [{"cid": cid_hex, "reset_token": tok_hex}],
            "attempt_expires_in_ms": 10_000u64
        });
        let auth = parse_attempt_authorization(
            auth_json.to_string().as_bytes(),
            adm_id,
            "d-aabbccdd-198.51.100.7-51820",
            AdmissionPath::Direct,
        )
        .unwrap();
        assert_eq!(auth.membership_id, sg_id);
        assert_eq!(auth.auth_context.membership_id, sg_id);
        assert_eq!(auth.cids.len(), 1);
        assert_eq!(auth.flow, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    }

    #[test]
    fn membership_hint_identifies_the_generation() {
        let service = "00000000-0000-0000-0000-000000000001";
        let mut event = serde_json::json!({"seq":42, "type":"membership_changed", "service":service,
            "membership_id":"generation", "future":true});
        let batch = parse_notice_event(event.to_string().as_bytes()).unwrap();
        assert!(
            matches!(&batch.notices[..], [AdmissionNotice::MembershipChanged(n)]
            if n.seq == 42 && n.service_id == service && n.membership_id == "generation" && n.extra["future"] == true)
        );
        event["membership_id"] = "".into();
        let batch = parse_notice_event(event.to_string().as_bytes()).unwrap();
        assert!(matches!(&batch.notices[..], [AdmissionNotice::Unknown(_)]));
    }

    #[test]
    fn invite_redeemed_carries_the_rest_invite_object() {
        let service = "00000000-0000-0000-0000-000000000001";
        // `invite` is the ServiceInvite object of GET /v1/service-invites/:invite_id.
        let mut body = serde_json::json!({"notices": [{
            "seq": 7, "type": "invite_redeemed", "service": service,
            "member": {"user_id": "parent", "shared": ["name", "email"], "name": "Zoë"},
            "invite": {
                "id": "invite", "scope": "managing_user", "onboarding": "service",
                "mcp_setup_url": null, "expires_at": "2026-12-14T00:00:00Z", "revoked_at": null,
                "accepted_at": "2026-12-07T00:00:00Z", "redeemer_user_id": "parent",
                "grantee_id": "child", "principal_id": null,
                "services": [{
                    "service": service, "membership_id": "grant", "label": "Printer",
                    "description": "d", "access_mode": "rw", "mcp_url": null
                }]
            }
        }]});
        let batch = parse_notices_response(body.to_string().as_bytes()).unwrap();
        let n = match &batch.notices[..] {
            [AdmissionNotice::InviteRedeemed(n)] => Some(n),
            _ => None,
        }
        .unwrap();
        assert_eq!(
            (n.seq, n.service_id.as_str(), n.membership_id.as_str()),
            (7, service, "grant")
        );
        assert_eq!(
            (n.invite.id.as_str(), n.invite.scope.as_str()),
            ("invite", "managing_user")
        );
        assert!(n.http_membership.is_none());
        let profile = n.member.as_ref().unwrap();
        assert_eq!(profile.user_id, "parent");
        assert_eq!(profile.shared, ["name", "email"]);
        assert_eq!(profile.name.as_deref(), Some("Zoë"));
        assert!(profile.email.is_none());
        assert_eq!(n.invite.redeemer_user_id.as_deref(), Some("parent"));
        assert_eq!(n.invite.grantee_id.as_deref(), Some("child"));
        // Fields the SDK does not name still arrive, at the level they were sent.
        assert_eq!(
            n.invite.extra.get("onboarding"),
            Some(&serde_json::json!("service"))
        );
        assert_eq!(
            n.invite.services[0].extra.get("label"),
            Some(&serde_json::json!("Printer"))
        );
        assert!(n.extra.is_empty());

        // The REST lookup body decodes into the same type.
        let rest: ServiceInvite =
            serde_json::from_value(body["notices"][0]["invite"].clone()).unwrap();
        assert_eq!(rest, n.invite);

        for (pointer, bad) in [
            ("/notices/0/invite/grantee_id", serde_json::Value::Null),
            (
                "/notices/0/invite/services/0/membership_id",
                serde_json::Value::Null,
            ),
            (
                "/notices/0/invite/services/0/service",
                serde_json::json!("00000000-0000-0000-0000-000000000002"),
            ),
            ("/notices/0/invite", serde_json::Value::Null),
        ] {
            let mut broken = body.clone();
            *broken.pointer_mut(pointer).unwrap() = bad;
            assert_rejected_notice(&broken);
        }
        body["notices"][0]["invite"]["scope"] = serde_json::json!("public");
        assert_rejected_notice(&body);
    }

    #[test]
    fn oauth_gateway_tlv_v5_and_admission_codecs_roundtrip() {
        let adm_id = "0123456789abcdef0123456789abcdef02";
        let svc = "a8824611-c79e-4c37-b280-9c477a1bb550";
        let sg_id = "88888888-9999-4aaa-8bbb-cccccccccccc";
        let owner = "5480e877-3969-43ff-b34d-bdbd34344b6f";
        let user = "22222222-3333-4444-8555-666666666666";
        let grant = "33333333-4444-4555-8666-777777777777";
        let client_id = "https://http-client.example.com/oauth-client.json";
        let spki = "bb".repeat(32);
        let issuer = "https://tktk.link";
        let resource = format!("https://{svc}.http.tktk.link");

        // Standard registration (no separate http_gateway opt-in)
        let reg_json = serde_json::json!({
            "service": svc,
            "state": "registered",
            "created": true,
            "endpoint": "203.0.113.10:51820",
            "admissions": true,
            "origin_spki": spki,
        });
        let reg =
            parse_admission_registration_response(reg_json.to_string().as_bytes(), svc).unwrap();
        assert!(reg.admissions);

        // TLV v5 encoding matching TkLink.ProxyProtocol.encode_identity_tlv/1
        let mut tlv = vec![5u8];
        tlv.push(b"oauth_user".len() as u8);
        tlv.extend_from_slice(b"oauth_user");
        tlv.push(user.len() as u8);
        tlv.extend_from_slice(user.as_bytes());
        tlv.push(svc.len() as u8);
        tlv.extend_from_slice(svc.as_bytes());
        tlv.push(grant.len() as u8);
        tlv.extend_from_slice(grant.as_bytes());
        tlv.extend_from_slice(&(client_id.len() as u16).to_be_bytes());
        tlv.extend_from_slice(client_id.as_bytes());
        let decoded = decode_identity_tlv(&tlv).unwrap();
        assert_eq!(
            decoded,
            CallerIdentity::OAuthUser {
                user_id: user.to_owned(),
                service_id: svc.to_owned(),
                grant_id: grant.to_owned(),
                client_id: client_id.to_owned(),
            }
        );

        let tlv_b64 = STANDARD.encode(&tlv);
        let notices_json = serde_json::json!({
            "notices": [
                {
                    "seq": 4,
                    "type": "oauth_authorized",
                    "service": svc,
                    "membership_id": sg_id,
                    "auth_method": "oauth",
                    "subject_kind": "oauth_user",
                    "subject_id": user,
                    "authorized_at": 1_765_000_000u64,
                    "auth_context": {
                        "service": svc,
                        "membership_id": sg_id,
                        "auth_method": "oauth",
                        "subject_kind": "oauth_user",
                        "subject_id": user,
                        "transport_peer": null,
                        "oauth": {
                            "iss": issuer,
                            "sub": user,
                            "client_id": client_id,
                            "scope": "http",
                            "resource": resource
                        }
                    }
                },
                {
                    "seq": 5,
                    "type": "admitted",
                    "session_mode": "gateway_http_oauth",
                    "listener_kind": "http_gateway_h3",
                    "auth_method": "oauth",
                    "protocol": "h3",
                    "admission_id": adm_id,
                    "hostname": format!("{adm_id}.relay.tktk.link"),
                    "service": svc,
                    "membership_id": sg_id,
                    "owner_principal_id": owner,
                    "expires_at": 1_765_000_300u64,
                    "subject_kind": "oauth_user",
                    "subject_id": user,
                    "peer_spki": spki,
                    "caller": {"principal_id": null, "acting_service_id": null},
                    "auth_context": {
                        "service": svc,
                        "membership_id": sg_id,
                        "auth_method": "oauth",
                        "subject_kind": "oauth_user",
                        "subject_id": user,
                        "transport_peer": {
                            "role": "gateway",
                            "spki_sha256": spki,
                            "principal_id": null,
                            "acting_service_id": null
                        },
                        "oauth": {
                            "active": true,
                            "iss": issuer,
                            "sub": user,
                            "client_id": client_id,
                            "scope": "http",
                            "aud": resource,
                            "resource": resource,
                            "token_type": "Bearer",
                            "exp": 1_765_000_900u64
                        }
                    },
                    "identity": tlv_b64,
                    "client_endpoint": "127.0.0.1:2"
                }
            ],
            "next_cursor": 5
        });
        let mut unified =
            serde_json::json!({"notices": [notices_json["notices"][1]], "next_cursor": 5});
        let gateway = &mut unified["notices"][0];
        gateway["session_mode"] = serde_json::json!("peer_e2e");
        gateway["listener_kind"] = serde_json::json!("peer_e2e_quic");
        gateway["gateway_spki"] = serde_json::json!(spki);
        gateway["peer_spki"] = serde_json::json!("ab".repeat(32));
        let batch = parse_notices_response(unified.to_string().as_bytes()).unwrap();
        assert!(matches!(&batch.notices[0], AdmissionNotice::Admitted(n)
            if n.peer_spki == Some([0xab;32]) && n.gateway_spki == Some(n.transport_spki)));
        unified["notices"][0]["gateway_spki"] = serde_json::json!("bc".repeat(32));
        assert_rejected_notice(&unified);
        unified["notices"][0]["gateway_spki"] = serde_json::Value::Null;
        assert_rejected_notice(&unified);

        // A pre-migration broker uses peer_spki for gateway proof.
        let batch = parse_notices_response(notices_json.to_string().as_bytes()).unwrap();
        assert_eq!(batch.notices.len(), 2);
        assert!(matches!(
            &batch.notices[0],
            AdmissionNotice::OAuthAuthorized(n)
                if n.membership_id == sg_id
                    && n.auth_context.transport_peer.is_none()
                    && n.auth_context.oauth.as_ref().map(|o| (o.iss.as_str(), o.sub.as_str(), o.client_id.as_str(), o.active))
                        == Some((issuer, user, client_id, None))
        ));
        assert!(matches!(
            &batch.notices[1],
            AdmissionNotice::Admitted(n)
                if n.session_mode == SessionMode::GatewayHttpOAuth
                    && n.listener_kind == ListenerKind::HttpGatewayH3
                    && n.protocol.as_deref() == Some("h3")
                    && n.membership_id == sg_id
                    && n.auth_context.membership_id == sg_id
                    && n.auth_context.transport_peer.as_ref().map(|p| p.role) == Some(TransportPeerRole::Gateway)
                    && n.subject.kind == SubjectKind::OauthUser
                    && n.subject.id == user
                    && n.subject.oauth.as_ref().map(|o| (o.client_id.as_str(), o.active, o.exp))
                        == Some((client_id, Some(true), Some(1_765_000_900)))
        ));
    }

    #[test]
    fn discovery_wire_packet_hmac_and_anti_forgery_vectors() {
        let secret_a = DiscoverySecret::from_hex(&"11".repeat(32)).unwrap();
        let secret_b = DiscoverySecret::from_hex(&"22".repeat(32)).unwrap();
        // Debug output must never leak raw secret bytes.
        let dbg = format!("{secret_a:?}");
        assert!(
            !dbg.contains("11111111"),
            "DiscoverySecret Debug leaked key: {dbg}"
        );

        let adm_id = "0123456789abcdef0123456789abcdef01";
        let nonce = [0x42u8; DISCOVERY_NONCE_LEN];

        let pkt =
            encode_discovery_packet(&secret_a, DiscoveryPacketKind::CallerPing, adm_id, nonce)
                .unwrap();
        assert_eq!(pkt.len(), DISCOVERY_PACKET_LEN);
        assert!(is_discovery(&pkt));

        let decoded = decode_discovery_packet(&pkt).unwrap();
        assert_eq!(decoded.kind, DiscoveryPacketKind::CallerPing);
        assert_eq!(decoded.admission_id, adm_id);
        assert_eq!(decoded.nonce, nonce);
        assert!(verify_discovery_packet(&decoded, &secret_a).unwrap());
        // Wrong admission secret fails verification.
        assert!(!verify_discovery_packet(&decoded, &secret_b).unwrap());

        // Tampering with packet kind (direction/reflection attack) fails MAC.
        // Wire layout: [0..5] magic, [5] version (1), [6] kind, [7] flags (0),
        //              [8..25] admission_id (17B), [25..37] nonce (12B), [37..69] mac (32B).
        let mut reflected = pkt;
        reflected[6] = DiscoveryPacketKind::OriginPing as u8;
        let reflected_dec = decode_discovery_packet(&reflected).unwrap();
        assert!(!verify_discovery_packet(&reflected_dec, &secret_a).unwrap());

        // Non-zero reserved flags must fail decode.
        let mut bad_flags = pkt;
        bad_flags[7] = 0x01;
        assert!(decode_discovery_packet(&bad_flags).is_err());

        // Tampering with admission_id fails MAC.
        let mut cross_adm = pkt;
        cross_adm[8] ^= 0x01;
        let cross_dec = decode_discovery_packet(&cross_adm).unwrap();
        assert!(!verify_discovery_packet(&cross_dec, &secret_a).unwrap());

        // Tampering with nonce or MAC fails verification.
        let mut bad_nonce = pkt;
        bad_nonce[25] ^= 0x80;
        let bad_nonce_dec = decode_discovery_packet(&bad_nonce).unwrap();
        assert!(!verify_discovery_packet(&bad_nonce_dec, &secret_a).unwrap());

        // Truncated or oversized packets fail decoding.
        assert!(decode_discovery_packet(&pkt[..DISCOVERY_PACKET_LEN - 1]).is_err());
        let mut oversized = pkt.to_vec();
        oversized.push(0);
        assert!(decode_discovery_packet(&oversized).is_err());
    }

    #[test]
    fn nullable_udp_candidates_and_discovery_observed_notice_codecs() {
        let adm_id = "0123456789abcdef0123456789abcdef01";
        let svc = "a8824611-c79e-4c37-b280-9c477a1bb550";
        let owner = "11111111-2222-4333-8444-555555555555";
        let caller = "66666666-7777-4888-9999-aaaaaaaaaaaa";
        let sg_id = "77777777-8888-4999-8aaa-bbbbbbbbbbbb";
        let spki = "aa".repeat(32);
        let secret_hex = "55".repeat(32);

        // Both direct_endpoint and client_endpoint may be null (e.g. TCP/WSS fallback peer).
        let adm_json = serde_json::json!({
            "admission_id": adm_id,
            "hostname": format!("{adm_id}.relay.tktk.link"),
            "service": svc,
            "expires_at": 1_765_000_300u64,
            "origin_device_service_id": 123,
            "relay_endpoint": "203.0.113.1:443",
            "direct_endpoint": null,
            "origin_spki": spki,
            "client_endpoint": null,
            "discovery_secret": secret_hex,
        });
        let adm = parse_admission_response(
            adm_json.to_string().as_bytes(),
            svc,
            "203.0.113.1:443".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(adm.direct_endpoint, None);
        assert_eq!(adm.client_endpoint, None);
        assert!(adm.discovery_secret.is_some());

        // Admitted notice with null client_endpoint + valid discovery_observed notice.
        let mut tlv = vec![2u8, caller.len() as u8];
        tlv.extend_from_slice(caller.as_bytes());
        let tlv_b64 = STANDARD.encode(&tlv);
        let mtls_ctx = serde_json::json!({
            "service": svc,
            "membership_id": sg_id,
            "auth_method": "mtls",
            "subject_kind": "principal",
            "subject_id": caller,
            "transport_peer": {
                "role": "caller",
                "spki_sha256": spki,
                "principal_id": caller,
                "acting_service_id": null
            },
            "oauth": null
        });
        let notices_json = serde_json::json!({
            "notices": [
                {
                    "seq": 10,
                    "type": "admitted",
                    "admission_id": adm_id,
                    "hostname": format!("{adm_id}.relay.tktk.link"),
                    "service": svc,
                    "membership_id": sg_id,
                    "owner_principal_id": owner,
                    "expires_at": 1_765_000_300u64,
                    "subject_kind": "principal",
                    "subject_id": caller,
                    "peer_spki": spki,
                    "caller": {"principal_id": caller, "acting_service_id": null},
                    "auth_context": mtls_ctx,
                    "identity": tlv_b64,
                    "client_endpoint": null,
                    "discovery_secret": secret_hex
                },
                {
                    "seq": 11,
                    "type": "discovery_observed",
                    "admission_id": adm_id,
                    "service": svc,
                    "membership_id": sg_id,
                    "direction": "caller_to_origin",
                    "reporter_role": "origin",
                    "sender_role": "caller",
                    "nonce": "0102030405060708090a0b0c",
                    "observed_source": "198.51.100.42:49152",
                    "observed_at": 1_765_000_010u64
                }
            ],
            "next_cursor": 11
        });
        let batch = parse_notices_response(notices_json.to_string().as_bytes()).unwrap();
        assert_eq!(batch.notices.len(), 1);
        assert!(matches!(
            &batch.notices[0],
            AdmissionNotice::Admitted(n)
                if n.client_endpoint.is_none() && n.discovery_secret.is_some()
        ));
        assert_eq!(batch.discovery_observations.len(), 1);
        let obs = &batch.discovery_observations[0];
        assert_eq!(obs.direction, DiscoveryDirection::CallerToOrigin);
        assert_eq!(obs.reporter_role, DiscoveryRole::Origin);
        assert_eq!(obs.sender_role, DiscoveryRole::Caller);
        assert_eq!(
            obs.observed_source,
            "198.51.100.42:49152".parse::<SocketAddr>().unwrap()
        );

        // Mismatched reporter_role/direction must fail closed.
        let bad_obs_json = serde_json::json!({
            "notices": [{
                "seq": 12,
                "type": "discovery_observed",
                "admission_id": adm_id,
                "service": svc,
                "membership_id": sg_id,
                "direction": "caller_to_origin",
                "reporter_role": "caller",
                "sender_role": "origin",
                "nonce": "0102030405060708090a0b0c",
                "observed_source": "198.51.100.42:49152",
                "observed_at": 1_765_000_010u64
            }],
            "next_cursor": 12
        });
        assert_rejected_notice(&bad_obs_json);

        // Gateway admitted notice carrying discovery_secret must fail closed.
        let bad_gw_json = serde_json::json!({
            "notices": [{
                "seq": 13,
                "type": "admitted",
                "session_mode": "gateway_http_oauth",
                "listener_kind": "http_gateway_h3",
                "auth_method": "oauth",
                "protocol": "h3",
                "admission_id": adm_id,
                "hostname": format!("{adm_id}.relay.tktk.link"),
                "service": svc,
                "membership_id": sg_id,
                "owner_principal_id": owner,
                "expires_at": 1_765_000_300u64,
                "subject_kind": "oauth_user",
                "subject_id": "user-1",
                "peer_spki": spki,
                "caller": {"principal_id": null, "acting_service_id": null},
                "auth_context": {
                    "service": svc,
                    "membership_id": sg_id,
                    "auth_method": "oauth",
                    "subject_kind": "oauth_user",
                    "subject_id": "user-1",
                    "transport_peer": {
                        "role": "gateway",
                        "spki_sha256": spki,
                        "principal_id": null,
                        "acting_service_id": null
                    },
                    "oauth": {
                        "active": true,
                        "iss": "https://auth.example",
                        "sub": "user-1",
                        "client_id": "c1",
                        "scope": "http",
                        "aud": "https://svc.example",
                        "resource": "https://svc.example",
                        "token_type": "Bearer",
                        "exp": 1_765_000_900u64
                    }
                },
                "identity": tlv_b64,
                "client_endpoint": null,
                "discovery_secret": secret_hex
            }],
            "next_cursor": 13
        });
        assert_rejected_notice(&bad_gw_json);
    }

    /// A known notice type that fails validation is handed over as `Unknown` with the
    /// reason, never as its typed variant, and never fails the batch.
    fn assert_rejected_notice(body: &serde_json::Value) {
        let batch = parse_notices_response(body.to_string().as_bytes()).unwrap();
        assert!(batch.discovery_observations.is_empty());
        assert!(matches!(
            &batch.notices[..],
            [AdmissionNotice::Unknown(n)] if n.error.is_some()
        ));
    }

    #[test]
    fn http_membership_context_round_trips_without_using_extra() {
        let mut raw = serde_json::json!({
            "service": "s", "membership_id": "grant", "auth_method": "oauth",
            "subject_kind": "oauth_user", "subject_id": "u",
            "http_membership_id": "hm", "path_prefix": "/reports"
        });
        let ctx: AuthContext = serde_json::from_value(raw.clone()).unwrap();
        assert_eq!(ctx.http_membership_id.as_deref(), Some("hm"));
        assert_eq!(ctx.path_prefix.as_deref(), Some("/reports"));
        assert!(ctx.extra.is_empty());
        let encoded = serde_json::to_value(ctx).unwrap();
        assert_eq!(encoded["http_membership_id"], "hm");
        assert_eq!(encoded["path_prefix"], "/reports");
        raw["http_membership_id"] = serde_json::Value::Null;
        raw["path_prefix"] = serde_json::Value::Null;
        let legacy: AuthContext = serde_json::from_value(raw).unwrap();
        assert!(legacy.http_membership_id.is_none() && legacy.path_prefix.is_none());
    }

    #[test]
    fn auth_context_carries_the_user_and_keeps_facts_this_sdk_does_not_know() {
        let ctx: AuthContext = serde_json::from_value(serde_json::json!({
            "service": "11111111-1111-4111-8111-111111111111",
            "membership_id": "grant-1",
            "auth_method": "mtls",
            "subject_kind": "principal",
            "subject_id": "p1",
            "user_id": "u1",
            "principal_id": "p1",
            "principal_key": "ab",
            "device_attestation": {"kind": "app_attest"},
            "transport_peer": null,
            "oauth": null
        }))
        .unwrap();
        assert_eq!(ctx.user_id.as_deref(), Some("u1"));
        assert_eq!(ctx.principal_id.as_deref(), Some("p1"));
        assert_eq!(ctx.principal_key.as_deref(), Some("ab"));
        assert_eq!(
            ctx.extra.get("device_attestation"),
            Some(&serde_json::json!({"kind": "app_attest"}))
        );
        assert_eq!(ctx.extra.len(), 1);

        // A principal with no owner: the broker sends null, and an older broker omits the key.
        for explicit_null in [true, false] {
            let mut raw = serde_json::json!({
                "service": "s", "membership_id": "g", "auth_method": "mtls",
                "subject_kind": "principal", "subject_id": "p1"
            });
            if explicit_null {
                raw["user_id"] = serde_json::Value::Null;
            }
            let ctx: AuthContext = serde_json::from_value(raw).unwrap();
            assert_eq!(ctx.user_id, None);
            assert_eq!(ctx.http_membership_id, None);
            assert_eq!(ctx.path_prefix, None);
            assert!(ctx.extra.is_empty());
        }
    }

    #[test]
    fn unknown_notice_types_and_fields_pass_through() {
        let body = serde_json::json!({
            "next_cursor": 3,
            "notices": [
                {"type": "service_renamed", "seq": 7, "service": "not-even-a-uuid", "name": "x"},
                {
                    "type": "invite_redeemed",
                    "seq": 8,
                    "service": "11111111-1111-4111-8111-111111111111",
                    "invite": {
                        "id": "inv", "scope": "user", "redeemer_user_id": "u", "grantee_id": "u",
                        "services": [{
                            "service": "11111111-1111-4111-8111-111111111111",
                            "membership_id": "g"
                        }]
                    },
                    "label": "new field"
                },
                {"seq": 9}
            ]
        });
        let batch = parse_notices_response(body.to_string().as_bytes()).unwrap();
        // The cursor passes every item, including the ones this SDK cannot type.
        match &batch.notices[..] {
            [
                AdmissionNotice::Unknown(new_type),
                AdmissionNotice::InviteRedeemed(known),
                AdmissionNotice::Unknown(untyped),
            ] => {
                assert_eq!(
                    (new_type.seq, new_type.kind.as_str()),
                    (7, "service_renamed")
                );
                assert_eq!(new_type.error, None);
                assert_eq!(new_type.body.get("name"), Some(&serde_json::json!("x")));
                assert_eq!(known.invite.id, "inv");
                assert_eq!(
                    known.extra.get("label"),
                    Some(&serde_json::json!("new field"))
                );
                assert!(!known.extra.contains_key("invite"));
                assert_eq!((untyped.seq, untyped.kind.as_str()), (9, ""));
                assert!(!format!("{untyped:?}").contains("body"));
            }
            other => assert!(other.is_empty(), "unexpected notices: {other:?}"),
        }
    }
}
