//! Activity-gated RFC 8489 STUN Binding probing against the Tk Link broker's
//! physical UDP listener while a device is operating on the TCP/WSS fallback carrier.
//!
//! Strictly distinct from peer-to-peer `0x00 "TKD1"` admission discovery:
//! - Probes ONLY the configured broker UDP endpoint (`broker_addr`) using a
//!   20-byte RFC 8489 Binding Request with a random 96-bit transaction ID.
//! - Rate-limited per device (default at most once per 3 s) and strictly gated
//!   on successful meaningful TCP/WSS application TX or RX (zero idle tail or
//!   repeating timer; keepalives, pings, empty polls, ACKs, and probes do not count).
//! - Matches ONLY RFC 8489 Binding Success responses (`0x0101`) from the exact
//!   broker endpoint carrying a valid `XOR-MAPPED-ADDRESS` (`0x0020`) and an
//!   outstanding transaction ID (consumed once to prevent replay).

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, Instant};

use boring::rand::rand_bytes;

use crate::error::{Error, Result};

/// Fixed length of a short-form RFC 8489 STUN Binding Request (no attributes).
pub const STUN_REQUEST_LEN: usize = 20;
/// RFC 8489 Binding Request message type.
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
/// RFC 8489 Binding Success Response message type.
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;
/// RFC 8489 fixed magic cookie (`0x2112A442`).
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
/// High 16 bits of the RFC 8489 magic cookie used to XOR mapped ports.
const STUN_MAGIC_COOKIE_HIGH: u16 = 0x2112;
/// RFC 8489 `XOR-MAPPED-ADDRESS` attribute type.
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Default minimum interval between activity-gated broker STUN probes per device.
pub const DEFAULT_STUN_PROBE_MIN_INTERVAL: Duration = Duration::from_secs(3);

/// Maximum number of concurrent in-flight transaction IDs retained per device.
const MAX_OUTSTANDING_TXIDS: usize = 4;
/// Maximum lifetime of an outstanding STUN transaction ID waiting for a reply.
const MIN_TXID_TTL: Duration = Duration::from_secs(10);

/// Observed signal indicating that the broker's physical UDP listener answered a
/// valid RFC 8489 STUN Binding Request on this device's native UDP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpRecoverySignal {
    /// Reflexive UDP endpoint reported by the broker in `XOR-MAPPED-ADDRESS`.
    pub observed_endpoint: SocketAddr,
    /// Monotonic timestamp of the latest verified broker STUN reply.
    pub signaled_at: Instant,
    /// Total number of verified broker STUN replies observed on this endpoint.
    pub count: u64,
}

/// Encodes a 20-byte RFC 8489 short-form STUN Binding Request.
#[must_use]
pub fn encode_binding_request(txid: [u8; 12]) -> [u8; STUN_REQUEST_LEN] {
    let type_bytes = STUN_BINDING_REQUEST.to_be_bytes();
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    [
        type_bytes[0],
        type_bytes[1],
        0,
        0,
        cookie[0],
        cookie[1],
        cookie[2],
        cookie[3],
        txid[0],
        txid[1],
        txid[2],
        txid[3],
        txid[4],
        txid[5],
        txid[6],
        txid[7],
        txid[8],
        txid[9],
        txid[10],
        txid[11],
    ]
}

fn read_u16_be(slice: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = slice.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_be_bytes(bytes))
}

fn read_u32_be(slice: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// Decodes an RFC 8489 STUN Binding Success Response and extracts its 96-bit
/// transaction ID and `XOR-MAPPED-ADDRESS`.
///
/// Rejects malformed framing, non-success message types, wrong magic cookies,
/// trailing/truncated bytes, missing `XOR-MAPPED-ADDRESS`, unspecified IPs, and port 0.
#[must_use]
pub fn decode_binding_success(buf: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    let first = *buf.first()?;
    // RFC 8489 §5: top 2 bits of STUN messages MUST be zero.
    if (first & 0xC0) != 0 {
        return None;
    }
    let msg_type = read_u16_be(buf, 0)?;
    if msg_type != STUN_BINDING_SUCCESS {
        return None;
    }
    let msg_len = usize::from(read_u16_be(buf, 2)?);
    if msg_len % 4 != 0 || STUN_REQUEST_LEN.checked_add(msg_len) != Some(buf.len()) {
        return None;
    }
    let cookie = read_u32_be(buf, 4)?;
    if cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let txid: [u8; 12] = buf.get(8..20)?.try_into().ok()?;
    let attrs = buf.get(STUN_REQUEST_LEN..)?;
    let mut off = 0usize;
    let mut mapped: Option<SocketAddr> = None;

    while off < attrs.len() {
        let hdr_end = off.checked_add(4)?;
        let attr_type = read_u16_be(attrs, off)?;
        let attr_len = usize::from(read_u16_be(attrs, off.checked_add(2)?)?);
        let val_end = hdr_end.checked_add(attr_len)?;
        let padded_len = (attr_len.checked_add(3)?) & !3;
        let next_off = hdr_end.checked_add(padded_len)?;
        let val = attrs.get(hdr_end..val_end)?;
        if next_off > attrs.len() {
            return None;
        }
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS {
            let addr = decode_xor_mapped_address(val, &txid)?;
            mapped = Some(addr);
        }
        off = next_off;
    }

    mapped.map(|addr| (txid, addr))
}

fn decode_xor_mapped_address(val: &[u8], txid: &[u8; 12]) -> Option<SocketAddr> {
    let family = *val.get(1)?;
    let port = read_u16_be(val, 2)? ^ STUN_MAGIC_COOKIE_HIGH;
    if port == 0 {
        return None;
    }
    match family {
        0x01 => {
            if val.len() != 8 {
                return None;
            }
            let raw_ip = read_u32_be(val, 4)?;
            let ip = Ipv4Addr::from(raw_ip ^ STUN_MAGIC_COOKIE);
            if ip.is_unspecified() {
                return None;
            }
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        0x02 => {
            let raw_slice: [u8; 16] = val.get(4..20)?.try_into().ok()?;
            if val.len() != 20 {
                return None;
            }
            let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
            let mask = [
                cookie[0], cookie[1], cookie[2], cookie[3], txid[0], txid[1], txid[2], txid[3],
                txid[4], txid[5], txid[6], txid[7], txid[8], txid[9], txid[10], txid[11],
            ];
            let mut ip_bytes = [0u8; 16];
            for (dst, (raw_b, mask_b)) in ip_bytes.iter_mut().zip(raw_slice.iter().zip(mask.iter()))
            {
                *dst = *raw_b ^ *mask_b;
            }
            let ip = Ipv6Addr::from(ip_bytes);
            if ip.is_unspecified() {
                return None;
            }
            Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))
        }
        _ => None,
    }
}

/// Per-device activity-gated RFC 8489 broker STUN probe state machine.
#[derive(Debug)]
pub struct BrokerStunProber {
    min_interval: Duration,
    txid_ttl: Duration,
    last_probe_at: Option<Instant>,
    outstanding: VecDeque<([u8; 12], Instant)>,
    probes_sent: u64,
    valid_replies: u64,
    ignored_replies: u64,
    latest_signal: Option<UdpRecoverySignal>,
}

impl BrokerStunProber {
    /// Creates a new prober rate-limited to at most one probe per `min_interval`.
    #[must_use]
    pub fn new(min_interval: Duration) -> Self {
        let effective = if min_interval.is_zero() {
            Duration::from_millis(1)
        } else {
            min_interval
        };
        let txid_ttl = MIN_TXID_TTL.max(effective.saturating_mul(2));
        Self {
            min_interval: effective,
            txid_ttl,
            last_probe_at: None,
            outstanding: VecDeque::with_capacity(MAX_OUTSTANDING_TXIDS),
            probes_sent: 0,
            valid_replies: 0,
            ignored_replies: 0,
            latest_signal: None,
        }
    }

    /// Invoked only after a successful meaningful TCP/WSS application send or receive.
    ///
    /// Returns a freshly encoded 20-byte RFC 8489 Binding Request if and only if
    /// `min_interval` has elapsed since the previous probe. Never schedules a
    /// repeating or idle timer on its own.
    pub fn on_meaningful_activity(
        &mut self,
        now: Instant,
    ) -> Result<Option<[u8; STUN_REQUEST_LEN]>> {
        let mut txid = [0u8; 12];
        rand_bytes(&mut txid).map_err(|e| Error::Tls(format!("STUN txid rng failed: {e}")))?;
        Ok(self.on_meaningful_activity_with_txid(now, txid))
    }

    /// Deterministic variant of [`Self::on_meaningful_activity`] for testing.
    pub fn on_meaningful_activity_with_txid(
        &mut self,
        now: Instant,
        txid: [u8; 12],
    ) -> Option<[u8; STUN_REQUEST_LEN]> {
        self.prune_expired(now);
        if self
            .last_probe_at
            .is_some_and(|last| now.saturating_duration_since(last) < self.min_interval)
        {
            return None;
        }
        if self.outstanding.len() >= MAX_OUTSTANDING_TXIDS {
            self.outstanding.pop_front();
        }
        self.outstanding.push_back((txid, now));
        self.last_probe_at = Some(now);
        self.probes_sent = self.probes_sent.saturating_add(1);
        Some(encode_binding_request(txid))
    }

    /// Processes a UDP datagram received on the device's native UDP socket while
    /// on the TCP/WSS fallback carrier.
    ///
    /// Returns `Some(observed_endpoint)` if and only if `from == expected_broker`,
    /// the packet is a valid RFC 8489 Binding Success Response carrying
    /// `XOR-MAPPED-ADDRESS`, and its 96-bit transaction ID matches an outstanding
    /// probe (which is consumed so replays are rejected).
    pub fn on_udp_packet(
        &mut self,
        from: SocketAddr,
        expected_broker: SocketAddr,
        buf: &[u8],
        now: Instant,
    ) -> Option<SocketAddr> {
        self.prune_expired(now);
        if from != expected_broker {
            self.ignored_replies = self.ignored_replies.saturating_add(1);
            return None;
        }
        let Some((txid, mapped)) = decode_binding_success(buf) else {
            self.ignored_replies = self.ignored_replies.saturating_add(1);
            return None;
        };
        let Some(pos) = self.outstanding.iter().position(|(id, _)| *id == txid) else {
            self.ignored_replies = self.ignored_replies.saturating_add(1);
            return None;
        };
        self.outstanding.remove(pos);
        self.valid_replies = self.valid_replies.saturating_add(1);
        self.latest_signal = Some(UdpRecoverySignal {
            observed_endpoint: mapped,
            signaled_at: now,
            count: self.valid_replies,
        });
        Some(mapped)
    }

    /// Clears outstanding probes (e.g. after switching back to native UDP HTTP/3).
    pub fn clear_outstanding(&mut self) {
        self.outstanding.clear();
    }

    #[must_use]
    pub const fn probes_sent(&self) -> u64 {
        self.probes_sent
    }

    #[must_use]
    pub const fn valid_replies(&self) -> u64 {
        self.valid_replies
    }

    #[must_use]
    pub const fn ignored_replies(&self) -> u64 {
        self.ignored_replies
    }

    #[must_use]
    pub fn latest_signal(&self) -> Option<&UdpRecoverySignal> {
        self.latest_signal.as_ref()
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some((_, sent_at)) = self.outstanding.front() {
            if now.saturating_duration_since(*sent_at) >= self.txid_ttl {
                self.outstanding.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::wire::{DiscoveryPacketKind, DiscoverySecret, encode_discovery_packet};

    fn make_ipv4_success(txid: [u8; 12], ip: [u8; 4], port: u16) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        out[2..4].copy_from_slice(&12u16.to_be_bytes());
        out[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        out[8..20].copy_from_slice(&txid);
        out[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        out[22..24].copy_from_slice(&8u16.to_be_bytes());
        out[24] = 0x00;
        out[25] = 0x01;
        out[26..28].copy_from_slice(&(port ^ STUN_MAGIC_COOKIE_HIGH).to_be_bytes());
        let xip = u32::from_be_bytes(ip) ^ STUN_MAGIC_COOKIE;
        out[28..32].copy_from_slice(&xip.to_be_bytes());
        out
    }

    #[test]
    fn rfc8489_request_and_response_match_elixir_listener_wire_vector() {
        let txid = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let req = encode_binding_request(txid);
        assert_eq!(req.len(), 20);
        assert_eq!(&req[0..4], &[0x00, 0x01, 0x00, 0x00]);
        assert_eq!(&req[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&req[8..20], &txid);

        // Exact wire shape emitted by `TkLink.HTTP3.Listener` for 127.0.0.1:51820.
        // 127.0.0.1 (0x7F000001) ^ 0x2112A442 = 0x5E12A443.
        let resp = make_ipv4_success(txid, [127, 0, 0, 1], 51_820);
        assert_eq!(&resp[28..32], &0x5E12_A443u32.to_be_bytes());
        let (parsed_txid, mapped) = decode_binding_success(&resp).unwrap();
        assert_eq!(parsed_txid, txid);
        assert_eq!(mapped, "127.0.0.1:51820".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn activity_gated_rate_limit_handles_bursts_sustained_and_idle() {
        let mut prober = BrokerStunProber::new(DEFAULT_STUN_PROBE_MIN_INTERVAL);
        let t0 = Instant::now();

        // First meaningful activity triggers probe #1.
        assert!(
            prober
                .on_meaningful_activity_with_txid(t0, [0x11; 12])
                .is_some()
        );
        assert_eq!(prober.probes_sent(), 1);

        // Rapid burst within 3s triggers ZERO additional probes.
        for ms in [100, 500, 1_500, 2_999] {
            assert!(
                prober
                    .on_meaningful_activity_with_txid(t0 + Duration::from_millis(ms), [0x22; 12])
                    .is_none()
            );
        }
        assert_eq!(prober.probes_sent(), 1);

        // Sustained activity across 9.5s triggers probes at 3s, 6s, 9s (4 total).
        let mut sent_at = Vec::new();
        for step in 1..=95 {
            let ts = t0 + Duration::from_millis(step * 100);
            if prober
                .on_meaningful_activity_with_txid(ts, [step as u8; 12])
                .is_some()
            {
                sent_at.push(step * 100);
            }
        }
        assert_eq!(sent_at, vec![3_000, 6_000, 9_000]);
        assert_eq!(prober.probes_sent(), 4);

        // Idle period: without new activity calls, no timer exists and probes_sent stays 4.
        assert_eq!(prober.probes_sent(), 4);
    }

    #[test]
    fn bogus_wrong_source_replayed_and_tkd1_packets_are_ignored() {
        let broker: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let spoofed: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let mut prober = BrokerStunProber::new(DEFAULT_STUN_PROBE_MIN_INTERVAL);
        let t0 = Instant::now();
        let txid = [0xAA; 12];
        assert!(prober.on_meaningful_activity_with_txid(t0, txid).is_some());

        let valid_resp = make_ipv4_success(txid, [198, 51, 100, 7], 40_000);

        // 1. Wrong source port/IP -> ignored.
        assert_eq!(prober.on_udp_packet(spoofed, broker, &valid_resp, t0), None);
        // 2. Wrong txid -> ignored.
        let wrong_tx = make_ipv4_success([0xBB; 12], [198, 51, 100, 7], 40_000);
        assert_eq!(prober.on_udp_packet(broker, broker, &wrong_tx, t0), None);
        // 3. Wrong magic cookie -> ignored.
        let mut bad_cookie = valid_resp;
        bad_cookie[4] ^= 0xFF;
        assert_eq!(prober.on_udp_packet(broker, broker, &bad_cookie, t0), None);
        // 4. Truncated / trailing garbage -> ignored.
        assert_eq!(
            prober.on_udp_packet(broker, broker, &valid_resp[..28], t0),
            None
        );
        let mut trailing = valid_resp.to_vec();
        trailing.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(prober.on_udp_packet(broker, broker, &trailing, t0), None);
        // 5. Request echoed back instead of Success -> ignored.
        let echoed_req = encode_binding_request(txid);
        assert_eq!(prober.on_udp_packet(broker, broker, &echoed_req, t0), None);
        // 6. Unspecified IP or port 0 -> ignored.
        let zero_port = make_ipv4_success(txid, [198, 51, 100, 7], 0);
        assert_eq!(prober.on_udp_packet(broker, broker, &zero_port, t0), None);
        let zero_ip = make_ipv4_success(txid, [0, 0, 0, 0], 40_000);
        assert_eq!(prober.on_udp_packet(broker, broker, &zero_ip, t0), None);
        // 7. Peer TKD1 discovery packet -> ignored (strictly distinct!).
        let tkd1 = encode_discovery_packet(
            &DiscoverySecret::from_bytes([0x55; 32]),
            DiscoveryPacketKind::OriginPing,
            "0123456789abcdef0123456789abcdef01",
            [0x12; 12],
        )
        .unwrap();
        assert_eq!(prober.on_udp_packet(broker, broker, &tkd1, t0), None);
        assert_eq!(prober.valid_replies(), 0);
        assert_eq!(prober.ignored_replies(), 9);

        // 8. Real valid reply from broker matching outstanding txid -> accepted once!
        assert_eq!(
            prober.on_udp_packet(broker, broker, &valid_resp, t0),
            Some("198.51.100.7:40000".parse().unwrap())
        );
        assert_eq!(prober.valid_replies(), 1);
        assert_eq!(
            prober.latest_signal().map(|s| s.observed_endpoint),
            Some("198.51.100.7:40000".parse().unwrap())
        );

        // 9. Replay of the exact same valid reply -> rejected (txid already consumed)!
        assert_eq!(prober.on_udp_packet(broker, broker, &valid_resp, t0), None);
        assert_eq!(prober.valid_replies(), 1);
        assert_eq!(prober.ignored_replies(), 10);
    }
}
