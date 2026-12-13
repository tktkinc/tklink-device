//! Native membership introductions and WebTransport over HTTP/3.

use crate::carrier::{CarrierIo, ConnectConfig};
use crate::error::classify_quic_close;
use crate::tls::{build_client_quic_config, random_bytes};
use crate::udp::UdpLane;
use crate::{Error, Result};
use quiche::h3::NameValue;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const ENABLE_WT: u64 = 0x2b603742;
const WT_SESSIONS: u64 = 0xc671706a;
const CONTROL_STREAM: u64 = 4;
const MAX_PACKET: usize = 65_535;
const BATCH: usize = 64;

struct Session {
    h3: quiche::h3::Connection,
    requested: bool,
    accepted: bool,
    established: bool,
    control_out: Vec<u8>,
    sent: usize,
    control_in: Vec<u8>,
}

fn h3_error(e: quiche::h3::Error) -> Error {
    Error::Http3(format!("WebTransport: {e}"))
}

pub(crate) fn connect(config: &ConnectConfig, io: &mut CarrierIo, native: bool) -> Result<()> {
    let mut config_quic = build_client_quic_config(
        &config.trust,
        config.membership.is_none().then_some(&config.identity),
        &[b"h3"],
        120_000,
        4,
        8,
        8,
    )?;
    if !native {
        config_quic.enable_dgram(true, BATCH, BATCH);
    }
    config_quic.set_max_send_udp_payload_size(1350);
    let mut scid = random_bytes::<16>()?;
    // Short headers have no CID length. Keep the H3 CID distinct from the
    // 0xe0 / 0xe1 device routes sharing this native UDP socket.
    if let Some(first) = scid.first_mut() {
        *first &= 0x7f;
    }
    let mut keepalive = Instant::now() + Duration::from_secs(10);
    let socket = UdpLane::open(config.identity.spki_sha256()?, config.addr, None, false)?;
    socket.register(&scid);
    let local = socket.local_addr()?;
    if native {
        io.set_native_addr(local);
    }
    let mut quic = quiche::connect(
        Some(&config.server_name),
        &quiche::ConnectionId::from_ref(&scid),
        local,
        config.addr,
        &mut config_quic,
    )
    .map_err(|e| Error::Quic(e.to_string()))?;
    let deadline = Instant::now() + config.timeout;
    let mut session: Option<Session> = None;
    let mut wire = vec![0u8; MAX_PACKET];
    let mut held_udp: Option<Vec<u8>> = None;
    let mut held_peer = None;
    loop {
        if io.is_closed() {
            let _ = quic.close(true, 0x100, b"");
            if let Ok((size, _)) = quic.send(&mut wire) {
                socket.send_to(prefix(&wire, size)?, config.addr)?;
            }
            return Ok(());
        }
        if quic.is_closed() || quic.is_draining() {
            return Err(classify_quic_close("HTTP/3 broker", &quic));
        }
        if !session.as_ref().is_some_and(|s| s.established) && Instant::now() >= deadline {
            return Err(Error::Timeout("HTTP/3 negotiation"));
        }
        for _ in 0..BATCH {
            match socket.recv_from(&mut wire) {
                Ok((_, from)) if from != config.addr => continue,
                Ok((size, _)) => {
                    if native && session.as_ref().is_some_and(|s| s.established) {
                        let packet = prefix(&wire, size)?;
                        let offset = if packet.first().is_some_and(|b| b & 0x80 != 0) {
                            6
                        } else {
                            1
                        };
                        if matches!(packet.get(offset), Some(0xe0 | 0xe1)) {
                            if size <= crate::carrier::MAX_PACKET {
                                io.receive_peer(packet.to_vec())?;
                            }
                            continue;
                        }
                    }
                    let meta = quiche::RecvInfo {
                        from: config.addr,
                        to: local,
                    };
                    match quic.recv(wire.get_mut(..size).ok_or_else(invalid_length)?, meta) {
                        Ok(_) | Err(quiche::Error::Done) => (),
                        Err(e) => return Err(Error::Quic(e.to_string())),
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        if quic.timeout().is_some_and(|t| t.is_zero()) {
            quic.on_timeout();
        }
        if quic.is_established() && session.is_none() {
            if quic.application_proto() != b"h3" {
                return Err(Error::Http3("wrong broker ALPN".into()));
            }
            let mut cfg = quiche::h3::Config::new().map_err(h3_error)?;
            if !native {
                cfg.set_additional_settings(vec![(ENABLE_WT, 1), (WT_SESSIONS, 1)])
                    .map_err(h3_error)?;
            }
            let h3 = quiche::h3::Connection::with_transport(&mut quic, &cfg).map_err(h3_error)?;
            session = Some(Session {
                h3,
                requested: false,
                accepted: false,
                established: false,
                control_out: Vec::new(),
                sent: 0,
                control_in: Vec::new(),
            });
        }
        if let Some(session) = session.as_mut() {
            if native {
                session.drive_native(&mut quic, io, config, &socket)?;
                if Instant::now() >= keepalive {
                    let _ = quic.send_ack_eliciting();
                    keepalive = Instant::now() + Duration::from_secs(10);
                }
                for _ in 0..BATCH {
                    let Some(packet) = held_peer.take().or_else(|| io.next_peer()) else {
                        break;
                    };
                    match socket.send_to(&packet, config.addr) {
                        Ok(_) => io.sent_packet(),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            held_peer = Some(packet);
                            break;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            } else {
                session.drive(&mut quic, io, &config.server_name, config.addr)?;
            }
        }
        // Keep exactly one datagram on kernel backpressure. The socket is connected
        // to the chosen relay, so an unrelated UDP sender cannot feed this carrier.
        for _ in 0..BATCH {
            let bytes = if let Some(bytes) = held_udp.as_deref() {
                bytes
            } else {
                match quic.send(&mut wire) {
                    Ok((size, _)) => prefix(&wire, size)?,
                    Err(quiche::Error::Done) => break,
                    Err(e) => return Err(Error::Quic(e.to_string())),
                }
            };
            match socket.send_to(bytes, config.addr) {
                Ok(_) => held_udp = None,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    held_udp = Some(bytes.to_vec());
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        std::thread::sleep(
            quic.timeout()
                .unwrap_or(Duration::from_millis(2))
                .min(Duration::from_millis(2)),
        );
    }
}

impl Session {
    fn drive_native(
        &mut self,
        conn: &mut quiche::Connection,
        io: &mut CarrierIo,
        config: &ConnectConfig,
        socket: &UdpLane,
    ) -> Result<()> {
        if !self.requested {
            let mid = config.membership.as_deref().ok_or_else(invalid_length)?;
            let headers = [
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", &config.server_name),
                (":path", "/connect"),
                ("tklink-membership", mid),
            ]
            .map(|(k, v)| quiche::h3::Header::new(k.as_bytes(), v.as_bytes()));
            match self.h3.send_request(conn, &headers, true) {
                Ok(0) => self.requested = true,
                Ok(_) => return Err(Error::Protocol("unexpected introduction stream".into())),
                Err(quiche::h3::Error::StreamBlocked) => return Ok(()),
                Err(e) => return Err(h3_error(e)),
            }
        }
        loop {
            use quiche::h3::{Error as H3Error, Event};
            match self.h3.poll(conn) {
                Ok((0, Event::Headers { list, .. })) if !self.accepted => {
                    let status = list
                        .iter()
                        .find(|h| h.name() == b":status")
                        .and_then(|h| std::str::from_utf8(h.value()).ok())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    if status != 200 {
                        return Err(Error::BrokerRejected {
                            status,
                            code: None,
                            message: Some("native membership introduction".into()),
                        });
                    }
                    self.accepted = true;
                }
                Ok((0, Event::Data)) if self.accepted => {
                    let mut buf = [0; crate::carrier::MAX_PACKET];
                    loop {
                        match self.h3.recv_body(conn, 0, &mut buf) {
                            Ok(0) | Err(H3Error::Done) => break,
                            Ok(n) if self.control_in.len() + n <= buf.len() => {
                                self.control_in.extend_from_slice(prefix(&buf, n)?)
                            }
                            Ok(_) => return Err(invalid_length()),
                            Err(e) => return Err(h3_error(e)),
                        }
                    }
                }
                Ok((0, Event::Finished)) if self.accepted && !self.established => {
                    #[derive(serde::Deserialize)]
                    struct Route {
                        caller_device_service_id: u32,
                    }
                    let route: Route = serde_json::from_slice(&self.control_in)
                        .map_err(|e| Error::Protocol(e.to_string()))?;
                    socket.bind_route(route.caller_device_service_id);
                    self.established = true;
                    io.receive_control(std::mem::take(&mut self.control_in))?;
                }
                Ok((_, Event::PriorityUpdate)) => (),
                Ok(_) => {
                    return Err(Error::Protocol(
                        "unexpected native introduction event".into(),
                    ));
                }
                Err(H3Error::Done) => return Ok(()),
                Err(e) => return Err(h3_error(e)),
            }
        }
    }

    fn drive(
        &mut self,
        conn: &mut quiche::Connection,
        io: &mut CarrierIo,
        host: &str,
        addr: SocketAddr,
    ) -> Result<()> {
        if self.established {
            self.read_control(conn, io)?;
        }
        loop {
            match self.h3.poll(conn) {
                Ok((0, quiche::h3::Event::Headers { list, more_frames }))
                    if self.requested && !self.accepted =>
                {
                    let status = list
                        .iter()
                        .find(|h| h.name() == b":status")
                        .and_then(|h| std::str::from_utf8(h.value()).ok())
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    if status != 200 || !more_frames {
                        return Err(Error::BrokerRejected {
                            status,
                            code: None,
                            message: Some("WebTransport CONNECT".into()),
                        });
                    }
                    self.accepted = true;
                    // WT_STREAM marker (QUIC varint 0x41), then CONNECT stream ID (0).
                    self.control_out.extend_from_slice(&[0x40, 0x41, 0]);
                }
                Ok((_, quiche::h3::Event::PriorityUpdate)) => (),
                Ok(_) => return Err(Error::Closed("WebTransport CONNECT ended".into())),
                Err(quiche::h3::Error::Done) => break,
                Err(e) => return Err(h3_error(e)),
            }
        }
        if !self.requested {
            let Some(settings) = self.h3.peer_settings_raw() else {
                return Ok(());
            };
            if !self.h3.extended_connect_enabled_by_peer()
                || !self.h3.dgram_enabled_by_peer(conn)
                || !settings
                    .iter()
                    .any(|(key, value)| matches!(*key, ENABLE_WT | WT_SESSIONS) && *value > 0)
                || conn.dgram_max_writable_len().unwrap_or(0) < 1201
            {
                return Err(Error::Http3(
                    "WebTransport negotiation or 1200-byte datagram capacity unavailable".into(),
                ));
            }
            let authority = if addr.port() == 443 {
                host.to_owned()
            } else {
                format!("{host}:{}", addr.port())
            };
            let headers = [
                (":method", "CONNECT"),
                (":scheme", "https"),
                (":authority", &authority),
                (":path", "/connect"),
                (":protocol", "webtransport"),
                ("sec-webtransport-http3-draft02", "1"),
            ]
            .map(|(k, v)| quiche::h3::Header::new(k.as_bytes(), v.as_bytes()));
            match self.h3.send_request(conn, &headers, false) {
                Ok(0) => self.requested = true,
                Ok(_) => return Err(Error::Protocol("unexpected WebTransport session ID".into())),
                Err(quiche::h3::Error::StreamBlocked) => (),
                Err(e) => return Err(h3_error(e)),
            }
        }
        if !self.accepted {
            return Ok(());
        }
        for _ in 0..BATCH {
            if self.control_out.is_empty() {
                if !self.established {
                    self.established = true;
                    io.connected();
                }
                let Some(pkt) = io.next_control() else { break };
                let size = u16::try_from(pkt.len())
                    .map_err(|_| Error::Protocol("oversized WebTransport control record".into()))?;
                if size == 0 {
                    return Err(Error::Protocol("empty WebTransport control record".into()));
                }
                self.control_out.extend_from_slice(&size.to_be_bytes());
                self.control_out.extend_from_slice(&pkt);
            }
            match conn.stream_send(
                CONTROL_STREAM,
                self.control_out
                    .get(self.sent..)
                    .ok_or_else(invalid_length)?,
                false,
            ) {
                Ok(count) => self.sent += count,
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(Error::Quic(e.to_string())),
            }
            if self.sent != self.control_out.len() {
                break;
            }
            if self.established {
                io.sent_packet();
            }
            self.control_out.clear();
            self.sent = 0;
        }
        if !self.established {
            return Ok(());
        }
        let mut payload = [0u8; 2048];
        for _ in 0..BATCH {
            match conn.dgram_recv(&mut payload) {
                Ok(n) => {
                    let Some((qid, packet)) = quarter_stream(prefix(&payload, n)?) else {
                        continue;
                    };
                    if qid == 0 && !packet.is_empty() {
                        io.receive_peer(packet.to_vec())?;
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(Error::Quic(e.to_string())),
            }
        }
        let max_len = conn.dgram_max_writable_len().unwrap_or(0);
        if max_len < 1201 {
            return Err(Error::Http3(
                "WebTransport datagram capacity fell below 1200".into(),
            ));
        }
        for _ in 0..BATCH {
            if conn.is_dgram_send_queue_full() {
                break;
            }
            let Some(pkt) = io.next_peer() else { break };
            if pkt.len() + 1 > max_len {
                continue;
            }
            let mut msg = Vec::with_capacity(1 + pkt.len());
            msg.push(0);
            msg.extend_from_slice(&pkt);
            conn.dgram_send(&msg)
                .map_err(|e| Error::Quic(e.to_string()))?;
            io.sent_packet();
        }
        Ok(())
    }

    fn read_control(&mut self, conn: &mut quiche::Connection, io: &mut CarrierIo) -> Result<()> {
        let mut buf = [0u8; 16384];
        // Drain the WT stream before letting quiche's HTTP/3 parser see readable streams.
        while conn.stream_readable(CONTROL_STREAM) {
            match conn.stream_recv(CONTROL_STREAM, &mut buf) {
                Ok((_, true)) => {
                    return Err(Error::Closed("WebTransport control stream ended".into()));
                }
                Ok((n, false)) => self.control_in.extend_from_slice(prefix(&buf, n)?),
                Err(quiche::Error::Done) => break,
                Err(e) => return Err(Error::Quic(e.to_string())),
            }
            let mut consumed = 0;
            while let [hi, lo, rest @ ..] =
                self.control_in.get(consumed..).ok_or_else(invalid_length)?
            {
                let size = u16::from_be_bytes([*hi, *lo]) as usize;
                if size == 0 {
                    return Err(Error::Protocol("empty WebTransport control record".into()));
                }
                let Some(packet) = rest.get(..size) else {
                    break;
                };
                io.receive_control(packet.to_vec())?;
                consumed += size + 2;
            }
            self.control_in.drain(..consumed);
        }
        Ok(())
    }
}

fn quarter_stream(data: &[u8]) -> Option<(u64, &[u8])> {
    let (initial, _) = data.split_first()?;
    let size = 1usize << (initial >> 6);
    let field = data.get(..size)?;
    let mut value = u64::from(initial & 63);
    for byte in field.iter().skip(1) {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, data.get(size..)?))
}

fn invalid_length() -> Error {
    Error::Protocol("invalid WebTransport buffer position".into())
}
fn prefix(data: &[u8], size: usize) -> Result<&[u8]> {
    data.get(..size).ok_or_else(invalid_length)
}
