//! TLS-authenticated RFC 6455 packet carrier on /connect.
use crate::{
    Error, Result,
    carrier::{CarrierIo, ConnectConfig, MAX_PACKET},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use boring::{
    rand::rand_bytes,
    sha::sha1,
    ssl::{HandshakeError, MidHandshakeSslStream, SslStream},
};
use mio::net::TcpStream as MioTcpStream;
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::TcpStream as StdTcpStream,
    time::{Duration, Instant},
};
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SUBPROTOCOL: &str = "tklink.devices.v1";
const MAX_MESSAGE: usize = MAX_PACKET.div_ceil(3) * 4;
const MAX_RX_BUFFER_BYTES: usize = 16384;
fn tls_connect_mio(config: &ConnectConfig, deadline: Instant) -> Result<SslStream<MioTcpStream>> {
    let sni = &config.server_name;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(Error::Timeout("carrier TLS connect timed out"))?;
    let std_tcp = StdTcpStream::connect_timeout(&config.addr, remaining)?;
    std_tcp.set_nodelay(true)?;
    socket2::SockRef::from(&std_tcp).set_send_buffer_size(8192)?;
    std_tcp.set_nonblocking(true)?;
    let mio_tcp = MioTcpStream::from_std(std_tcp);

    let connector = config.tls_connector(b"\x08http/1.1")?;
    let mut config = connector
        .configure()
        .map_err(|e| Error::Tls(format!("TLS configure failed: {e}")))?;
    config.set_verify_hostname(true);

    let stream = match config.connect(sni, mio_tcp) {
        Ok(s) => s,
        Err(HandshakeError::Failure(mid)) => {
            return Err(Error::Tls(format!(
                "TLS handshake to {sni} failed: {}",
                mid.error()
            )));
        }
        Err(HandshakeError::SetupFailure(e)) => {
            return Err(Error::Tls(format!("TLS setup to {sni} failed: {e}")));
        }
        Err(HandshakeError::WouldBlock(mid)) => finish_mio_handshake(mid, deadline)?,
    };
    Ok(stream)
}

fn finish_mio_handshake(
    mut mid: MidHandshakeSslStream<MioTcpStream>,
    deadline: Instant,
) -> Result<SslStream<MioTcpStream>> {
    loop {
        if Instant::now() >= deadline {
            return Err(Error::Timeout("TLS handshake timed out"));
        }
        match mid.handshake() {
            Ok(s) => return Ok(s),
            Err(HandshakeError::WouldBlock(next)) => {
                mid = next;
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(HandshakeError::Failure(f)) => {
                return Err(Error::Tls(format!("TLS handshake failed: {}", f.error())));
            }
            Err(HandshakeError::SetupFailure(e)) => {
                return Err(Error::Tls(format!("TLS handshake setup failed: {e}")));
            }
        }
    }
}

fn write_all_deadline(
    stream: &mut SslStream<MioTcpStream>,
    data: &[u8],
    deadline: Instant,
) -> Result<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        if Instant::now() >= deadline {
            return Err(Error::Timeout("TLS write timed out"));
        }
        let Some(slice) = data.get(offset..) else {
            break;
        };
        match stream.write(slice) {
            Ok(0) => return Err(Error::Closed("TLS write returned 0 bytes".into())),
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

fn read_chunk_deadline(
    stream: &mut SslStream<MioTcpStream>,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize> {
    loop {
        if Instant::now() >= deadline {
            return Err(Error::Timeout("TLS read timed out"));
        }
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
}

fn read_http_head_deadline(
    stream: &mut SslStream<MioTcpStream>,
    deadline: Instant,
) -> Result<HttpResponseHead> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = read_chunk_deadline(stream, &mut tmp, deadline)?;
        if n == 0 {
            return Err(Error::Closed(
                "connection closed while reading HTTP upgrade response".into(),
            ));
        }
        if let Some(chunk) = tmp.get(..n) {
            buf.extend_from_slice(chunk);
        }
        if let Some(head) = try_parse_http_response_head(&buf)? {
            return Ok(head);
        }
    }
}
/// Generates a random base64-encoded 16-byte `Sec-WebSocket-Key`.
pub fn generate_ws_key() -> Result<String> {
    let mut raw = [0u8; 16];
    rand_bytes(&mut raw)
        .map_err(|e| Error::Tls(format!("WebSocket key generation failed: {e}")))?;
    Ok(STANDARD.encode(raw))
}

/// Computes the expected RFC 6455 `Sec-WebSocket-Accept` header value.
pub fn expected_ws_accept(ws_key: &str) -> String {
    let mut input = Vec::with_capacity(ws_key.len() + WS_GUID.len());
    input.extend_from_slice(ws_key.as_bytes());
    input.extend_from_slice(WS_GUID);
    STANDARD.encode(sha1(&input))
}
fn upgrade_request(host: &str, ws_key: &str, protocol: &str) -> Vec<u8> {
    format!(
        "GET /connect HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Protocol: {protocol}\r\n\r\n"
    )
    .into_bytes()
}

/// Parsed HTTP/1.1 response head.
#[derive(Debug, Clone)]
pub struct HttpResponseHead {
    /// Numeric HTTP status code (e.g. `101`, `403`).
    pub status: u16,
    /// Lowercased response headers.
    pub headers: HashMap<String, String>,
    /// Any coalesced trailing bytes already received after `\r\n\r\n`.
    pub trailing: Vec<u8>,
}

/// Attempts to parse an HTTP/1.1 response head from `buf`. Returns `Ok(None)` if incomplete.
pub fn try_parse_http_response_head(buf: &[u8]) -> Result<Option<HttpResponseHead>> {
    let Some(pos) = find_crlfcrlf(buf) else {
        if buf.len() > 8_192 {
            return Err(Error::Protocol(
                "HTTP upgrade response header too large".into(),
            ));
        }
        return Ok(None);
    };
    let head_bytes = buf
        .get(..pos)
        .ok_or_else(|| Error::Protocol("invalid HTTP response head slice".into()))?;
    let trailing = buf.get(pos + 4..).unwrap_or(&[]).to_vec();
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| Error::Protocol("non-UTF-8 HTTP upgrade response head".into()))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Error::Protocol("empty HTTP response status line".into()))?;
    let mut parts = status_line.split_whitespace();
    let proto = parts
        .next()
        .ok_or_else(|| Error::Protocol("missing HTTP version".into()))?;
    if !proto.starts_with("HTTP/1.") {
        return Err(Error::Protocol(format!(
            "unexpected HTTP upgrade protocol: {proto}"
        )));
    }
    let status: u16 = parts
        .next()
        .ok_or_else(|| Error::Protocol("missing HTTP status code".into()))?
        .parse()
        .map_err(|_| Error::Protocol("invalid HTTP status code".into()))?;

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok(Some(HttpResponseHead {
        status,
        headers,
        trailing,
    }))
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Validates a `101 Switching Protocols` response for RFC 6455 WebSocket upgrade.
fn validate_ws_upgrade_response(
    head: &HttpResponseHead,
    ws_key: &str,
    protocol: &str,
) -> Result<()> {
    if head.status != 101 {
        return Err(Error::Protocol(format!(
            "WebSocket upgrade rejected with HTTP {}",
            head.status
        )));
    }
    let upgrade_ok = head
        .headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let conn_ok = head.headers.get("connection").is_some_and(|v| {
        v.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
    });
    if !upgrade_ok || !conn_ok {
        return Err(Error::Protocol(
            "WebSocket 101 missing Upgrade/Connection headers".into(),
        ));
    }
    let expected = expected_ws_accept(ws_key);
    let actual = head
        .headers
        .get("sec-websocket-accept")
        .map(String::as_str)
        .unwrap_or("");
    if actual != expected {
        return Err(Error::Protocol(
            "WebSocket Sec-WebSocket-Accept mismatch".into(),
        ));
    }
    if head
        .headers
        .get("sec-websocket-protocol")
        .map(String::as_str)
        != Some(protocol)
        || head.headers.contains_key("sec-websocket-extensions")
    {
        return Err(Error::Protocol(
            "unexpected WebSocket subprotocol or extensions".into(),
        ));
    }
    Ok(())
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsEvent {
    /// Complete reassembled binary message payload.
    Binary(Vec<u8>),
    Text(Vec<u8>),
    /// Control ping payload.
    Ping(Vec<u8>),
    /// Control pong payload.
    Pong(Vec<u8>),
    /// Peer close frame payload.
    Close(Vec<u8>),
}

/// Encodes a masked client-to-server RFC 6455 frame.
pub fn encode_ws_client_frame(opcode: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let mut mask = [0u8; 4];
    rand_bytes(&mut mask).map_err(|e| Error::Tls(format!("WS mask generation failed: {e}")))?;

    let len = payload.len();
    let mut out = Vec::with_capacity(14 + len);
    out.push(0x80 | (opcode & 0x0f));
    if len < 126 {
        out.push(0x80 | (len as u8));
    } else if len < 65_536 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        let m = mask.get(i % 4).copied().unwrap_or(0);
        out.push(b ^ m);
    }
    Ok(out)
}

/// Incremental RFC 6455 server-to-client WebSocket frame decoder with full continuation reassembly.
#[derive(Debug, Default)]
pub struct WsClientDecoder {
    buf: Vec<u8>,
    fragment: Option<(u8, Vec<u8>)>,
}

impl WsClientDecoder {
    /// Create an empty decoder.
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            fragment: None,
        }
    }

    /// Feed incoming TLS bytes and return complete RFC 6455 events.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<WsEvent>> {
        if self.buf.len().saturating_add(chunk.len()) > MAX_RX_BUFFER_BYTES {
            return Err(Error::Protocol("WebSocket RX buffer exceeded limit".into()));
        }
        self.buf.extend_from_slice(chunk);
        let mut events = Vec::new();
        let mut offset = 0usize;

        while self.buf.len().saturating_sub(offset) >= 2 {
            let (Some(&b1), Some(&b2)) = (self.buf.get(offset), self.buf.get(offset + 1)) else {
                break;
            };
            let fin = (b1 & 0x80) != 0;
            let rsv = b1 & 0x70;
            let opcode = b1 & 0x0f;
            let masked = (b2 & 0x80) != 0;
            let len7 = (b2 & 0x7f) as usize;
            if rsv != 0 {
                return Err(Error::Protocol("WebSocket reserved bits set".into()));
            }
            if masked {
                return Err(Error::Protocol(
                    "masked server-to-client WebSocket frame".into(),
                ));
            }

            let (hdr_len, payload_len) = match len7 {
                0..=125 => (2usize, len7),
                126 => {
                    if self.buf.len().saturating_sub(offset) < 4 {
                        break;
                    }
                    let Some(s) = self.buf.get(offset + 2..offset + 4) else {
                        break;
                    };
                    let arr: [u8; 2] = s
                        .try_into()
                        .map_err(|_| Error::Protocol("invalid WS u16 length".into()))?;
                    (4usize, u16::from_be_bytes(arr) as usize)
                }
                127 => {
                    if self.buf.len().saturating_sub(offset) < 10 {
                        break;
                    }
                    let Some(s) = self.buf.get(offset + 2..offset + 10) else {
                        break;
                    };
                    let arr: [u8; 8] = s
                        .try_into()
                        .map_err(|_| Error::Protocol("invalid WS u64 length".into()))?;
                    let raw_len = u64::from_be_bytes(arr);
                    if (raw_len >> 63) != 0 {
                        return Err(Error::Protocol("invalid WS 64-bit length MSB".into()));
                    }
                    let len = usize::try_from(raw_len)
                        .map_err(|_| Error::Protocol("WS frame length overflow".into()))?;
                    (10usize, len)
                }
                _ => return Err(Error::Protocol("invalid WS length byte".into())),
            };

            if payload_len > MAX_MESSAGE {
                return Err(Error::Protocol("WebSocket frame too large".into()));
            }
            if self.buf.len().saturating_sub(offset) < hdr_len + payload_len {
                break;
            }
            let payload = self
                .buf
                .get(offset + hdr_len..offset + hdr_len + payload_len)
                .ok_or_else(|| Error::Protocol("truncated WebSocket payload".into()))?
                .to_vec();
            offset += hdr_len + payload_len;

            match opcode {
                0x8 => {
                    if !fin || payload.len() > 125 {
                        return Err(Error::Protocol("invalid WS close control frame".into()));
                    }
                    events.push(WsEvent::Close(payload));
                }
                0x9 => {
                    if !fin || payload.len() > 125 {
                        return Err(Error::Protocol("invalid WS ping control frame".into()));
                    }
                    events.push(WsEvent::Ping(payload));
                }
                0xA => {
                    if !fin || payload.len() > 125 {
                        return Err(Error::Protocol("invalid WS pong control frame".into()));
                    }
                    events.push(WsEvent::Pong(payload));
                }
                0x1 | 0x2 => {
                    if self.fragment.is_some() {
                        return Err(Error::Protocol(
                            "unexpected WS binary start during fragmented message".into(),
                        ));
                    }
                    if fin {
                        events.push(if opcode == 1 {
                            WsEvent::Text(payload)
                        } else {
                            WsEvent::Binary(payload)
                        });
                    } else {
                        self.fragment = Some((opcode, payload));
                    }
                }
                0x0 => {
                    let Some((opcode, mut acc)) = self.fragment.take() else {
                        return Err(Error::Protocol(
                            "unexpected WS continuation without initial frame".into(),
                        ));
                    };
                    if acc.len().saturating_add(payload.len()) > MAX_MESSAGE {
                        return Err(Error::Protocol(
                            "fragmented WS binary message exceeded limit".into(),
                        ));
                    }
                    acc.extend_from_slice(&payload);
                    if fin {
                        events.push(if opcode == 1 {
                            WsEvent::Text(acc)
                        } else {
                            WsEvent::Binary(acc)
                        });
                    } else {
                        self.fragment = Some((opcode, acc));
                    }
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "unsupported WS opcode 0x{other:x}"
                    )));
                }
            }
        }

        if offset > 0 {
            self.buf.drain(..offset);
        }
        Ok(events)
    }
}

pub(crate) fn connect(config: &ConnectConfig, io: &mut CarrierIo) -> Result<()> {
    let deadline = Instant::now() + config.timeout;
    let mut stream = tls_connect_mio(config, deadline)?;
    let key = generate_ws_key()?;
    let host = if config.addr.port() == 443 {
        config.server_name.clone()
    } else {
        format!("{}:{}", config.server_name, config.addr.port())
    };
    let protocol = if config.membership.is_some() {
        "tklink.admission.v1"
    } else {
        SUBPROTOCOL
    };
    write_all_deadline(
        &mut stream,
        &upgrade_request(&host, &key, protocol),
        deadline,
    )?;
    let head = read_http_head_deadline(&mut stream, deadline)?;
    validate_ws_upgrade_response(&head, &key, protocol)?;
    let mut decoder = WsClientDecoder::new();
    let mut events = decoder.feed(&head.trailing)?;
    let mut rx = [0u8; 4096];
    if let Some(mid) = &config.membership {
        let request = serde_json::json!({"membership_id":mid}).to_string();
        write_all_deadline(
            &mut stream,
            &encode_ws_client_frame(1, request.as_bytes())?,
            deadline,
        )?;
        while events.is_empty() {
            let n = read_chunk_deadline(&mut stream, &mut rx, deadline)?;
            events = decoder.feed(rx.get(..n).unwrap_or_default())?;
        }
        match events.remove(0) {
            WsEvent::Text(body) => io.receive_control(body)?,
            _ => return Err(Error::Protocol("membership admission rejected".into())),
        }
    }
    let mut writer = FrameWriter::default();
    let mut poll = mio::Poll::new()?;
    let mut interest = mio::Interest::READABLE;
    poll.registry()
        .register(stream.get_mut(), mio::Token(0), interest)?;
    io.register_network_poll(&poll)?;
    let mut readiness = mio::Events::with_capacity(8);
    io.connected();
    while !io.is_closed() {
        let mut progress = false;
        for event in events.drain(..) {
            match event {
                WsEvent::Text(_) if config.membership.is_some() => {
                    return Err(Error::Protocol("unexpected admission response".into()));
                }
                WsEvent::Text(text) => io.receive_control(
                    STANDARD
                        .decode(text)
                        .map_err(|_| Error::Protocol("invalid base64 control datagram".into()))?,
                )?,
                WsEvent::Binary(pkt) => io.receive_peer(pkt)?,
                WsEvent::Ping(payload) => writer.pong = Some(payload),
                WsEvent::Pong(_) => {}
                WsEvent::Close(_) => return Err(Error::Closed("WebSocket peer closed".into())),
            }
        }
        match stream.read(&mut rx) {
            Ok(0) => return Err(Error::Closed("WebSocket EOF".into())),
            Ok(n) => {
                events = decoder.feed(rx.get(..n).unwrap_or_default())?;
                progress = true;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
        progress |= writer.write_one(&mut stream, io)?;
        if !progress && events.is_empty() {
            let wanted = if writer.pending.is_some() {
                mio::Interest::READABLE | mio::Interest::WRITABLE
            } else {
                mio::Interest::READABLE
            };
            if wanted != interest {
                poll.registry()
                    .reregister(stream.get_mut(), mio::Token(0), wanted)?;
                interest = wanted
            }
            poll.poll(&mut readiness, None)?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct FrameWriter {
    pending: Option<(Vec<u8>, usize)>,
    pong: Option<Vec<u8>>,
}
impl FrameWriter {
    /// Makes at most one nonblocking TLS write. The next untouched frame is selected only
    /// after the previous datagram has been completely handed to TLS.
    fn write_one<W: Write>(&mut self, stream: &mut W, io: &mut CarrierIo) -> Result<bool> {
        let mut progress = false;
        if self.pending.is_none() {
            let msg = if let Some(p) = io.next_control() {
                Some((1, STANDARD.encode(p).into_bytes()))
            } else if let Some(p) = self.pong.take() {
                Some((10, p))
            } else {
                io.next_peer().map(|p| (2, p))
            };
            if let Some((opcode, payload)) = msg {
                self.pending = Some((encode_ws_client_frame(opcode, &payload)?, 0));
            }
        }
        // TLS requires identical retries after WANT_WRITE. Commit at most one datagram; recheck
        // the control queue before starting the next peer frame, including after backpressure.
        if let Some((frame, offset)) = self.pending.as_mut() {
            match stream.write(frame.get(*offset..).unwrap_or_default()) {
                Ok(0) => return Err(Error::Closed("WebSocket write EOF".into())),
                Ok(n) => {
                    *offset += n;
                    if *offset == frame.len() {
                        self.pending = None;
                        io.sent_packet()
                    }
                    progress = true;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(progress)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::carrier::{Carrier, CarrierLane};
    struct SlowSink {
        quota: usize,
        bytes: Vec<u8>,
    }
    impl Write for SlowSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.quota == 0 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let len = self.quota.min(buf.len());
            self.bytes.extend_from_slice(buf.get(..len).unwrap());
            self.quota -= len;
            Ok(len)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn control_precedes_unstarted_peer_frames_after_partial_write_and_backpressure() {
        let poll = mio::Poll::new().unwrap();
        let (mut carrier, mut io) = Carrier::test_io(&poll).unwrap();
        let mut writer = FrameWriter::default();
        let mut sink = SlowSink {
            quota: 3,
            bytes: Vec::new(),
        };
        for flow in 1..5 {
            carrier
                .enqueue_datagram(CarrierLane::Data, flow, &[0x75; 64])
                .unwrap();
        }
        assert!(writer.write_one(&mut sink, &mut io).unwrap());
        assert_eq!(sink.bytes.first(), Some(&0x82));
        carrier
            .enqueue_datagram(CarrierLane::Control, 0, b"critical")
            .unwrap();
        assert!(!writer.write_one(&mut sink, &mut io).unwrap());
        assert_eq!(sink.bytes.len(), 3);
        assert_eq!(carrier.stats_snapshot().data_tx_frames, 1);
        sink.quota = 1024;
        assert!(writer.write_one(&mut sink, &mut io).unwrap());
        let end = sink.bytes.len();
        assert!(writer.write_one(&mut sink, &mut io).unwrap());
        assert_eq!(sink.bytes.get(end), Some(&0x81));
        assert_eq!(carrier.stats_snapshot().data_tx_frames, 1);
    }
    #[test]
    fn fragmented_text_and_binary_preserve_messages_across_interleaved_ping() {
        let mut codec = WsClientDecoder::new();
        assert!(codec.feed(&[0x01, 2, b'Y', b'Q']).unwrap().is_empty());
        assert_eq!(
            codec
                .feed(&[0x89, 0, 0x80, 2, b'=', b'=', 0x82, 1, 0xc0])
                .unwrap(),
            vec![
                WsEvent::Ping(vec![]),
                WsEvent::Text(b"YQ==".to_vec()),
                WsEvent::Binary(vec![0xc0])
            ]
        );
    }
}
