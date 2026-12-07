//! WebTransport over HTTP/2 (draft-ietf-webtrans-http2-16).
use crate::carrier::{CarrierIo, ConnectConfig, MAX_PACKET};
use crate::{Error, Result};
use bytes::{Buf, Bytes, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::timeout;

const STREAM: u64 = 0x190b4d3c;
const MAX_DATA: u64 = 0x190b4d3d;
const MAX_STREAM_DATA: u64 = 0x190b4d3e;
const MAX_STREAMS_BIDI: u64 = 0x190b4d3f;
const WINDOW: u64 = 131_072;
const MAX_CAPSULE: usize = 131_072;

fn proto(e: impl std::fmt::Display) -> Error {
    Error::Protocol(format!("WebTransport/H2: {e}"))
}
fn tls(e: impl std::fmt::Display) -> Error {
    Error::Tls(e.to_string())
}

pub(crate) fn connect(config: &ConnectConfig, io: &mut CarrierIo) -> Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let (tx, rx, settings) = timeout(config.timeout, open(config))
                .await
                .map_err(|_| Error::Timeout("WebTransport/H2 CONNECT"))??;
            pump(tx, rx, settings, io).await
        })
}

#[derive(Debug, Default, Clone, Copy)]
struct Settings {
    connect: bool,
    enabled: bool,
    data: u64,
    stream: u64,
    count: u64,
}

// h2 handles the entire state machine, but discards unrecognized extension
// SETTINGS. Observe the server's preface as it passes into the library. No
// HTTP DATA/HPACK payload is duplicated or decoded here.
struct Preface<T> {
    io: T,
    head: Vec<u8>,
    settings: Option<oneshot::Sender<Result<Settings>>>,
}
impl<T: AsyncRead + Unpin> AsyncRead for Preface<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = b.filled().len();
        let polled = Pin::new(&mut self.io).poll_read(cx, b);
        if polled.is_ready() && self.settings.is_some() {
            let mut extra = b.filled().get(before..).unwrap_or_default();
            let needed = 9usize.saturating_sub(self.head.len()).min(extra.len());
            let (prefix, rest) = extra.split_at(needed);
            self.head.extend_from_slice(prefix);
            extra = rest;
            if let [a, b, c, kind, flags, 0, 0, 0, 0, ..] = self.head.as_slice() {
                let len = (usize::from(*a) << 16) | (usize::from(*b) << 8) | usize::from(*c);
                let result = if *kind != 4 || *flags & 1 != 0 || len > 16_384 || len % 6 != 0 {
                    Some(Err(proto("invalid server SETTINGS preface")))
                } else {
                    let need = (9 + len - self.head.len()).min(extra.len());
                    self.head.extend_from_slice(extra.split_at(need).0);
                    if self.head.len() == 9 + len {
                        Some(parse_settings(self.head.get(9..).unwrap_or_default()))
                    } else {
                        None
                    }
                };
                if let Some(result) = result {
                    if let Some(tx) = self.settings.take() {
                        let _ = tx.send(result);
                    }
                    self.head.clear();
                }
            } else if self.head.len() >= 9 {
                if let Some(tx) = self.settings.take() {
                    let _ = tx.send(Err(proto("invalid server connection preface")));
                }
            }
        }
        polled
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Preface<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
fn parse_settings(raw: &[u8]) -> Result<Settings> {
    let mut s = Settings::default();
    for item in raw.chunks_exact(6) {
        if let [a, b, c, d, e, f] = item {
            let n = u32::from_be_bytes([*c, *d, *e, *f]);
            match u16::from_be_bytes([*a, *b]) {
                8 if n <= 1 => s.connect = n == 1,
                0x2b67 if n <= 1 => s.enabled = n == 1,
                8 | 0x2b67 => return Err(proto("invalid CONNECT setting")),
                0x2b61 => s.data = n.into(),
                0x2b65 => s.count = n.into(),
                0x2b66 => s.stream = n.into(),
                _ => {}
            }
        }
    }
    if s.connect && s.enabled {
        Ok(s)
    } else {
        Err(proto("server did not advertise WebTransport/H2"))
    }
}

async fn open(config: &ConnectConfig) -> Result<(h2::SendStream<Bytes>, h2::RecvStream, Settings)> {
    let tcp = TcpStream::connect(config.addr).await?;
    tcp.set_nodelay(true)?;
    let stream = tokio_boring::connect(
        config.tls_connector(b"\x02h2")?.configure().map_err(tls)?,
        &config.server_name,
        tcp,
    )
    .await
    .map_err(tls)?;
    if stream.ssl().selected_alpn_protocol() != Some(b"h2") {
        return Err(proto("missing TLS ALPN h2"));
    }
    let (tx, rx) = oneshot::channel();
    let wire = Preface {
        io: stream,
        head: Vec::new(),
        settings: Some(tx),
    };
    let (requests, driver) = h2::client::Builder::new()
        .max_header_list_size(16_384)
        .max_send_buffer_size(16_384)
        .handshake(wire)
        .await
        .map_err(proto)?;
    tokio::spawn(driver);
    let mut settings = rx.await.map_err(proto)??;
    let mut requests = requests.ready().await.map_err(proto)?;
    let authority = if config.addr.port() == 443 {
        config.server_name.clone()
    } else {
        format!("{}:{}", config.server_name, config.addr.port())
    };
    let req = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method(http::Method::CONNECT)
        .uri(format!("https://{authority}/connect"))
        .extension(h2::ext::Protocol::from_static("webtransport"))
        .header("webtransport-init", format!("bl={WINDOW}"))
        .body(())
        .map_err(proto)?;
    let (resp, send) = requests.send_request(req, false).map_err(proto)?;
    let resp = resp.await.map_err(proto)?;
    if !resp.status().is_success() {
        return Err(Error::BrokerRejected {
            status: resp.status().as_u16(),
            code: None,
            message: None,
        });
    }
    if let Some(init) = resp.headers().get("webtransport-init") {
        let params: sfv::Dictionary = sfv::Parser::new(init.as_bytes()).parse().map_err(proto)?;
        for (key, value) in params {
            if matches!(key.as_str(), "br" | "bl" | "u") {
                let sfv::ListEntry::Item(item) = value else {
                    return Err(proto("non-integer WebTransport-Init stream credit"));
                };
                let n = item
                    .bare_item
                    .as_integer()
                    .ok_or_else(|| proto("non-integer WebTransport-Init stream credit"))?;
                let n = u64::try_from(n).map_err(proto)?;
                if key.as_str() == "br" {
                    settings.stream = n;
                }
            }
        }
    }
    Ok((send, resp.into_body(), settings))
}

fn vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let n = 1usize << (first >> 6);
    let mut value = u64::from(first & 63);
    for b in bytes.get(1..n)? {
        value = (value << 8) | u64::from(*b);
    }
    Some((value, n))
}
fn var(out: &mut Vec<u8>, n: u64) {
    if n < 64 {
        out.push(n as u8);
    } else if n < 16_384 {
        out.extend_from_slice(&(0x4000 | n as u16).to_be_bytes());
    } else if n < 1 << 30 {
        out.extend_from_slice(&(0x8000_0000 | n as u32).to_be_bytes());
    } else {
        out.extend_from_slice(&(0xc000_0000_0000_0000 | n).to_be_bytes());
    }
}
fn capsule(out: &mut Vec<u8>, t: u64, p: &[u8]) {
    var(out, t);
    var(out, p.len() as u64);
    out.extend_from_slice(p);
}
fn maximum(out: &mut Vec<u8>, t: u64, n: u64) {
    let mut p = Vec::with_capacity(9);
    if t == MAX_STREAM_DATA {
        p.push(0);
    }
    var(&mut p, n);
    capsule(out, t, &p);
}
fn one(bytes: &[u8]) -> Result<u64> {
    match vint(bytes) {
        Some((n, len)) if len == bytes.len() => Ok(n),
        _ => Err(proto("invalid capsule integer")),
    }
}
struct Session {
    credits: Settings,
    sent: u64,
    finishing_packet: bool,
    received: u64,
    limit: u64,
    open: bool,
    input: BytesMut,
    control: BytesMut,
    held: Bytes,
    output: Bytes,
}
impl Session {
    fn ingest(&mut self, bytes: &[u8], io: &mut CarrierIo) -> Result<()> {
        self.input.extend_from_slice(bytes);
        while let Some((kind, k)) = vint(&self.input) {
            let remainder = self.input.get(k..).unwrap_or_default();
            let Some((len, l)) = vint(remainder) else {
                break;
            };
            let len = usize::try_from(len).map_err(proto)?;
            if len > MAX_CAPSULE {
                return Err(proto("capsule exceeds session limit"));
            }
            let prefix = k + l;
            if self.input.len() < prefix + len {
                break;
            }
            self.input.advance(prefix);
            let body = self.input.split_to(len);
            match kind {
                0 if !body.is_empty() && body.len() <= MAX_PACKET => {
                    io.receive_peer(body.to_vec())?
                }
                // Peer datagrams can exceed our UDP MTU after relay or path
                // changes. Discard that datagram and keep the control stream.
                0 => {}
                STREAM => {
                    let (id, n) = vint(&body).ok_or_else(|| proto("missing stream id"))?;
                    if !self.open || id != 0 {
                        return Err(proto("unexpected WebTransport stream"));
                    }
                    let stream = body.get(n..).unwrap_or_default();
                    self.received += stream.len() as u64;
                    if self.received > self.limit {
                        return Err(proto("WebTransport receive credit exceeded"));
                    }
                    self.control.extend_from_slice(stream);
                    while let Some([a, b, ..]) = self.control.get(..2) {
                        let len = usize::from(u16::from_be_bytes([*a, *b]));
                        if len == 0 || len > MAX_PACKET {
                            return Err(proto("invalid control packet length"));
                        }
                        if self.control.len() < 2 + len {
                            break;
                        }
                        self.control.advance(2);
                        io.receive_control(self.control.split_to(len).to_vec())?;
                    }
                }
                MAX_DATA => self.credits.data = self.credits.data.max(one(&body)?),
                MAX_STREAMS_BIDI => self.credits.count = self.credits.count.max(one(&body)?),
                MAX_STREAM_DATA => {
                    let (id, n) = vint(&body).ok_or_else(|| proto("missing stream id"))?;
                    if id != 0 || !self.open {
                        return Err(proto("unexpected stream credit"));
                    }
                    self.credits.stream = self
                        .credits
                        .stream
                        .max(one(body.get(n..).unwrap_or_default())?);
                }
                0x190b4d39..=0x190b4d3b | 0x2843 => {
                    return Err(Error::Closed("WebTransport session closed by peer".into()));
                }
                _ => {}
            }
        }
        Ok(())
    }
    fn prepare(&mut self, io: &mut CarrierIo) {
        if !self.output.is_empty() {
            return;
        }
        let mut out = Vec::new();
        if !self.open && self.credits.count > 0 {
            capsule(&mut out, STREAM, &[0]);
            self.open = true;
            io.connected();
        }
        if self.open && self.limit - self.received <= WINDOW / 2 {
            self.limit = self.received + WINDOW;
            maximum(&mut out, MAX_DATA, self.limit);
            maximum(&mut out, MAX_STREAM_DATA, self.limit);
        }
        if self.open && self.held.is_empty() {
            if let Some(pkt) = io.next_control() {
                let mut framed = Vec::with_capacity(pkt.len() + 2);
                framed.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                framed.extend_from_slice(&pkt);
                self.held = framed.into();
            }
        }
        let available = self
            .credits
            .data
            .min(self.credits.stream)
            .saturating_sub(self.sent);
        if available > 0 && !self.held.is_empty() {
            let n = (available.min(self.held.len() as u64)) as usize;
            let mut p = Vec::with_capacity(n + 1);
            p.push(0);
            p.extend_from_slice(&self.held.split_to(n));
            capsule(&mut out, STREAM, &p);
            self.sent += n as u64;
            self.finishing_packet = self.held.is_empty();
        } else if self.open {
            if let Some(pkt) = io.next_peer() {
                capsule(&mut out, 0, &pkt);
                self.finishing_packet = true;
            }
        }
        self.output = out.into();
    }
}
async fn pump(
    mut tx: h2::SendStream<Bytes>,
    mut rx: h2::RecvStream,
    settings: Settings,
    io: &mut CarrierIo,
) -> Result<()> {
    let mut first = Vec::new();
    maximum(&mut first, MAX_DATA, WINDOW);
    let mut s = Session {
        credits: settings,
        sent: 0,
        finishing_packet: false,
        received: 0,
        limit: WINDOW,
        open: false,
        input: BytesMut::new(),
        control: BytesMut::new(),
        held: Bytes::new(),
        output: first.into(),
    };
    loop {
        if io.is_closed() {
            let _ = tx.send_data(Bytes::new(), true);
            return Ok(());
        }
        for _ in 0..32 {
            s.prepare(io);
            if s.output.is_empty() {
                break;
            }
            tx.reserve_capacity(s.output.len());
            let n = tx.capacity().min(s.output.len());
            if n == 0 {
                break;
            }
            tx.send_data(s.output.split_to(n), false).map_err(proto)?;
            if s.output.is_empty() && std::mem::take(&mut s.finishing_packet) {
                io.sent_packet();
            }
        }
        tokio::select! {
            read=rx.data()=> {
                let b=read.ok_or_else(||Error::Closed("WebTransport/H2 stream ended".into()))?.map_err(proto)?;
                s.ingest(&b,io)?;
                rx.flow_control().release_capacity(b.len()).map_err(proto)?;
            },
            grant=std::future::poll_fn(|cx|tx.poll_capacity(cx)), if !s.output.is_empty() && tx.capacity()==0 =>{
                grant.ok_or_else(||Error::Closed("WebTransport/H2 send stream closed".into()))?.map_err(proto)?;
            },
            _=tokio::time::sleep(Duration::from_millis(3))=>{}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handles_both_settings_and_short_capsule_prefixes() -> Result<()> {
        assert!(parse_settings(&[0, 8, 0, 0, 0, 1]).is_err());
        assert!(parse_settings(&[0, 8, 0, 0, 0, 1, 0x2b, 0x67, 0, 0, 0, 1])?.enabled);
        for n in [0, 63, 64, 16383, 16384, STREAM, 1 << 30, (1 << 62) - 1] {
            let mut b = Vec::new();
            var(&mut b, n);
            assert_eq!(vint(&b), Some((n, b.len())));
            assert_eq!(vint(b.get(..b.len() - 1).unwrap_or_default()), None);
        }
        Ok(())
    }
}
