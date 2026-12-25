//! Carrier-independent codecs and bounded packet scheduling shared by the
//! socket driver and the browser driver.
use crate::{
    error::{Error, Result},
    tls::random_bytes,
    wire::SuppliedCid,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::{HashMap, VecDeque};

pub(crate) const MAX_CONTROL_BODY: usize = 128 * 1024;

pub(crate) const LOCAL_CID_LEN: usize = 16;

/// Splits one server-sent event into its `event` name and joined `data`. `id:` lines repeat
/// the notice's own seq and `:` lines are keepalive comments; both are skipped.
pub(crate) fn parse_sse_event(event: &[u8]) -> (String, String) {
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
pub(crate) fn find_event_end(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\n\n").map(|i| i + 2)
}

/// Appends bytes read from the control stream and moves every event they complete into
/// `events`, so `body` only ever holds one unfinished event. A burst of small events can
/// be far larger than the event size limit; only a single event may not be.
pub(crate) fn buffer_control_events(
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

pub(crate) fn control_scid() -> Result<[u8; LOCAL_CID_LEN]> {
    let mut cid = random_bytes::<LOCAL_CID_LEN>()?;
    if let Some(first) = cid.first_mut() {
        *first &= 0x7f;
    }
    Ok(cid)
}

pub(crate) fn device_cid(device: Option<u32>) -> Result<SuppliedCid> {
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
pub(crate) fn bootstrap_scid(caller: Option<u32>, origin: u32) -> Result<Vec<u8>> {
    let caller = caller.ok_or_else(|| Error::Protocol("missing device registration".into()))?;
    let mut cid = Vec::with_capacity(17);
    cid.push(0xe1);
    cid.extend_from_slice(&caller.to_be_bytes());
    cid.extend_from_slice(&origin.to_be_bytes());
    cid.extend_from_slice(&random_bytes::<8>()?);
    Ok(cid)
}

pub(crate) const MAX_PACKET: usize = 1500;
pub(crate) const CONTROL_CAP: usize = 128;
pub(crate) const PEER_CAP: usize = 256;
pub(crate) const PER_FLOW_CAP: usize = 16;
#[derive(Default)]
pub(crate) struct Outgoing {
    pub(crate) control: VecDeque<Vec<u8>>,
    peers: HashMap<u64, VecDeque<Vec<u8>>>,
    ready: VecDeque<u64>,
    pub(crate) peer_count: usize,
}
impl Outgoing {
    #[allow(dead_code)]
    pub(crate) fn flow_len(&self, flow: u64) -> usize {
        self.peers.get(&flow).map_or(0, VecDeque::len)
    }
    #[allow(dead_code)]
    pub(crate) fn has_capacity(&self, flow: u64) -> bool {
        self.peer_count < PEER_CAP && self.flow_len(flow) < PER_FLOW_CAP
    }
    pub(crate) fn push_peer(&mut self, flow: u64, bytes: &[u8]) -> bool {
        if self.peer_count == PEER_CAP {
            return false;
        }
        let queue = self.peers.entry(flow).or_default();
        if queue.len() == PER_FLOW_CAP {
            return false;
        }
        if queue.is_empty() {
            self.ready.push_back(flow)
        }
        queue.push_back(bytes.to_vec());
        self.peer_count += 1;
        true
    }
    pub(crate) fn pop_peer(&mut self) -> Option<Vec<u8>> {
        if !self.control.is_empty() {
            return None;
        }
        let flow = self.ready.pop_front()?;
        let q = self.peers.get_mut(&flow)?;
        let p = q.pop_front()?;
        self.peer_count -= 1;
        if q.is_empty() {
            self.peers.remove(&flow);
        } else {
            self.ready.push_back(flow);
        }
        Some(p)
    }
}
pub(crate) fn validate_size(len: usize) -> Result<()> {
    if (1..=MAX_PACKET).contains(&len) {
        Ok(())
    } else {
        Err(Error::Protocol(format!(
            "invalid carrier datagram length {len}"
        )))
    }
}

pub(crate) fn websocket_control(packet: &[u8]) -> Vec<u8> {
    STANDARD.encode(packet).into_bytes()
}

pub(crate) fn decode_websocket_control(text: &[u8]) -> Result<Vec<u8>> {
    let packet = STANDARD
        .decode(text)
        .map_err(|_| Error::Protocol("invalid base64 control datagram".into()))?;
    validate_size(packet.len())?;
    Ok(packet)
}

pub(crate) fn append_control_record(out: &mut Vec<u8>, packet: &[u8]) -> Result<()> {
    validate_size(packet.len())?;
    out.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    out.extend_from_slice(packet);
    Ok(())
}

pub(crate) fn read_control_records(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    mut receive: impl FnMut(Vec<u8>) -> Result<()>,
) -> Result<()> {
    buf.extend_from_slice(chunk);
    let mut consumed = 0;
    while let Some([hi, lo, rest @ ..]) = buf.get(consumed..) {
        let size = u16::from_be_bytes([*hi, *lo]) as usize;
        validate_size(size)?;
        let Some(packet) = rest.get(..size) else {
            break;
        };
        receive(packet.to_vec())?;
        consumed += 2 + size;
    }
    buf.drain(..consumed);
    Ok(())
}

/// Active transport to the devices broker. `Http3` uses native UDP.
#[derive(serde::Serialize, Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum ControlTransport {
    #[default]
    Http3,
    WebTransportH3,
    WebTransportH2,
    WebSocket,
}

/// Native Auto tries UDP, WebTransport/H3, WebTransport/H2 and then WSS.
/// Browser Auto tries WebTransport/H3 and then WSS. Other variants pin the transport.
#[derive(serde::Serialize, Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum TransportPreference {
    #[default]
    Auto,
    Http3Only,
    WebTransportH3Only,
    WebTransportH2Only,
    WebSocketOnly,
}

#[allow(dead_code)]
pub(crate) const CARRIERS: [ControlTransport; 3] = [
    ControlTransport::WebTransportH3,
    ControlTransport::WebTransportH2,
    ControlTransport::WebSocket,
];

impl Outgoing {
    #[allow(dead_code)]
    pub(crate) fn front_peer(&self) -> Option<&[u8]> {
        self.peers
            .get(self.ready.front()?)?
            .front()
            .map(Vec::as_slice)
    }
    #[allow(dead_code)]
    pub(crate) fn discard_flow(&mut self, flow: u64) {
        if let Some(q) = self.peers.remove(&flow) {
            self.ready.retain(|id| *id != flow);
            self.peer_count -= q.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_records_accept_every_split_and_reject_bad_lengths() -> Result<()> {
        let mut wire = Vec::new();
        append_control_record(&mut wire, b"abc")?;
        append_control_record(&mut wire, b"defgh")?;
        for at in 0..=wire.len() {
            let mut input = Vec::new();
            let mut packets = Vec::new();
            let (left, right) = wire.split_at(at);
            for chunk in [left, right] {
                read_control_records(&mut input, chunk, |packet| {
                    packets.push(packet);
                    Ok(())
                })?;
            }
            assert!(input.is_empty());
            assert_eq!(packets, [b"abc".to_vec(), b"defgh".to_vec()]);
        }
        for len in [0u16, MAX_PACKET as u16 + 1, u16::MAX] {
            assert!(read_control_records(&mut Vec::new(), &len.to_be_bytes(), |_| Ok(())).is_err());
        }
        Ok(())
    }

    #[test]
    fn blocked_peer_can_be_discarded_without_disturbing_other_queues() {
        let mut queue = Outgoing::default();
        for _ in 0..PER_FLOW_CAP {
            assert!(queue.push_peer(1, b"one"));
        }
        assert!(!queue.has_capacity(1));
        assert!(queue.push_peer(2, b"two"));
        assert_eq!(queue.front_peer(), Some(b"one".as_slice()));
        queue.discard_flow(1);
        assert_eq!(queue.peer_count, 1);
        assert_eq!(queue.flow_len(1), 0);
        assert_eq!(queue.front_peer(), Some(b"two".as_slice()));
        assert_eq!(queue.pop_peer(), Some(b"two".to_vec()));
        assert_eq!(queue.peer_count, 0);
        assert!(queue.front_peer().is_none());
    }
}
