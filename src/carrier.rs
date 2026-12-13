//! Device control transports and the bounded packet queues shared by their drivers.
use crate::{DeviceConfig, Error, Result, TlsIdentity, TrustRoots, stream::lock_recover};
use boring::ssl::{SslConnector, SslMethod, SslVerifyMode};
use mio::Waker;
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

/// Active transport to the devices broker. `Http3` uses native UDP.
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum ControlTransport {
    #[default]
    Http3,
    WebTransportH3,
    WebTransportH2,
    WebSocket,
}
/// `Auto` attempts native UDP, WebTransport/H3, WebTransport/H2, then WSS. Other variants pin the initial transport.
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum TransportPreference {
    #[default]
    Auto,
    Http3Only,
    WebTransportH3Only,
    WebTransportH2Only,
    WebSocketOnly,
}
pub(crate) const FALLBACKS: [ControlTransport; 3] = [
    ControlTransport::WebTransportH3,
    ControlTransport::WebTransportH2,
    ControlTransport::WebSocket,
];
impl TransportPreference {
    pub(crate) fn pinned_carrier(self) -> Option<ControlTransport> {
        match self {
            Self::Auto | Self::Http3Only => None,
            Self::WebTransportH3Only => Some(ControlTransport::WebTransportH3),
            Self::WebTransportH2Only => Some(ControlTransport::WebTransportH2),
            Self::WebSocketOnly => Some(ControlTransport::WebSocket),
        }
    }
}
/// Overrides for reaching the same authenticated devices listener through a carrier.
#[derive(Clone, Debug)]
pub struct CarrierConfig {
    /// Optional network destination of the carrier listener. The broker TLS hostname and trust roots still apply.
    pub addr: Option<SocketAddr>,
    /// Time allowed for native UDP to establish before automatic selection starts.
    pub udp_fallback_timeout: Duration,
    /// Negotiation budget per carrier.
    pub connect_timeout: Duration,
    /// Enable activity-gated STUN while a carrier is active. Defaults to enabled for `Auto`.
    pub enable_udp_recovery_probe: Option<bool>,
    pub stun_probe_min_interval: Duration,
}
impl Default for CarrierConfig {
    fn default() -> Self {
        Self {
            addr: None,
            udp_fallback_timeout: Duration::from_millis(900),
            connect_timeout: Duration::from_secs(3),
            enable_udp_recovery_probe: None,
            stun_probe_min_interval: crate::DEFAULT_STUN_PROBE_MIN_INTERVAL,
        }
    }
}
/// Per-endpoint packet counters. TX frame counts record packets handed to the carrier worker.
#[derive(Default, Clone, Debug, Eq, PartialEq)]
pub struct TransportStats {
    pub transport: ControlTransport,
    pub control_tx_frames: u64,
    pub control_rx_frames: u64,
    pub data_tx_frames: u64,
    pub data_rx_frames: u64,
    pub data_tx_dropped: u64,
    pub data_rx_dropped: u64,
    pub udp_packets_sent: u64,
    pub udp_packets_received: u64,
    pub stun_probes_sent: u64,
    pub stun_replies_valid: u64,
    pub stun_replies_ignored: u64,
    pub stun_observed_udp_endpoint: Option<SocketAddr>,
    pub native_udp_recovery_signaled: u64,
    pub native_udp_handovers_completed: u64,
}
pub(crate) struct ConnectConfig {
    pub addr: SocketAddr,
    pub server_name: String,
    pub identity: TlsIdentity,
    pub membership: Option<String>,
    pub trust: TrustRoots,
    pub timeout: Duration,
}
impl ConnectConfig {
    pub fn tls_connector(&self, alpn: &[u8]) -> Result<SslConnector> {
        let tls = |e: boring::error::ErrorStack| Error::Tls(e.to_string());
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(tls)?;
        // Start with an empty store so a private CA configuration replaces OS roots.
        builder.set_cert_store_builder(boring::x509::store::X509StoreBuilder::new().map_err(tls)?);
        self.trust.apply_to(&mut builder)?;
        if self.membership.is_none() {
            self.identity.apply_to(&mut builder)?;
        }
        builder.set_verify(SslVerifyMode::PEER);
        builder.set_alpn_protos(alpn).map_err(tls)?;
        Ok(builder.build())
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarrierLane {
    Control,
    Data,
}
pub(crate) const MAX_PACKET: usize = 1500;
const CONTROL_CAP: usize = 128;
const PEER_CAP: usize = 256;
const PER_FLOW_CAP: usize = 16;
#[derive(Default)]
struct Outgoing {
    control: VecDeque<Vec<u8>>,
    peers: HashMap<u64, VecDeque<Vec<u8>>>,
    ready: VecDeque<u64>,
    peer_count: usize,
}
impl Outgoing {
    fn push_peer(&mut self, flow: u64, bytes: &[u8]) -> bool {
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
    fn pop_peer(&mut self) -> Option<Vec<u8>> {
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
#[derive(Default)]
struct State {
    tx: Outgoing,
    rx_control: VecDeque<Vec<u8>>,
    rx_peer: VecDeque<Vec<u8>>,
    closed: bool,
    tx_progress: bool,
    worker_waker: Option<Waker>,
    error: Option<Error>,
    stats: TransportStats,
    native_addr: Option<SocketAddr>,
}
pub(crate) struct CarrierIo {
    state: Arc<Mutex<State>>,
    waker: Arc<Waker>,
    ready: Option<mpsc::SyncSender<Result<()>>>,
    waiting_for_member: bool,
}
impl CarrierIo {
    pub fn register_network_poll(&mut self, poll: &mio::Poll) -> Result<()> {
        let waker = Waker::new(poll.registry(), mio::Token(1))?;
        lock_recover(&self.state).worker_waker = Some(waker);
        Ok(())
    }
    pub fn set_native_addr(&self, addr: SocketAddr) {
        lock_recover(&self.state).native_addr = Some(addr);
    }
    pub fn connected(&mut self) {
        if self.waiting_for_member {
            return;
        }
        if let Some(tx) = self.ready.take() {
            let _ = tx.send(Ok(()));
        }
    }
    pub fn next_control(&mut self) -> Option<Vec<u8>> {
        let mut s = lock_recover(&self.state);
        let p = s.tx.control.pop_front()?;
        s.stats.control_tx_frames += 1;
        Some(p)
    }
    pub fn next_peer(&mut self) -> Option<Vec<u8>> {
        let mut s = lock_recover(&self.state);
        let p = s.tx.pop_peer()?;
        s.stats.data_tx_frames += 1;
        Some(p)
    }
    pub fn receive_control(&mut self, p: Vec<u8>) -> Result<()> {
        self.receive(CarrierLane::Control, p)?;
        if self.waiting_for_member {
            self.waiting_for_member = false;
            self.connected();
        }
        Ok(())
    }
    pub fn receive_peer(&mut self, p: Vec<u8>) -> Result<()> {
        self.receive(CarrierLane::Data, p)
    }
    fn receive(&mut self, lane: CarrierLane, p: Vec<u8>) -> Result<()> {
        validate_size(p.len())?;
        let mut s = lock_recover(&self.state);
        match lane {
            CarrierLane::Control => {
                if s.rx_control.len() == CONTROL_CAP {
                    return Err(Error::Protocol(
                        "carrier receive control capacity exceeded".into(),
                    ));
                }
                s.rx_control.push_back(p);
                s.stats.control_rx_frames += 1;
            }
            CarrierLane::Data => {
                if s.rx_peer.len() == PEER_CAP {
                    s.stats.data_rx_dropped += 1;
                    return Ok(());
                }
                s.rx_peer.push_back(p);
                s.stats.data_rx_frames += 1;
            }
        }
        drop(s);
        self.waker.wake()?;
        Ok(())
    }
    pub fn sent_packet(&mut self) {
        let wake = {
            let mut state = lock_recover(&self.state);
            let was_idle = !state.tx_progress;
            state.tx_progress = true;
            was_idle
        };
        if wake {
            let _ = self.waker.wake();
        }
    }
    pub fn is_closed(&self) -> bool {
        lock_recover(&self.state).closed
    }
}
fn validate_size(len: usize) -> Result<()> {
    if (1..=MAX_PACKET).contains(&len) {
        Ok(())
    } else {
        Err(Error::Protocol(format!(
            "invalid carrier datagram length {len}"
        )))
    }
}
pub(crate) struct Carrier {
    state: Arc<Mutex<State>>,
}
impl Drop for Carrier {
    fn drop(&mut self) {
        let mut state = lock_recover(&self.state);
        state.closed = true;
        if let Some(waker) = &state.worker_waker {
            let _ = waker.wake();
        }
    }
}
impl Carrier {
    pub fn open(
        device: &DeviceConfig,
        cfg: &CarrierConfig,
        transport: ControlTransport,
        waker: Arc<Waker>,
    ) -> Result<Self> {
        Self::open_inner(device, cfg, transport, waker, None)
    }
    // Retry only before an admission is received. A peer rejection or
    // pairing mismatch must never restart the handshake on another carrier.
    pub fn open_member(
        device: &DeviceConfig,
        mid: &str,
        cfg: &CarrierConfig,
        preference: TransportPreference,
        waker: Arc<Waker>,
    ) -> Result<Self> {
        let mut choices = VecDeque::new();
        if preference == TransportPreference::Auto {
            choices.push_back(ControlTransport::Http3);
            choices.extend(FALLBACKS);
        } else {
            choices.push_back(
                preference
                    .pinned_carrier()
                    .unwrap_or(ControlTransport::Http3),
            );
        }
        loop {
            let transport = choices
                .pop_front()
                .ok_or(Error::Timeout("membership negotiation"))?;
            let mut attempt = cfg.clone();
            if transport == ControlTransport::Http3 {
                attempt.addr = None;
                if preference == TransportPreference::Auto {
                    attempt.connect_timeout = cfg.udp_fallback_timeout;
                }
            }
            match Self::open_inner(
                device,
                &attempt,
                transport,
                waker.clone(),
                Some(mid.to_owned()),
            ) {
                Err(
                    e @ (Error::InvalidConfig(_)
                    | Error::BrokerRejected {
                        status: 401 | 403 | 429,
                        ..
                    }),
                ) => return Err(e),
                Err(_) if !choices.is_empty() => continue,
                result => return result,
            }
        }
    }
    fn open_inner(
        device: &DeviceConfig,
        cfg: &CarrierConfig,
        transport: ControlTransport,
        waker: Arc<Waker>,
        membership: Option<String>,
    ) -> Result<Self> {
        let config = ConnectConfig {
            membership,
            addr: cfg.addr.unwrap_or(device.broker_addr),
            server_name: device.broker_server_name.clone(),
            identity: device.device_identity.clone(),
            trust: device.broker_trust.clone(),
            timeout: cfg.connect_timeout,
        };
        let state = Arc::new(Mutex::new(State {
            stats: TransportStats {
                transport,
                ..Default::default()
            },
            ..Default::default()
        }));
        if let Some(mid) = &config.membership {
            if matches!(
                transport,
                ControlTransport::WebTransportH2 | ControlTransport::WebTransportH3
            ) {
                let mut record = vec![0];
                record.extend_from_slice(b"TKM1");
                record.extend_from_slice(mid.as_bytes());
                lock_recover(&state).tx.control.push_back(record);
            }
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let mut io = CarrierIo {
            state: state.clone(),
            waker,
            ready: Some(tx),
            waiting_for_member: config.membership.is_some(),
        };
        thread::Builder::new()
            .name("tklink-device-carrier".into())
            .spawn(move || {
                let result = match transport {
                    ControlTransport::WebTransportH3 => {
                        crate::carrier_h3::connect(&config, &mut io, false)
                    }
                    ControlTransport::WebTransportH2 => {
                        crate::carrier_h2::connect(&config, &mut io)
                    }
                    ControlTransport::WebSocket => crate::carrier_wss::connect(&config, &mut io),
                    ControlTransport::Http3 if config.membership.is_some() => {
                        crate::carrier_h3::connect(&config, &mut io, true)
                    }
                    ControlTransport::Http3 => Err(Error::InvalidConfig(
                        "native UDP during carrier selection".into(),
                    )),
                };
                let e = result
                    .err()
                    .unwrap_or_else(|| Error::Closed("carrier ended".into()));
                if let Some(ready) = io.ready.take() {
                    let _ = ready.send(Err(e));
                } else {
                    lock_recover(&io.state).error = Some(e);
                    let _ = io.waker.wake();
                }
            })?;
        let carrier = Self { state };
        match rx.recv_timeout(cfg.connect_timeout) {
            Ok(Ok(())) => Ok(carrier),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(Error::Timeout("carrier negotiation")),
        }
    }
    pub fn native_addr(&self) -> Option<SocketAddr> {
        lock_recover(&self.state).native_addr
    }
    pub fn stats_snapshot(&self) -> TransportStats {
        lock_recover(&self.state).stats.clone()
    }
    pub fn enqueue_datagram(&mut self, lane: CarrierLane, flow: u64, pkt: &[u8]) -> Result<()> {
        validate_size(pkt.len())?;
        let mut s = lock_recover(&self.state);
        let was_empty = s.tx.control.is_empty() && s.tx.peer_count == 0;
        match lane {
            CarrierLane::Control => {
                if s.tx.control.len() >= CONTROL_CAP {
                    return Err(Error::Protocol(
                        "carrier send control capacity exceeded".into(),
                    ));
                }
                s.tx.control.push_back(pkt.to_vec())
            }
            CarrierLane::Data => {
                if !s.tx.push_peer(flow, pkt) {
                    s.stats.data_tx_dropped += 1;
                }
            }
        }
        if was_empty {
            if let Some(waker) = &s.worker_waker {
                waker.wake()?;
            }
        }
        Ok(())
    }
    pub fn next_received(&self) -> Result<Option<(CarrierLane, Vec<u8>)>> {
        let mut s = lock_recover(&self.state);
        if let Some(p) = s.rx_control.pop_front() {
            return Ok(Some((CarrierLane::Control, p)));
        }
        if let Some(e) = s.error.take() {
            return Err(e);
        }
        Ok(s.rx_peer.pop_front().map(|p| (CarrierLane::Data, p)))
    }
    pub fn take_tx_progress(&self) -> bool {
        std::mem::take(&mut lock_recover(&self.state).tx_progress)
    }
    #[cfg(test)]
    pub fn test_io(poll: &mio::Poll) -> Result<(Self, CarrierIo)> {
        let state = Arc::new(Mutex::new(State::default()));
        Ok((
            Self {
                state: state.clone(),
            },
            CarrierIo {
                state,
                waker: Arc::new(Waker::new(poll.registry(), mio::Token(0))?),
                ready: None,
                waiting_for_member: false,
            },
        ))
    }
    pub fn wants_write(&self) -> bool {
        let s = lock_recover(&self.state);
        !s.tx.control.is_empty() || s.tx.peer_count > 0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn peer_flood_keeps_control_capacity_and_round_robins_active_peers() {
        let mut tx = Outgoing::default();
        for _ in 0..PER_FLOW_CAP {
            assert!(tx.push_peer(1, &[1]));
        }
        assert!(!tx.push_peer(1, &[9]));
        for flow in 2..=16 {
            for _ in 0..PER_FLOW_CAP {
                assert!(tx.push_peer(flow, &[flow as u8]));
            }
        }
        assert_eq!(tx.peer_count, PEER_CAP);
        assert!(!tx.push_peer(23, &[23]));
        tx.control.push_back(vec![7]);
        assert!(tx.pop_peer().is_none());
        assert_eq!(tx.control.pop_front(), Some(vec![7]));
        for flow in 1..=16 {
            assert_eq!(tx.pop_peer(), Some(vec![flow]));
        }
        assert!(tx.push_peer(23, &[23]));
    }
}
