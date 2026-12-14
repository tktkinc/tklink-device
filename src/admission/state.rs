//! Passive UI state. The QUIC driver samples only observed sessions, just
//! before it parks. A deadline is needed only for a pending trailing update.
use super::{
    AdmissionPath, AdmissionSession, AdmissionSessionShared, ControlTransport, DeviceShared,
    PeerConnection, lock_recover,
};
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;

const DEFAULT_INTERVAL: Duration = Duration::from_millis(500);

/// Current lifecycle of an observed peer connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionStatus {
    /// A provisional stream is available before TLS finishes.
    Handshaking,
    /// TLS finished and the origin is waiting for broker confirmation.
    Confirming,
    Connected,
    /// The application requested a replacement session.
    Reconnecting,
    /// The SDK has detected closure. A logical peer can reconnect later.
    Disconnected,
}

/// Latest end-to-end peer state. Counters restart on each new connection.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectionState {
    pub status: ConnectionStatus,
    /// Identifies the QUIC attempt, including when a fast reconnect is coalesced.
    pub connection_ref: Arc<str>,
    /// Active path, or the last known path when disconnected.
    pub path: AdmissionPath,
    /// Broker carrier, even when the peer path is direct.
    pub transport: ControlTransport,
    /// Smoothed RTT. An idle peer's estimate may be stale.
    pub rtt: Option<Duration>,
    /// Approximate outbound QUIC loss fraction (0..=1) on the active path
    /// over the last ten seconds of observation. Requires ten sent packets.
    pub packet_loss: Option<f64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// One independent latest-value subscription. Holding it keeps no connection alive.
pub struct ConnectionStateWatch(watch::Receiver<Option<ConnectionState>>);

impl ConnectionStateWatch {
    /// Await the initial driver sample, then subsequent changes. Slow readers
    /// skip intermediate values. Returns None after the final value is read.
    pub async fn changed(&mut self) -> Option<ConnectionState> {
        self.0.changed().await.ok()?;
        self.0.borrow_and_update().clone()
    }

    /// Read without consuming a change notification. Returns None only until
    /// the driver publishes its first sample.
    pub fn latest(&self) -> Option<ConnectionState> {
        self.0.borrow().clone()
    }
}

impl AdmissionSession {
    /// Watch this QUIC session through its final disconnected state.
    /// The driver delivers the first sample immediately, then limits statistics
    /// to one update every 500 ms. Does not block the subscribing thread.
    pub fn watch_state(&self) -> ConnectionStateWatch {
        self.watch_state_with_interval(DEFAULT_INTERVAL)
    }

    /// Limit statistics to one update per interval. Lifecycle, path and carrier
    /// changes are immediate. Zero delivers every distinct driver sample.
    pub fn watch_state_with_interval(&self, interval: Duration) -> ConnectionStateWatch {
        self.subscribe_state(interval, false)
    }

    fn subscribe_state(&self, interval: Duration, peer: bool) -> ConnectionStateWatch {
        let (tx, rx) = watch::channel(None);
        self.attach_watchers(vec![Subscriber {
            tx,
            interval,
            peer,
            last: None,
            state: ConnectionState {
                connection_ref: Arc::from(self.info.connection_ref.as_str()),
                status: ConnectionStatus::Connected,
                path: self.info.path,
                transport: self.broker_transport(),
                rtt: None,
                packet_loss: None,
                bytes_sent: 0,
                bytes_received: 0,
            },
        }]);
        ConnectionStateWatch(rx)
    }

    pub(super) fn attach_watchers(&self, mut incoming: Vec<Subscriber>) {
        if incoming.is_empty() {
            return;
        }
        let hub = &self.shared.observers;
        let mut list = lock_recover(&hub.list);
        for sub in &mut incoming {
            sub.last = None;
            if sub.state.connection_ref.as_ref() != self.info.connection_ref {
                sub.state.connection_ref = Arc::from(self.info.connection_ref.as_str());
                sub.state.path = self.info.path;
                sub.state.transport = self.broker_transport();
                sub.state.bytes_sent = 0;
                sub.state.bytes_received = 0;
            }
        }
        list.subscribers.retain(|sub| !sub.tx.is_closed());
        list.subscribers.append(&mut incoming);
        hub.active.store(true, Ordering::Release);
        if self.is_closed() {
            list.finish(&self.shared);
        } else {
            drop(list);
            let _ = self.device.wake.wake();
        }
    }
}

impl PeerConnection {
    /// Follow this logical peer across reconnects, including early-data reconnects.
    /// Subscribing never dials, probes or keeps the peer alive.
    pub fn watch_state(&self) -> ConnectionStateWatch {
        self.watch_state_with_interval(DEFAULT_INTERVAL)
    }

    /// As with [AdmissionSession::watch_state_with_interval], only statistics
    /// are throttled. A closed peer remains observable until dropped.
    pub fn watch_state_with_interval(&self, interval: Duration) -> ConnectionStateWatch {
        self.current().subscribe_state(interval, true)
    }
}

pub(super) struct Subscriber {
    tx: watch::Sender<Option<ConnectionState>>,
    interval: Duration,
    peer: bool,
    last: Option<Instant>,
    state: ConnectionState,
}

impl Subscriber {
    fn publish(&mut self, state: ConnectionState, now: Instant, deadline: &mut Instant) {
        if let Some(last) = self.last {
            if state == self.state {
                return;
            }
            if state.status == self.state.status
                && state.path == self.state.path
                && state.transport == self.state.transport
                && let Some(due) = last.checked_add(self.interval)
                && now < due
            {
                *deadline = (*deadline).min(due);
                return;
            }
        }
        self.last = Some(now);
        self.state = state;
        self.tx.send_replace(Some(self.state.clone()));
    }

    fn transition(&mut self, status: ConnectionStatus) {
        self.state.status = status;
        self.state.rtt = None;
        self.state.packet_loss = None;
        self.tx.send_replace(Some(self.state.clone()));
    }
}

#[derive(Default)]
pub(super) struct Observers {
    active: AtomicBool,
    list: Mutex<List>,
}

#[derive(Default)]
struct List {
    subscribers: Vec<Subscriber>,
    loss: LossWindow,
}

impl List {
    fn finish(&mut self, session: &AdmissionSessionShared) {
        self.subscribers.retain_mut(|sub| {
            if sub.tx.is_closed() {
                return false;
            }
            if sub.state.status == ConnectionStatus::Disconnected {
                return sub.peer;
            }
            if let Some(snapshot) = session.monitor.terminal.get() {
                sub.state.bytes_sent = snapshot.stats.sent_bytes;
                sub.state.bytes_received = snapshot.stats.recv_bytes;
            }
            sub.transition(ConnectionStatus::Disconnected);
            sub.peer
        });
    }
}

impl Observers {
    pub(super) fn take_peer(&self) -> Vec<Subscriber> {
        let mut list = lock_recover(&self.list);
        let mut moving = Vec::new();
        for mut sub in list.subscribers.extract_if(.., |s| s.peer) {
            if !sub.tx.is_closed() {
                sub.transition(ConnectionStatus::Reconnecting);
                moving.push(sub);
            }
        }
        moving
    }
}

impl AdmissionSessionShared {
    pub(super) fn finish_watchers(&self) {
        // Serialize closure with registration, even for the first subscriber.
        lock_recover(&self.observers.list).finish(self);
    }

    pub(super) fn publish_state(
        &self,
        conn: &quiche::Connection,
        relay: SocketAddr,
        device: &DeviceShared,
        now: Instant,
        deadline: &mut Instant,
    ) {
        if !self.observers.active.load(Ordering::Acquire) {
            return;
        }
        let mut list = lock_recover(&self.observers.list);
        list.subscribers.retain(|sub| !sub.tx.is_closed());
        if list.subscribers.is_empty() {
            list.loss = LossWindow::default();
            self.observers.active.store(false, Ordering::Release);
            return;
        }
        let Some(p) = conn.path_stats().find(|p| p.active) else {
            return;
        };
        let relayed = if conn.is_server() {
            p.local_addr == relay
        } else {
            p.peer_addr == relay
        };
        let path = if relayed {
            AdmissionPath::Relay
        } else {
            AdmissionPath::Direct
        };
        let transport = lock_recover(&device.transport_stats).transport;
        let status = if self.confirmed.load(Ordering::Acquire) {
            ConnectionStatus::Connected
        } else if self.handshake_complete.load(Ordering::Acquire) {
            ConnectionStatus::Confirming
        } else {
            ConnectionStatus::Handshaking
        };
        let stats = conn.stats();
        let loss = list
            .loss
            .observe(now, (p.local_addr, p.peer_addr), p.sent, p.lost);
        for sub in &mut list.subscribers {
            sub.publish(
                ConnectionState {
                    status,
                    connection_ref: sub.state.connection_ref.clone(),
                    path,
                    transport,
                    rtt: p.min_rtt.map(|_| p.rtt),
                    packet_loss: loss,
                    bytes_sent: stats.sent_bytes,
                    bytes_received: stats.recv_bytes,
                },
                now,
                deadline,
            );
        }
    }
}

// Keep one baseline per half-second, regardless of packet rate. QUIC
// can declare a packet lost after its send has left the observation window.
#[derive(Default)]
struct LossWindow {
    path: Option<(SocketAddr, SocketAddr)>,
    samples: VecDeque<(Instant, usize, usize)>,
}

impl LossWindow {
    fn observe(
        &mut self,
        now: Instant,
        path: (SocketAddr, SocketAddr),
        sent: usize,
        lost: usize,
    ) -> Option<f64> {
        if self.path != Some(path) {
            self.path = Some(path);
            self.samples.clear();
        }
        while self
            .samples
            .front()
            .is_some_and(|(t, ..)| now.duration_since(*t) > Duration::from_secs(10))
        {
            self.samples.pop_front();
        }
        if self
            .samples
            .back()
            .is_none_or(|(t, ..)| now.duration_since(*t) >= Duration::from_millis(500))
        {
            self.samples.push_back((now, sent, lost));
        }
        let (_, start_sent, start_lost) = *self.samples.front()?;
        let count = sent.saturating_sub(start_sent);
        (count >= 10).then(|| lost.saturating_sub(start_lost).min(count) as f64 / count as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subscriber(interval: Duration) -> (Subscriber, ConnectionStateWatch) {
        let (tx, rx) = watch::channel(None);
        let state = ConnectionState {
            connection_ref: "test".into(),
            status: ConnectionStatus::Connected,
            path: AdmissionPath::Relay,
            transport: ControlTransport::Http3,
            rtt: Some(Duration::from_millis(12)),
            packet_loss: None,
            bytes_sent: 0,
            bytes_received: 0,
        };
        (
            Subscriber {
                tx,
                interval,
                peer: true,
                last: None,
                state,
            },
            ConnectionStateWatch(rx),
        )
    }

    #[tokio::test]
    async fn throttles_independently_and_flushes_the_last_change_once() {
        let (mut normal, mut reader) = subscriber(DEFAULT_INTERVAL);
        let (mut fast, mut other) = subscriber(Duration::ZERO);
        let mut value = normal.state.clone();
        let start = Instant::now();
        let idle = start + Duration::from_secs(60);
        let mut next = idle;
        normal.publish(value.clone(), start, &mut next);
        fast.publish(value.clone(), start, &mut next);
        assert_eq!(reader.changed().await, Some(value.clone()));
        for n in 1..=10 {
            value.bytes_received = n;
            let now = start + Duration::from_millis(n);
            normal.publish(value.clone(), now, &mut next);
            fast.publish(value.clone(), now, &mut next);
        }
        assert_eq!(next, start + DEFAULT_INTERVAL);
        assert_eq!(reader.latest().map(|v| v.bytes_received), Some(0));
        assert_eq!(other.changed().await, Some(value.clone()));
        let mut deadline = idle;
        normal.publish(value.clone(), next, &mut deadline);
        assert_eq!(reader.changed().await, Some(value.clone()));
        normal.publish(value.clone(), next, &mut deadline);
        assert_eq!(deadline, idle);
        assert!(matches!(reader.0.has_changed(), Ok(false)));
        value.transport = ControlTransport::WebSocket;
        normal.publish(value.clone(), next, &mut deadline);
        assert_eq!(reader.changed().await, Some(value));
        assert_eq!(deadline, idle);
    }

    #[test]
    fn loss_uses_recent_deltas_on_one_path_only() {
        let mut loss = LossWindow::default();
        let a = SocketAddr::from(([127, 0, 0, 1], 1234));
        let b = SocketAddr::from(([127, 0, 0, 1], 4321));
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        assert_eq!(loss.observe(start, (a, b), 50, 4), None);
        assert_eq!(loss.observe(start, (a, b), 59, 5), None);
        assert_eq!(loss.observe(later, (a, b), 60, 5), Some(0.1));
        assert_eq!(loss.observe(later, (a, b), 70, 6), Some(0.1));
        let end = later + Duration::from_secs(10);
        assert_eq!(loss.observe(end, (a, b), 80, 6), Some(0.05));
        assert_eq!(loss.observe(end, (b, a), 100, 10), None);
        assert_eq!(
            loss.observe(end + Duration::from_secs(12), (b, a), 120, 11),
            None
        );
    }
}
