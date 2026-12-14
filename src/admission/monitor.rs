//! Read-only observations of the transport owned by the device driver.
use super::{DeviceCmd, DeviceShared, SessionHandleId};
use crate::{Error, Result, stream::lock_recover};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, OnceLock, Weak, mpsc},
    time::{Duration, Instant},
};

pub use quiche::{ConnectionError, PathEvent, PathStats, Stats};

/// A consistent point-in-time view of a single quiche connection.
/// A completed handshake does not guarantee that a silent peer is reachable.
#[derive(Clone, Debug)]
pub struct ConnectionSnapshot {
    pub captured_at: Instant,
    /// True once the SDK has stopped driving this connection. The last
    /// transport state can still be draining when the SDK releases it.
    pub retired: bool,
    pub stats: Stats,
    pub paths: Vec<PathStats>,
    pub local_error: Option<ConnectionError>,
    pub peer_error: Option<ConnectionError>,
    pub timeout_instant: Option<Instant>,
    established: bool,
    resumed: bool,
    draining: bool,
    closed: bool,
    timed_out: bool,
    server: bool,
}

impl ConnectionSnapshot {
    pub(super) fn capture(conn: &quiche::Connection, retired: bool) -> Arc<Self> {
        Arc::new(Self {
            captured_at: Instant::now(),
            retired,
            stats: conn.stats(),
            paths: conn.path_stats().collect(),
            local_error: conn.local_error().cloned(),
            peer_error: conn.peer_error().cloned(),
            timeout_instant: conn.timeout_instant(),
            established: conn.is_established(),
            resumed: conn.is_resumed(),
            draining: conn.is_draining(),
            closed: conn.is_closed(),
            timed_out: conn.is_timed_out(),
            server: conn.is_server(),
        })
    }

    /// Remaining delay at capture time until quiche next needs its timer driven.
    /// The SDK drives this timer automatically.
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout_instant
            .map(|deadline| deadline.saturating_duration_since(self.captured_at))
    }

    pub fn is_established(&self) -> bool {
        self.established
    }
    pub fn is_resumed(&self) -> bool {
        self.resumed
    }
    pub fn is_draining(&self) -> bool {
        self.draining
    }
    /// Exact quiche flag. See `retired` for SDK teardown.
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    pub fn is_timed_out(&self) -> bool {
        self.timed_out
    }
    pub fn is_server(&self) -> bool {
        self.server
    }
    pub fn stats(&self) -> &Stats {
        &self.stats
    }
    /// Smoothed active-path RTT at capture time, if measured and still live.
    pub fn rtt(&self) -> Option<Duration> {
        if self.retired || self.closed || self.draining || self.timed_out {
            return None;
        }
        let path = self.path_stats().find(|path| path.active)?;
        // quiche initializes rtt with a default before any ACK provides a sample.
        path.min_rtt.map(|_| path.rtt)
    }

    pub fn path_stats(&self) -> impl Iterator<Item = &PathStats> {
        self.paths.iter()
    }
    pub fn local_error(&self) -> Option<&ConnectionError> {
        self.local_error.as_ref()
    }
    pub fn peer_error(&self) -> Option<&ConnectionError> {
        self.peer_error.as_ref()
    }
    /// Next internal QUIC timer at capture time, including retransmissions.
    pub fn timeout_instant(&self) -> Option<Instant> {
        self.timeout_instant
    }
}

#[derive(Default)]
pub(super) struct MonitorState {
    events: Mutex<VecDeque<PathEvent>>,
    pub(super) terminal: OnceLock<Arc<ConnectionSnapshot>>,
}
impl MonitorState {
    pub(super) fn collect_events(&self, conn: &mut quiche::Connection) {
        while let Some(event) = conn.path_event_next() {
            let mut events = lock_recover(&self.events);
            if events.len() == 64 {
                events.pop_front();
            }
            events.push_back(event);
        }
    }
    pub(super) fn finish(&self, conn: &mut quiche::Connection) {
        self.collect_events(conn);
        self.terminal
            .get_or_init(|| ConnectionSnapshot::capture(conn, true));
    }
}

/// Cloneable monitor. Keeping this handle does not keep a session or endpoint alive.
#[derive(Clone)]
pub struct ConnectionMonitor {
    driver: Weak<DeviceShared>,
    session: Option<SessionHandleId>,
    state: Arc<MonitorState>,
}
impl ConnectionMonitor {
    pub(super) fn new(
        driver: &Arc<DeviceShared>,
        session: Option<SessionHandleId>,
        state: &Arc<MonitorState>,
    ) -> Self {
        Self {
            driver: Arc::downgrade(driver),
            session,
            state: state.clone(),
        }
    }
    /// True once the SDK has retired the connection.
    pub fn is_closed(&self) -> bool {
        self.state.terminal.get().is_some()
    }

    /// Pop the next quiche path event. Clones share the latest 64 pending events.
    pub fn path_event_next(&self) -> Option<PathEvent> {
        lock_recover(&self.state.events).pop_front()
    }

    /// One driver round trip while live. The final snapshot remains available
    /// after shutdown. Call outside synchronous driver callbacks.
    pub fn snapshot(&self) -> Result<Arc<ConnectionSnapshot>> {
        if let Some(last) = self.state.terminal.get() {
            return Ok(last.clone());
        }
        let result = self.request();
        result.or_else(|e| self.state.terminal.get().cloned().ok_or(e))
    }
    fn request(&self) -> Result<Arc<ConnectionSnapshot>> {
        let closed = || Error::Closed("connection monitor detached".into());
        let driver = self.driver.upgrade().ok_or_else(closed)?;
        let (reply, rx) = mpsc::sync_channel(1);
        driver.enqueue_cmd(DeviceCmd::Snapshot {
            session: self.session,
            reply,
        })?;
        driver.wake.wake()?;
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(snapshot) => Ok(snapshot),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(Error::Timeout("connection monitor")),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(closed()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::unwrap_used)]
    fn active_rtt_excludes_the_initial_estimate_and_retired_paths() {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        let conn = quiche::connect(
            None,
            &quiche::ConnectionId::from_ref(&[1; 16]),
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:4321".parse().unwrap(),
            &mut config,
        )
        .unwrap();
        let mut snapshot = ConnectionSnapshot::capture(&conn, false);
        assert_eq!(snapshot.rtt(), None);
        let snapshot = Arc::make_mut(&mut snapshot);
        let path = snapshot.paths.iter_mut().find(|p| p.active).unwrap();
        path.min_rtt = Some(Duration::from_millis(5));
        path.rtt = Duration::from_millis(17);
        let mut inactive = path.clone();
        inactive.active = false;
        inactive.rtt = Duration::from_millis(80);
        snapshot.paths.insert(0, inactive);
        assert_eq!(snapshot.rtt(), Some(Duration::from_millis(17)));
        snapshot.retired = true;
        assert_eq!(snapshot.rtt(), None);
    }
}
