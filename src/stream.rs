//! Bounded blocking bidirectional QUIC stream handle and atomic command queue shared by
//! Caller and Origin sessions.
//!
//! Adapted from the bounded buffer + `mio::Waker` + `Condvar` stream design in
//! `github.com/tktkinc/tkos` (`modules/tklink/rust/src/transport.rs` at revision
//! `707785e40c4493e10bedb919d287936464d1adfa`), extended with explicit half-close (`finish`),
//! independent directional cancellation (`stop_reading` / `reset`), and `std::io::{Read, Write}`
//! implementations.

use crate::wire::AuthContext;
use mio::Waker;
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Condvar, Mutex, MutexGuard},
};

/// Per-direction stream buffer capacity (64 KiB, matching `tkos` `transport::BUFFER`).
pub(crate) const STREAM_BUFFER_CAP: usize = 64 * 1024;

pub(crate) fn lock_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn wait_recover<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(guard)
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Synchronized command queue whose shutdown state and pending buffer live under a single lock,
/// eliminating TOCTOU admission races between caller threads and driver teardown.
pub(crate) struct CmdQueue<C> {
    closed_reason: Option<String>,
    pending: VecDeque<C>,
}

impl<C> Default for CmdQueue<C> {
    fn default() -> Self {
        Self {
            closed_reason: None,
            pending: VecDeque::new(),
        }
    }
}

impl<C> CmdQueue<C> {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Admits `cmd` only if the queue is still open; otherwise returns the close reason.
    pub(crate) fn push(&mut self, cmd: C) -> std::result::Result<(), String> {
        if let Some(ref reason) = self.closed_reason {
            return Err(reason.clone());
        }
        self.pending.push_back(cmd);
        Ok(())
    }

    /// Drains currently queued commands while keeping admission open.
    pub(crate) fn take_all(&mut self) -> VecDeque<C> {
        std::mem::take(&mut self.pending)
    }

    /// Atomically closes command admission and drains all queued commands.
    pub(crate) fn close_and_drain(&mut self, reason: &str) -> VecDeque<C> {
        if self.closed_reason.is_none() {
            self.closed_reason = Some(reason.to_owned());
        }
        std::mem::take(&mut self.pending)
    }
}

#[derive(Default)]
pub(crate) struct StreamBuffers {
    // Signal the exact wait point under the buffer lock in concurrency tests.
    #[cfg(test)]
    waiting: Option<std::sync::mpsc::Sender<()>>,
    pub(crate) input: VecDeque<u8>,
    pub(crate) output: VecDeque<u8>,

    // --- Independent READ half ---
    /// Peer sent FIN on this stream.
    pub(crate) peer_eof: bool,
    /// Local application called `stop_reading(code)` (permanent terminal state for read half).
    pub(crate) local_stop_code: Option<u64>,
    /// Pending `Shutdown::Read` (`STOP_SENDING`) waiting to be delivered to quiche.
    pub(crate) pending_stop_reading: Option<u64>,
    /// Read-half error (peer `RESET_STREAM`, local `stop_reading`, or connection failure).
    pub(crate) read_error: Option<String>,
    /// Read half is complete on the QUIC transport side.
    pub(crate) read_closed: bool,

    // --- Independent WRITE half ---
    /// Local application finished writing (send FIN once `output` drains).
    pub(crate) local_fin: bool,
    /// Local application called `reset(code)` (permanent terminal state for write half).
    pub(crate) local_reset_code: Option<u64>,
    /// Pending `Shutdown::Write` (`RESET_STREAM`) waiting to be delivered to quiche.
    pub(crate) pending_reset_writing: Option<u64>,
    /// Write-half error (peer `STOP_SENDING`, local `reset`, or connection failure).
    pub(crate) write_error: Option<String>,
    /// Write half is complete on the QUIC transport side (FIN sent, RESET sent, or peer stopped).
    pub(crate) write_closed: bool,

    /// Handle dropped by the application.
    pub(crate) dropped: bool,
}

enum ShutdownResult {
    Done,
    RetryLater,
}

#[derive(Clone, Copy)]
enum StreamHalf {
    Read,
    Write,
}

impl StreamHalf {
    fn into_quiche(self) -> quiche::Shutdown {
        match self {
            Self::Read => quiche::Shutdown::Read,
            Self::Write => quiche::Shutdown::Write,
        }
    }
}

fn shutdown_stream_half(
    conn: &mut quiche::Connection,
    stream_id: u64,
    half: StreamHalf,
    code: u64,
) -> ShutdownResult {
    match conn.stream_shutdown(stream_id, half.into_quiche(), code) {
        Ok(()) => ShutdownResult::Done,
        Err(quiche::Error::Done) => {
            // `quiche::Connection::stream_shutdown` returns `Done` if the stream has not yet been
            // created in `conn.streams` (for example `reset()` or `stop_reading()` called before
            // the first write on a locally opened bidirectional stream), or if that half was
            // already shut down. Materialize the stream with a 0-byte non-FIN `stream_send` (no
            // data or FIN frame is queued) and retry `stream_shutdown`.
            match conn.stream_send(stream_id, b"", false) {
                Ok(_) => {
                    let _ = conn.stream_shutdown(stream_id, half.into_quiche(), code);
                    ShutdownResult::Done
                }
                Err(quiche::Error::StreamLimit) => ShutdownResult::RetryLater,
                Err(_) => ShutdownResult::Done,
            }
        }
        Err(_) => ShutdownResult::Done,
    }
}

pub(crate) struct StreamInner {
    pub(crate) id: u64,
    pub(crate) buffers: Mutex<StreamBuffers>,
    pub(crate) changed: Condvar,
    pub(crate) wake: Arc<Waker>,
}

impl StreamInner {
    pub(crate) fn new(id: u64, wake: Arc<Waker>) -> Arc<Self> {
        Arc::new(Self {
            id,
            buffers: Mutex::new(StreamBuffers::default()),
            changed: Condvar::new(),
            wake,
        })
    }

    pub(crate) fn fail(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let mut b = lock_recover(&self.buffers);
        if b.read_error.is_none() {
            b.read_error = Some(reason.clone());
        }
        if b.write_error.is_none() {
            b.write_error = Some(reason);
        }
        b.pending_stop_reading = None;
        b.pending_reset_writing = None;
        b.read_closed = true;
        b.write_closed = true;
        self.changed.notify_all();
    }

    /// Pumps readable/writable stream state independently against a `quiche::Connection`.
    ///
    /// Returns `true` if the stream should remain tracked by the driver, `false` when both
    /// halves are complete and no pending frames or buffered unread bytes remain.
    /// Drives pending QUIC stream reads, writes, FINs, STOP_SENDING, and RESET_STREAM frames.
    ///
    /// Returns `true` while the stream should remain tracked by the driver.
    #[cfg(test)]
    pub(crate) fn pump(&self, conn: &mut quiche::Connection) -> bool {
        self.pump_with_activity(conn).keep
    }

    /// Drives pending QUIC stream I/O and reports whether meaningful application
    /// payload/FIN bytes were sent or received on this tick.
    pub(crate) fn pump_with_activity(&self, conn: &mut quiche::Connection) -> StreamPumpActivity {
        let mut b = lock_recover(&self.buffers);
        let mut recv_app = false;
        let mut sent_app = false;

        if let Some(code) = b.pending_stop_reading {
            if matches!(
                shutdown_stream_half(conn, self.id, StreamHalf::Read, code),
                ShutdownResult::Done
            ) {
                b.pending_stop_reading = None;
                b.read_closed = true;
                b.input.clear();
            }
        }
        if let Some(code) = b.pending_reset_writing {
            if matches!(
                shutdown_stream_half(conn, self.id, StreamHalf::Write, code),
                ShutdownResult::Done
            ) {
                b.pending_reset_writing = None;
                b.write_closed = true;
                b.output.clear();
            }
        }

        // Pull from QUIC into input buffer up to STREAM_BUFFER_CAP (read half only).
        let mut scratch = [0u8; 8192];
        while !b.peer_eof
            && !b.read_closed
            && b.read_error.is_none()
            && b.local_stop_code.is_none()
            && !b.dropped
            && b.input.len() < STREAM_BUFFER_CAP
        {
            let limit = scratch.len().min(STREAM_BUFFER_CAP - b.input.len());
            let (window, _) = scratch.split_at_mut(limit);
            match conn.stream_recv(self.id, window) {
                Ok((n, fin)) => {
                    if n > 0 || fin {
                        recv_app = true;
                    }
                    b.input.extend(window.iter().take(n).copied());
                    if fin {
                        b.peer_eof = true;
                        b.read_closed = true;
                    }
                    if n == 0 {
                        break;
                    }
                }
                Err(quiche::Error::Done) => break,
                Err(quiche::Error::StreamReset(code)) => {
                    b.read_error = Some(format!("peer reset stream with code {code}"));
                    b.read_closed = true;
                    break;
                }
                Err(quiche::Error::InvalidStreamState(_)) => break,
                Err(e) => {
                    b.read_error = Some(format!("QUIC stream_recv error: {e}"));
                    b.read_closed = true;
                    break;
                }
            }
        }

        // Push from output buffer into QUIC (write half only).
        if (!b.output.is_empty() || b.local_fin)
            && !b.write_closed
            && b.write_error.is_none()
            && b.local_reset_code.is_none()
        {
            let fin = b.local_fin;
            let slice = b.output.make_contiguous();
            match conn.stream_send(self.id, slice, fin) {
                Ok(n) => {
                    if n > 0 || (fin && n == slice.len()) {
                        sent_app = true;
                    }
                    if fin && n == slice.len() {
                        b.write_closed = true;
                    }
                    b.output.drain(..n);
                }
                Err(quiche::Error::Done) => {}
                Err(quiche::Error::StreamStopped(code)) => {
                    b.write_error = Some(format!("peer stopped stream with code {code}"));
                    b.write_closed = true;
                    b.output.clear();
                }
                Err(e) => {
                    b.write_error = Some(format!("QUIC stream_send error: {e}"));
                    b.write_closed = true;
                    b.output.clear();
                }
            }
        }

        if !b.write_closed && b.write_error.is_none() && b.local_reset_code.is_none() {
            if let Err(quiche::Error::StreamStopped(code)) = conn.stream_capacity(self.id) {
                b.write_error = Some(format!("peer stopped stream with code {code}"));
                b.write_closed = true;
                b.output.clear();
            }
        }

        self.changed.notify_all();

        let read_done = b.read_closed
            && b.pending_stop_reading.is_none()
            && (b.dropped || b.input.is_empty() || b.local_stop_code.is_some());
        let write_done = b.write_closed
            && b.pending_reset_writing.is_none()
            && (b.output.is_empty() || b.write_error.is_some());

        StreamPumpActivity {
            keep: !(read_done && write_done),
            sent_app,
            recv_app,
        }
    }
}

/// Activity summary returned by [`StreamInner::pump_with_activity`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamPumpActivity {
    pub(crate) keep: bool,
    pub(crate) sent_app: bool,
    pub(crate) recv_app: bool,
}

/// Bidirectional application stream over an inner relayed QUIC connection.
///
/// Both `RelayStream` and `&RelayStream` implement [`std::io::Read`] and [`std::io::Write`].
/// Share an `Arc<RelayStream>` and use `let mut io = stream.as_ref();` on each thread.
/// The last owner drops the stream. The read and write halves are
/// independent (RFC 9000 §3):
/// * Call [`RelayStream::finish`] to send a clean QUIC `FIN` on the write side while continuing
///   to read the peer's response until EOF.
/// * Call [`RelayStream::stop_reading`] to send `STOP_SENDING` and terminate only the read half
///   while keeping the write half usable.
/// * Call [`RelayStream::reset`] to send `RESET_STREAM` and terminate only the write half while
///   keeping the read half usable.
pub struct RelayStream {
    inner: Arc<StreamInner>,
    auth_context: Option<AuthContext>,
}

impl std::fmt::Debug for RelayStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayStream")
            .field("id", &self.inner.id)
            .field(
                "membership_id",
                &self.auth_context.as_ref().map(|c| c.membership_id.as_str()),
            )
            .finish()
    }
}

impl RelayStream {
    pub(crate) fn new(inner: Arc<StreamInner>) -> Self {
        Self {
            inner,
            auth_context: None,
        }
    }

    pub(crate) fn new_with_auth_context(
        inner: Arc<StreamInner>,
        auth_context: AuthContext,
    ) -> Self {
        Self {
            inner,
            auth_context: Some(auth_context),
        }
    }

    /// Returns the QUIC stream identifier.
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// Broker-verified layered authentication context for origin-accepted native admission streams,
    /// delivered alongside the stream without modifying opaque stream bytes.
    pub fn auth_context(&self) -> Option<&AuthContext> {
        self.auth_context.as_ref()
    }

    /// The membership of the service (`membership_id`) authorizing this origin stream, if available.
    pub fn membership_id(&self) -> Option<&str> {
        self.auth_context
            .as_ref()
            .map(|ctx| ctx.membership_id.as_str())
    }

    /// Half-closes the write side of the stream by sending a QUIC `FIN` once queued bytes drain.
    ///
    /// Reading remains open so the peer's response can still be consumed.
    pub fn finish(&self) -> io::Result<()> {
        let mut b = lock_recover(&self.inner.buffers);
        if let Some(ref msg) = b.write_error {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, msg.clone()));
        }
        b.local_fin = true;
        self.inner.changed.notify_all();
        drop(b);
        self.inner.wake.wake()?;
        Ok(())
    }

    /// Sends a QUIC `STOP_SENDING` frame for the read half with `error_code` and transitions the
    /// read half into a terminal stopped state without affecting the write half.
    pub fn stop_reading(&self, error_code: u64) -> io::Result<()> {
        let mut b = lock_recover(&self.inner.buffers);
        if b.local_stop_code.is_none() {
            b.local_stop_code = Some(error_code);
            if !b.peer_eof && !b.read_closed {
                b.pending_stop_reading = Some(error_code);
            }
            if b.read_error.is_none() {
                b.read_error = Some(format!("read side stopped locally with code {error_code}"));
            }
            b.input.clear();
        }
        self.inner.changed.notify_all();
        drop(b);
        self.inner.wake.wake()?;
        Ok(())
    }

    /// Sends a QUIC `RESET_STREAM` frame for the write half with `error_code` and transitions the
    /// write half into a terminal reset state without affecting the read half.
    pub fn reset(&self, error_code: u64) -> io::Result<()> {
        let mut b = lock_recover(&self.inner.buffers);
        if b.local_reset_code.is_none() {
            b.local_reset_code = Some(error_code);
            if !b.write_closed {
                b.pending_reset_writing = Some(error_code);
            }
            b.local_fin = true;
            if b.write_error.is_none() {
                b.write_error = Some(format!("write side reset locally with code {error_code}"));
            }
            b.output.clear();
        }
        self.inner.changed.notify_all();
        drop(b);
        self.inner.wake.wake()?;
        Ok(())
    }
}

impl io::Read for RelayStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        io::Read::read(&mut &*self, out)
    }
}

impl io::Write for RelayStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut &*self, bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut &*self)
    }
}

impl io::Read for &RelayStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut b = lock_recover(&self.inner.buffers);
        loop {
            if let Some(code) = b.local_stop_code {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("read side stopped locally with code {code}"),
                ));
            }
            if !b.input.is_empty() {
                let n = out.len().min(b.input.len());
                for (slot, byte) in out.iter_mut().zip(b.input.drain(..n)) {
                    *slot = byte;
                }
                drop(b);
                let _ = self.inner.wake.wake();
                return Ok(n);
            }
            if b.peer_eof {
                return Ok(0);
            }
            if let Some(ref msg) = b.read_error {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, msg.clone()));
            }
            if out.is_empty() {
                return Ok(0);
            }
            #[cfg(test)]
            if let Some(waiting) = b.waiting.take() {
                let _ = waiting.send(());
            }
            b = wait_recover(&self.inner.changed, b);
        }
    }
}

impl io::Write for &RelayStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut b = lock_recover(&self.inner.buffers);
        loop {
            if let Some(ref msg) = b.write_error {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, msg.clone()));
            }
            if b.local_fin {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "cannot write to a finished stream",
                ));
            }
            let room = STREAM_BUFFER_CAP.saturating_sub(b.output.len());
            let n = bytes.len().min(room);
            if n > 0 || bytes.is_empty() {
                b.output.extend(bytes.iter().take(n).copied());
                drop(b);
                self.inner.wake.wake()?;
                return Ok(n);
            }
            #[cfg(test)]
            if let Some(waiting) = b.waiting.take() {
                let _ = waiting.send(());
            }
            b = wait_recover(&self.inner.changed, b);
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = self.inner.wake.wake();
        Ok(())
    }
}

impl Drop for RelayStream {
    fn drop(&mut self) {
        let mut b = lock_recover(&self.inner.buffers);
        b.dropped = true;
        if !b.write_closed && b.write_error.is_none() && b.local_reset_code.is_none() {
            b.local_fin = true;
        }
        if !b.read_closed
            && !b.peer_eof
            && b.read_error.is_none()
            && b.local_stop_code.is_none()
            && b.pending_stop_reading.is_none()
        {
            b.local_stop_code = Some(0);
            b.pending_stop_reading = Some(0);
        }
        b.input.clear();
        self.inner.changed.notify_all();
        drop(b);
        let _ = self.inner.wake.wake();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use io::{Read, Write};
    use mio::{Poll, Token};
    use std::{sync::mpsc, thread, time::Duration};

    #[test]
    fn fail_unblocks_blocked_reader_and_writer() {
        let poll = Poll::new().unwrap();
        let wake = Arc::new(Waker::new(poll.registry(), Token(1)).unwrap());
        let inner = StreamInner::new(0, wake);

        let mut writer = RelayStream::new(inner.clone());
        assert_eq!(
            writer.write(&vec![0u8; STREAM_BUFFER_CAP]).unwrap(),
            STREAM_BUFFER_CAP
        );

        let (tx, rx) = mpsc::channel();
        let mut reader = RelayStream::new(inner.clone());
        let tx_r = tx.clone();
        let read_t = thread::spawn(move || {
            let mut buf = [0u8; 8];
            let err = reader.read(&mut buf).unwrap_err();
            tx_r.send(err.kind()).unwrap();
        });
        let write_t = thread::spawn(move || {
            let err = writer.write(&[1u8]).unwrap_err();
            tx.send(err.kind()).unwrap();
        });

        inner.fail("session closed");
        for _ in 0..2 {
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                io::ErrorKind::BrokenPipe
            );
        }
        read_t.join().unwrap();
        write_t.join().unwrap();
    }

    #[test]
    fn shared_stream_writes_and_finishes_while_read_is_blocked() {
        let poll = Poll::new().unwrap();
        let wake = Arc::new(Waker::new(poll.registry(), Token(1)).unwrap());
        let inner = StreamInner::new(0, wake);
        let stream = Arc::new(RelayStream::new(inner.clone()));
        let reader = stream.clone();
        let (waiting, blocked) = mpsc::channel();
        lock_recover(&inner.buffers).waiting = Some(waiting);
        let (tx, rx) = mpsc::channel();
        let read = thread::spawn(move || {
            tx.send(reader.as_ref().read(&mut [0]).unwrap_err().kind())
                .unwrap();
        });
        let timeout = Duration::from_secs(2);
        blocked.recv_timeout(timeout).unwrap();

        let writer = stream.clone();
        let (done, wrote) = mpsc::channel();
        let write = thread::spawn(move || {
            let mut io = writer.as_ref();
            io.write_all(b"reply").unwrap();
            io.flush().unwrap();
            io.finish().unwrap();
            done.send(()).unwrap();
        });
        wrote.recv_timeout(timeout).unwrap();
        write.join().unwrap();
        {
            let b = lock_recover(&inner.buffers);
            assert!(b.output.iter().copied().eq(b"reply".iter().copied()));
            assert!(b.local_fin && !b.dropped);
        }
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        stream.stop_reading(42).unwrap();
        assert_eq!(rx.recv_timeout(timeout).unwrap(), io::ErrorKind::BrokenPipe);
        read.join().unwrap();
        assert_eq!(
            stream.as_ref().read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        drop(stream);
        assert!(lock_recover(&inner.buffers).dropped);
    }

    #[test]
    fn shared_reset_wakes_backpressured_writer_and_keeps_read_usable() {
        let poll = Poll::new().unwrap();
        let wake = Arc::new(Waker::new(poll.registry(), Token(1)).unwrap());
        let inner = StreamInner::new(0, wake);
        let stream = Arc::new(RelayStream::new(inner.clone()));
        stream
            .as_ref()
            .write_all(&vec![0; STREAM_BUFFER_CAP])
            .unwrap();
        let writer = stream.clone();
        let (waiting, blocked) = mpsc::channel();
        lock_recover(&inner.buffers).waiting = Some(waiting);
        let (tx, rx) = mpsc::channel();
        let write = thread::spawn(move || {
            tx.send(writer.as_ref().write(b"x").unwrap_err().kind())
                .unwrap();
        });
        let timeout = Duration::from_secs(2);
        blocked.recv_timeout(timeout).unwrap();
        stream.reset(7).unwrap();
        assert_eq!(rx.recv_timeout(timeout).unwrap(), io::ErrorKind::BrokenPipe);
        write.join().unwrap();
        lock_recover(&inner.buffers).input.push_back(9);
        let mut buf = [0];
        stream.as_ref().read_exact(&mut buf).unwrap();
        assert_eq!(buf, [9]);
    }

    #[test]
    fn reset_only_terminates_write_half_and_preserves_read() {
        let poll = Poll::new().unwrap();
        let wake = Arc::new(Waker::new(poll.registry(), Token(1)).unwrap());
        let inner = StreamInner::new(0, wake);
        let mut stream = RelayStream::new(inner.clone());

        stream.reset(77).unwrap();
        assert_eq!(
            stream.write(b"blocked").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            stream.finish().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        {
            let mut b = lock_recover(&inner.buffers);
            b.input.extend(b"reverse-data");
            b.peer_eof = true;
            inner.changed.notify_all();
        }
        let mut out = Vec::new();
        stream.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"reverse-data");
    }

    #[test]
    fn quiche_directional_stop_before_response_and_reset_before_first_write() {
        use boring::{
            asn1::Asn1Time,
            bn::BigNum,
            ec::{EcGroup, EcKey},
            hash::MessageDigest,
            nid::Nid,
            pkey::PKey,
            ssl::{SslContext, SslMethod, SslVerifyMode},
            x509::{X509Builder, X509NameBuilder},
        };
        use std::net::SocketAddr;

        // Generate an ephemeral self-signed EC cert in memory for the local quiche pair.
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec_key = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec_key).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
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
        let cert = x509.build();

        let make_cfg = |is_server: bool| {
            let mut tls = SslContext::builder(SslMethod::tls()).unwrap();
            if is_server {
                tls.set_certificate(&cert).unwrap();
                tls.set_private_key(&pkey).unwrap();
                tls.set_verify(SslVerifyMode::NONE);
            } else {
                tls.cert_store_mut().add_cert(cert.clone()).unwrap();
            }
            let mut cfg =
                quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, tls).unwrap();
            if !is_server {
                cfg.verify_peer(false);
            }
            cfg.set_application_protos(&[b"test-dir"]).unwrap();
            cfg.set_max_idle_timeout(30_000);
            cfg.set_max_recv_udp_payload_size(1350);
            cfg.set_max_send_udp_payload_size(1200);
            cfg.set_initial_max_data(1_000_000);
            cfg.set_initial_max_stream_data_bidi_local(256 * 1024);
            cfg.set_initial_max_stream_data_bidi_remote(256 * 1024);
            cfg.set_initial_max_streams_bidi(16);
            cfg.set_initial_max_streams_uni(0);
            cfg.enable_pacing(false);
            cfg
        };

        let client_addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let mut client_cfg = make_cfg(false);
        let mut server_cfg = make_cfg(true);

        let mut client = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&[0x11; 16]),
            client_addr,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();

        let mut buf = [0u8; 1500];
        let (n, _) = client.send(&mut buf).unwrap();
        let mut server = quiche::accept(
            &quiche::ConnectionId::from_ref(&[0x22; 16]),
            None,
            server_addr,
            client_addr,
            &mut server_cfg,
        )
        .unwrap();
        server
            .recv(
                &mut buf[..n],
                quiche::RecvInfo {
                    from: client_addr,
                    to: server_addr,
                },
            )
            .unwrap();

        let exchange = |c: &mut quiche::Connection, s: &mut quiche::Connection| {
            let mut scratch = [0u8; 1500];
            for _ in 0..16 {
                let mut moved = false;
                while let Ok((n, _)) = c.send(&mut scratch) {
                    moved = true;
                    let _ = s.recv(
                        &mut scratch[..n],
                        quiche::RecvInfo {
                            from: client_addr,
                            to: server_addr,
                        },
                    );
                }
                while let Ok((n, _)) = s.send(&mut scratch) {
                    moved = true;
                    let _ = c.recv(
                        &mut scratch[..n],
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
        };

        exchange(&mut client, &mut server);
        assert!(client.is_established() && server.is_established());

        let poll = Poll::new().unwrap();
        let wake = Arc::new(Waker::new(poll.registry(), Token(1)).unwrap());

        // --- Subcase 1: Reset BEFORE first write, followed by server reverse write ---
        let c0_inner = StreamInner::new(0, wake.clone());
        let mut c0 = RelayStream::new(c0_inner.clone());
        c0.reset(77).unwrap();

        let c0_alive = c0_inner.pump(&mut client);
        assert!(
            c0_alive,
            "client stream 0 must remain tracked for read half after local reset"
        );
        exchange(&mut client, &mut server);

        let readable: Vec<u64> = server.readable().collect();
        assert!(
            readable.contains(&0),
            "server must observe stream 0 after client reset before first write; readable={readable:?}"
        );

        let s0_inner = StreamInner::new(0, wake.clone());
        let mut s0 = RelayStream::new(s0_inner.clone());
        let s0_alive = s0_inner.pump(&mut server);
        assert!(
            s0_alive,
            "server stream 0 must remain tracked for write half after peer reset"
        );
        let mut tmp = [0u8; 16];
        assert_eq!(
            s0.read(&mut tmp).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        // Reverse write after peer reset must succeed and reach the client!
        s0.write_all(b"reverse-after-reset").unwrap();
        s0.finish().unwrap();
        let _ = s0_inner.pump(&mut server);
        exchange(&mut client, &mut server);
        let _ = c0_inner.pump(&mut client);
        let mut reply = Vec::new();
        c0.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"reverse-after-reset");
        // Both halves complete -> stream can be reaped cleanly.
        assert!(!c0_inner.pump(&mut client));
        assert!(!s0_inner.pump(&mut server));

        // --- Subcase 2: Server STOP_SENDING before sending an early response ---
        let c4_inner = StreamInner::new(4, wake.clone());
        let mut c4 = RelayStream::new(c4_inner.clone());
        c4.write_all(b"partial-req").unwrap();
        assert!(c4_inner.pump(&mut client));
        exchange(&mut client, &mut server);

        let s4_inner = StreamInner::new(4, wake.clone());
        let mut s4 = RelayStream::new(s4_inner.clone());
        assert!(s4_inner.pump(&mut server));
        let mut req_part = [0u8; 11];
        s4.read_exact(&mut req_part).unwrap();
        assert_eq!(&req_part, b"partial-req");

        // Server stops reading BEFORE sending early response.
        s4.stop_reading(42).unwrap();
        assert!(s4_inner.pump(&mut server));
        exchange(&mut client, &mut server);

        // Client pumps STOP_SENDING BEFORE server's response even arrives!
        let c4_alive = c4_inner.pump(&mut client);
        assert!(
            c4_alive,
            "client stream 4 must remain tracked for read half after receiving STOP_SENDING"
        );
        assert_eq!(
            c4.write(b"more-body").unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        // Now server writes the later early response + FIN.
        s4.write_all(b"early-response-413").unwrap();
        s4.finish().unwrap();
        let _ = s4_inner.pump(&mut server);
        exchange(&mut client, &mut server);
        let _ = c4_inner.pump(&mut client);

        let mut early = Vec::new();
        c4.read_to_end(&mut early).unwrap();
        assert_eq!(early, b"early-response-413");
        assert!(!c4_inner.pump(&mut client));
        assert!(!s4_inner.pump(&mut server));

        // --- Subcase 3: Normal Write/Read/FIN preserved ---
        let c8_inner = StreamInner::new(8, wake.clone());
        let mut c8 = RelayStream::new(c8_inner.clone());
        c8.write_all(b"normal-req").unwrap();
        c8.finish().unwrap();
        assert!(c8_inner.pump(&mut client));
        exchange(&mut client, &mut server);

        let s8_inner = StreamInner::new(8, wake);
        let mut s8 = RelayStream::new(s8_inner.clone());
        assert!(s8_inner.pump(&mut server));
        let mut req8 = Vec::new();
        s8.read_to_end(&mut req8).unwrap();
        assert_eq!(req8, b"normal-req");
        s8.write_all(b"normal-resp").unwrap();
        s8.finish().unwrap();
        assert!(!s8_inner.pump(&mut server));
        exchange(&mut client, &mut server);
        let _ = c8_inner.pump(&mut client);
        let mut resp8 = Vec::new();
        c8.read_to_end(&mut resp8).unwrap();
        assert_eq!(resp8, b"normal-resp");
        assert!(!c8_inner.pump(&mut client));
    }
}
