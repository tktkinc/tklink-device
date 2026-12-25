//! A cancellable route request. Only one unread heartbeat and one final result
//! can be queued, even if the caller leaves the request pending indefinitely.
use std::{
    sync::Mutex,
    task::{Context, Poll, Waker as TaskWaker},
};

use super::{
    Admission, Arc, AtomicBool, Duration, Error, MAX_CONTROL_BODY, Ordering, Result, Waker, mpsc,
};
#[derive(Default)]
struct Progress {
    unread: AtomicBool,
    cancelled: AtomicBool,
    consumer: Mutex<Option<TaskWaker>>,
}

impl Progress {
    fn take_consumer(&self) -> Option<TaskWaker> {
        self.consumer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    fn notify(&self) {
        if let Some(wake) = self.take_consumer() {
            wake.wake();
        }
    }
}

/// One update from a pending membership route request.
#[derive(Debug)]
pub enum AdmissionUpdate {
    /// The broker is still waiting for a validated origin path.
    Waiting,
    /// The route is ready for peer dialing.
    Admitted(Box<Admission>),
}

/// Drop this handle to stop waiting and cancel just this HTTP/3 stream.
pub struct AdmissionRequest {
    rx: mpsc::Receiver<Result<AdmissionUpdate>>,
    progress: Arc<Progress>,
    wake: Arc<Waker>,
}

#[derive(Clone)]
pub(super) struct AdmissionReply(Arc<ReplySender>);

struct ReplySender {
    tx: Option<mpsc::SyncSender<Result<AdmissionUpdate>>>,
    progress: Arc<Progress>,
}

impl Drop for ReplySender {
    fn drop(&mut self) {
        // Publish disconnection before waking the consumer.
        drop(self.tx.take());
        self.progress.notify();
    }
}

impl AdmissionRequest {
    pub(super) fn new(wake: Arc<Waker>) -> (Self, AdmissionReply) {
        let (tx, rx) = mpsc::sync_channel(2);
        let progress = Arc::new(Progress::default());
        let reply = AdmissionReply(Arc::new(ReplySender {
            tx: Some(tx),
            progress: progress.clone(),
        }));
        (Self { rx, progress, wake }, reply)
    }

    /// Cancel this pending HTTP/3 stream. Dropping the request does the same.
    pub fn cancel(self) {
        drop(self);
    }

    /// Wait for one update. A local timeout leaves the request pending.
    pub fn next_update(&mut self, timeout: Duration) -> Result<Option<AdmissionUpdate>> {
        match self.rx.recv_timeout(timeout) {
            Ok(Ok(AdmissionUpdate::Waiting)) => {
                self.progress.unread.store(false, Ordering::Release);
                Ok(Some(AdmissionUpdate::Waiting))
            }
            Ok(result) => result.map(Some),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(Error::Closed("admission stream ended".into()))
            }
        }
    }

    /// Take the next update or register the caller's waker for progress,
    /// completion, or stream closure. A pending request remains cancellable
    /// by dropping it or calling [Self::cancel].
    pub fn poll_update(&mut self, cx: &mut Context<'_>) -> Poll<Result<AdmissionUpdate>> {
        let next_waker = cx.waker().clone();
        let mut consumer = self
            .progress
            .consumer
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let result = match self.rx.try_recv() {
            Ok(result) => {
                if matches!(result, Ok(AdmissionUpdate::Waiting)) {
                    self.progress.unread.store(false, Ordering::Release);
                }
                Poll::Ready(result)
            }
            Err(mpsc::TryRecvError::Empty) => Poll::Pending,
            Err(mpsc::TryRecvError::Disconnected) => {
                Poll::Ready(Err(Error::Closed("admission stream ended".into())))
            }
        };
        let previous = if result.is_pending() {
            consumer.replace(next_waker)
        } else {
            consumer.take()
        };
        drop(consumer);
        drop(previous);
        result
    }

    /// Wait until admission succeeds or the broker or connection returns an error.
    pub fn wait(self) -> Result<Admission> {
        for result in &self.rx {
            if let AdmissionUpdate::Admitted(route) = result? {
                return Ok(*route);
            }
        }
        Err(Error::Closed("admission stream ended".into()))
    }
}

impl Drop for AdmissionRequest {
    fn drop(&mut self) {
        // Mark cancellation before waking the I/O loop.
        self.progress.cancelled.store(true, Ordering::Release);
        drop(self.progress.take_consumer());
        let _ = self.wake.wake();
    }
}

impl AdmissionReply {
    pub(super) fn cancelled(&self) -> bool {
        self.0.progress.cancelled.load(Ordering::Acquire)
    }

    pub(super) fn send(&self, result: Result<Admission>) {
        self.send_update(result.map(|a| AdmissionUpdate::Admitted(Box::new(a))));
    }

    fn send_update(&self, update: Result<AdmissionUpdate>) {
        if self
            .0
            .tx
            .as_ref()
            .expect("live admission sender")
            .try_send(update)
            .is_ok()
        {
            self.0.progress.notify();
        }
    }

    // Consume whole heartbeat lines. Keep only the partial line or final
    // record for validation on FIN. Never buffer the history of a long wait.
    pub(super) fn buffer(&self, body: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
        for part in chunk.split_inclusive(|b| *b == b'\n') {
            if body.len() + part.len() > MAX_CONTROL_BODY || body.ends_with(b"\n") {
                return Err(Error::Protocol("invalid admission stream framing".into()));
            }
            body.extend_from_slice(part);
            if body.ends_with(b"\n") {
                let record: serde_json::Value =
                    serde_json::from_slice(body).map_err(|e| Error::Protocol(e.to_string()))?;
                match record.get("status").and_then(|s| s.as_str()) {
                    Some("waiting") => {
                        if !self.0.progress.unread.swap(true, Ordering::AcqRel) {
                            self.send_update(Ok(AdmissionUpdate::Waiting));
                        }
                        body.clear();
                    }
                    Some("admitted" | "error") => {}
                    _ => return Err(Error::Protocol("unknown admission record".into())),
                }
            }
        }
        Ok(())
    }
}

pub(super) fn rejection(
    status: u16,
    code: Option<String>,
    message: Option<String>,
    body: &[u8],
) -> Error {
    if status == 409 && code.as_deref() == Some("capabilities_unavailable") {
        #[derive(serde::Deserialize)]
        struct Alternatives {
            supported: Vec<String>,
            combinations: Vec<Vec<String>>,
        }
        return match serde_json::from_slice::<Alternatives>(body) {
            Ok(Alternatives {
                supported,
                combinations,
            }) => Error::CapabilitiesUnavailable {
                supported,
                combinations,
            },
            Err(e) => Error::Protocol(format!("invalid capability alternatives: {e}")),
        };
    }
    Error::BrokerRejected {
        status,
        code,
        message,
    }
}

// Older brokers ignore unknown JSON fields. Require acknowledgement before
// using a constrained registration or route.
pub(super) fn check_capabilities(body: &[u8], field: &str, expected: &[String]) -> Result<()> {
    if expected.is_empty() {
        return Ok(());
    }
    let response: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| Error::Protocol(e.to_string()))?;
    if response.get(field) != Some(&serde_json::json!(expected)) {
        return Err(Error::Protocol(format!(
            "broker did not acknowledge {field}"
        )));
    }
    Ok(())
}

pub(super) fn final_record(body: &[u8]) -> Result<Vec<u8>> {
    #[derive(serde::Deserialize)]
    #[serde(tag = "status", rename_all = "lowercase")]
    enum Record {
        Admitted { admission: serde_json::Value },
        Error { http_status: u16, code: String },
    }
    if !body.ends_with(b"\n") {
        return Err(Error::Protocol("truncated admission stream".into()));
    }
    match serde_json::from_slice(body).map_err(|e| Error::Protocol(e.to_string()))? {
        Record::Admitted { admission } => {
            serde_json::to_vec(&admission).map_err(|e| Error::Protocol(e.to_string()))
        }
        Record::Error { http_status, code } => Err(rejection(http_status, Some(code), None, body)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::{sync::atomic::AtomicUsize, task::Wake};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn poll_update_wakes_for_heartbeat_and_final_result() {
        let (mut request, reply) = channel();
        let count = Arc::new(WakeCount::default());
        let waker = TaskWaker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(request.poll_update(&mut cx).is_pending());
        reply
            .buffer(&mut vec![], b"{\"status\":\"waiting\"}\n")
            .unwrap();
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            request.poll_update(&mut cx),
            Poll::Ready(Ok(AdmissionUpdate::Waiting))
        ));
        assert!(request.poll_update(&mut cx).is_pending());
        reply.send(Err(Error::Closed("finished".into())));
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
        assert!(
            matches!(request.poll_update(&mut cx), Poll::Ready(Err(Error::Closed(message))) if message == "finished")
        );
    }

    #[test]
    fn poll_update_wakes_when_last_producer_drops() {
        let (mut request, reply) = channel();
        let last = reply.clone();
        let count = Arc::new(WakeCount::default());
        let waker = TaskWaker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(request.poll_update(&mut cx).is_pending());
        drop(reply);
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
        drop(last);
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            request.poll_update(&mut cx),
            Poll::Ready(Err(Error::Closed(_)))
        ));
    }

    #[test]
    fn dropping_pending_request_releases_its_waker() {
        let (mut request, reply) = channel();
        let count = Arc::new(WakeCount::default());
        let task = Arc::downgrade(&count);
        let waker = TaskWaker::from(count);
        assert!(
            request
                .poll_update(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(waker);
        assert!(task.upgrade().is_some());
        request.cancel();
        assert!(reply.cancelled());
        assert!(task.upgrade().is_none());
    }

    #[test]
    fn constrained_requests_require_broker_acknowledgement() {
        for field in ["required_capabilities", "capabilities"] {
            assert!(check_capabilities(b"{}", field, &[]).is_ok());
            assert!(check_capabilities(b"{}", field, &["a".into()]).is_err());
            let body = serde_json::json!({(field): ["b"]}).to_string();
            assert!(check_capabilities(body.as_bytes(), field, &["a".into()]).is_err());
            assert!(check_capabilities(body.as_bytes(), field, &["b".into()]).is_ok());
        }
    }

    fn channel() -> (AdmissionRequest, AdmissionReply) {
        let poll = mio::Poll::new().unwrap();
        AdmissionRequest::new(Arc::new(
            Waker::new(poll.registry(), mio::Token(1)).unwrap(),
        ))
    }

    #[test]
    fn endless_fragmented_waits_coalesce_and_leave_room_for_completion() {
        let (mut request, reply) = channel();
        let mut body = Vec::new();
        let waits = b"{\"status\":\"waiting\"}\n".repeat(10_000);
        for chunk in waits.chunks(13) {
            reply.buffer(&mut body, chunk).unwrap();
        }
        assert!(body.is_empty());
        reply.buffer(&mut body, b"{\"status\":\"waiting\"}\n{\"status\":\"error\",\"http_status\":401,\"code\":\"unauthorized\"}\n").unwrap();
        reply.send(Err(final_record(&body).unwrap_err()));
        assert!(matches!(
            request.next_update(Duration::ZERO),
            Ok(Some(AdmissionUpdate::Waiting))
        ));
        assert!(matches!(
            request.next_update(Duration::ZERO),
            Err(Error::BrokerRejected { status: 401, .. })
        ));
        drop(request);
        assert!(reply.cancelled());
    }

    #[test]
    fn malformed_or_incomplete_records_fail_the_request() {
        let (_request, reply) = channel();
        assert!(final_record(b"").is_err());
        assert!(final_record(b"{\"status\":\"admitted\"}").is_err());
        assert!(reply.buffer(&mut vec![], b"bad\n").is_err());
        assert!(
            reply
                .buffer(&mut vec![], &vec![0; MAX_CONTROL_BODY + 1])
                .is_err()
        );
        assert!(
            reply
                .buffer(&mut vec![], b"{\"status\":\"admitted\"}\n{}\n")
                .is_err()
        );
    }
}
