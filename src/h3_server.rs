//! Origin-side standards-compliant HTTP/3 server request/response adapter for
//! admitted connections that negotiate `h3`.
//!
//! Each accepted [`H3OriginRequest`] surfaces parsed HTTP/3 headers, the
//! broker-verified [`AuthContext`] (including authoritative `membership_id`,
//! transport peer context), the per-request [`OAuthDelegation`] for gateway streams,
//! bounded streaming request body reads, prompt-flushing response writes, and
//! immediate stream cancellation visibility.

use crate::{
    error::{Error, Result},
    stream::{lock_recover, wait_recover},
    wire::AuthContext,
};
use mio::Waker;
use quiche::h3::{self, NameValue};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

const MAX_INBOUND_BODY_BYTES: usize = 256 * 1024;
const MAX_OUTBOUND_BODY_BYTES: usize = 256 * 1024;
const H3_INTERNAL_ERROR: u64 = 0x0102;

struct PendingResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
    fin: bool,
}

struct H3StreamState {
    in_buf: VecDeque<u8>,
    in_fin: bool,
    out_head: Option<PendingResponseHead>,
    head_sent: bool,
    out_buf: VecDeque<u8>,
    out_fin: bool,
    out_fin_sent: bool,
    cancelled: bool,
    cancel_reason: Option<String>,
    local_reset: Option<u64>,
    closed: bool,
}

pub(crate) struct H3OriginStreamInner {
    stream_id: u64,
    wake: Arc<Waker>,
    state: Mutex<H3StreamState>,
    in_cv: Condvar,
    out_cv: Condvar,
}

impl H3OriginStreamInner {
    pub(crate) fn new(stream_id: u64, in_fin: bool, wake: Arc<Waker>) -> Arc<Self> {
        Arc::new(Self {
            stream_id,
            wake,
            state: Mutex::new(H3StreamState {
                in_buf: VecDeque::new(),
                in_fin,
                out_head: None,
                head_sent: false,
                out_buf: VecDeque::new(),
                out_fin: false,
                out_fin_sent: false,
                cancelled: false,
                cancel_reason: None,
                local_reset: None,
                closed: false,
            }),
            in_cv: Condvar::new(),
            out_cv: Condvar::new(),
        })
    }

    pub(crate) fn stream_id(&self) -> u64 {
        self.stream_id
    }

    pub(crate) fn mark_in_fin(&self) {
        let mut st = lock_recover(&self.state);
        st.in_fin = true;
        self.in_cv.notify_all();
    }

    pub(crate) fn mark_cancelled(&self, reason: String) {
        let mut st = lock_recover(&self.state);
        st.cancelled = true;
        st.closed = true;
        if st.cancel_reason.is_none() {
            st.cancel_reason = Some(reason);
        }
        self.in_cv.notify_all();
        self.out_cv.notify_all();
    }

    pub(crate) fn pump_recv(&self, conn: &mut quiche::Connection, h3_conn: &mut h3::Connection) {
        let mut scratch = [0u8; 16 * 1024];
        loop {
            let avail = {
                let st = lock_recover(&self.state);
                if st.closed || st.cancelled || st.in_fin {
                    return;
                }
                MAX_INBOUND_BODY_BYTES.saturating_sub(st.in_buf.len())
            };
            if avail == 0 {
                return;
            }
            let to_read = avail.min(scratch.len());
            let Some(buf) = scratch.get_mut(..to_read) else {
                return;
            };
            match h3_conn.recv_body(conn, self.stream_id, buf) {
                Ok(0) => return,
                Ok(n) => {
                    if let Some(chunk) = buf.get(..n) {
                        let mut st = lock_recover(&self.state);
                        st.in_buf.extend(chunk);
                        self.in_cv.notify_all();
                    }
                }
                Err(h3::Error::Done) => return,
                Err(e) => {
                    self.mark_cancelled(format!("h3 recv_body error: {e:?}"));
                    return;
                }
            }
        }
    }

    /// Drives queued response headers and body chunks onto `quiche::h3`.
    /// Returns `false` once the stream is fully finished or cancelled and can be removed.
    pub(crate) fn pump_send(
        &self,
        conn: &mut quiche::Connection,
        h3_conn: &mut h3::Connection,
    ) -> bool {
        let mut st = lock_recover(&self.state);
        if st.cancelled {
            return false;
        }
        if let Some(code) = st.local_reset.take() {
            let _ = conn.stream_shutdown(self.stream_id, quiche::Shutdown::Read, code);
            let _ = conn.stream_shutdown(self.stream_id, quiche::Shutdown::Write, code);
            st.closed = true;
            st.cancelled = true;
            self.in_cv.notify_all();
            self.out_cv.notify_all();
            return false;
        }

        if let Some(head) = st.out_head.take() {
            let status_str = head.status.to_string();
            let mut h3_headers = Vec::with_capacity(1 + head.headers.len());
            h3_headers.push(h3::Header::new(b":status", status_str.as_bytes()));
            for (k, v) in &head.headers {
                let lower = k.to_ascii_lowercase();
                if !lower.starts_with(':') {
                    h3_headers.push(h3::Header::new(lower.as_bytes(), v.as_bytes()));
                }
            }
            match h3_conn.send_response(conn, self.stream_id, &h3_headers, head.fin) {
                Ok(()) => {
                    st.head_sent = true;
                    if head.fin {
                        st.out_fin = true;
                        st.out_fin_sent = true;
                    }
                    self.out_cv.notify_all();
                }
                Err(h3::Error::StreamBlocked) => {
                    st.out_head = Some(head);
                    return true;
                }
                Err(e) => {
                    st.cancelled = true;
                    st.closed = true;
                    st.cancel_reason = Some(format!("h3 send_response error: {e:?}"));
                    self.in_cv.notify_all();
                    self.out_cv.notify_all();
                    return false;
                }
            }
        }

        if st.head_sent && !st.out_fin_sent {
            while !st.out_buf.is_empty() || st.out_fin {
                let (slice_len, is_last_slice, send_res) = {
                    let (a, b) = st.out_buf.as_slices();
                    let (slice, is_last) = if !a.is_empty() {
                        (a, b.is_empty())
                    } else {
                        (b, true)
                    };
                    let fin_now = st.out_fin && is_last;
                    if slice.is_empty() && !fin_now {
                        break;
                    }
                    (
                        slice.len(),
                        fin_now,
                        h3_conn.send_body(conn, self.stream_id, slice, fin_now),
                    )
                };
                match send_res {
                    Ok(written) => {
                        let to_drain = written.min(st.out_buf.len());
                        let _ = st.out_buf.drain(..to_drain);
                        self.out_cv.notify_all();
                        if written < slice_len {
                            break;
                        }
                        if is_last_slice && st.out_buf.is_empty() {
                            st.out_fin_sent = true;
                            break;
                        }
                    }
                    Err(h3::Error::Done) => break,
                    Err(e) => {
                        st.cancelled = true;
                        st.closed = true;
                        st.cancel_reason = Some(format!("h3 send_body error: {e:?}"));
                        self.in_cv.notify_all();
                        self.out_cv.notify_all();
                        return false;
                    }
                }
            }
        }

        !(st.out_fin_sent && st.in_fin)
    }
}

/// Delegation verified by the authenticated HTTP gateway for one stream.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct OAuthDelegation {
    /// OAuth client identifier.
    pub client_id: String,
    /// Space-separated OAuth scope.
    pub scope: String,
    /// Token expiration in Unix seconds.
    pub exp: u64,
}

/// An incoming HTTP/3 request received on an admitted QUIC session.
pub struct H3OriginRequest {
    oauth: Option<OAuthDelegation>,
    method: String,
    path: String,
    scheme: Option<String>,
    authority: Option<String>,
    headers: Vec<(String, String)>,
    admission_id: String,
    auth_context: AuthContext,
    peer_cert_der: Vec<u8>,
    inner: Arc<H3OriginStreamInner>,
}

impl H3OriginRequest {
    pub(crate) fn from_h3_headers(
        raw: &[h3::Header],
        inner: Arc<H3OriginStreamInner>,
        admission_id: String,
        auth_context: AuthContext,
        peer_cert_der: Vec<u8>,
    ) -> Result<Self> {
        let mut method: Option<String> = None;
        let mut path: Option<String> = None;
        let mut scheme: Option<String> = None;
        let mut authority: Option<String> = None;
        let mut headers = Vec::new();
        let gateway = auth_context
            .transport_peer
            .as_ref()
            .is_some_and(|p| p.role == crate::wire::TransportPeerRole::Gateway);
        let mut claims = std::collections::HashMap::new();

        for h in raw {
            let name = std::str::from_utf8(h.name())
                .map_err(|_| Error::Protocol("non-UTF-8 H3 header name".into()))?
                .to_ascii_lowercase();
            let value = std::str::from_utf8(h.value())
                .map_err(|_| Error::Protocol("non-UTF-8 H3 header value".into()))?
                .to_owned();
            match name.as_str() {
                ":method" => method = Some(value),
                ":path" => path = Some(value),
                ":scheme" => scheme = Some(value),
                ":authority" => authority = Some(value),
                "x-tklink-oauth-client-id" | "x-tklink-oauth-exp" | "x-tklink-oauth-scope"
                    if gateway =>
                {
                    if claims.insert(name, value).is_some() {
                        return Err(Error::Protocol("duplicate OAuth request header".into()));
                    }
                }
                other if other.starts_with("x-tklink-") || other.starts_with("x-tk-") => {}
                other if !other.starts_with(':') => headers.push((name, value)),
                _ => {}
            }
        }

        let method = method.ok_or_else(|| Error::Protocol("missing :method header".into()))?;
        let path = path.ok_or_else(|| Error::Protocol("missing :path header".into()))?;

        let oauth = if gateway {
            let missing = || Error::Protocol("invalid gateway OAuth request headers".into());
            Some(OAuthDelegation {
                client_id: claims
                    .remove("x-tklink-oauth-client-id")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(missing)?,
                scope: claims.remove("x-tklink-oauth-scope").ok_or_else(missing)?,
                exp: claims
                    .remove("x-tklink-oauth-exp")
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(missing)?,
            })
        } else {
            None
        };
        Ok(Self {
            oauth,
            method,
            path,
            scheme,
            authority,
            headers,
            admission_id,
            auth_context,
            peer_cert_der,
            inner,
        })
    }

    /// Per-request claims, available only on a gateway-authenticated connection.
    pub fn oauth(&self) -> Option<&OAuthDelegation> {
        self.oauth.as_ref()
    }

    /// Broker-verified layered authentication context for this request (derived from the
    /// authenticated admission, never from client-supplied HTTP headers).
    pub fn auth_context(&self) -> &AuthContext {
        &self.auth_context
    }

    /// The membership of the service (`membership_id`) authorizing this request.
    pub fn membership_id(&self) -> &str {
        &self.auth_context.membership_id
    }

    /// Admission shared by streams on this pooled connection.
    pub fn admission_id(&self) -> &str {
        &self.admission_id
    }

    /// Verified TLS leaf certificate of the connected peer.
    pub fn peer_cert_der(&self) -> &[u8] {
        &self.peer_cert_der
    }

    /// Gateway leaf certificate, or an empty slice for a direct caller.
    pub fn gateway_cert_der(&self) -> &[u8] {
        if self
            .auth_context
            .transport_peer
            .as_ref()
            .is_some_and(|peer| peer.role == crate::wire::TransportPeerRole::Gateway)
        {
            self.peer_cert_der()
        } else {
            &[]
        }
    }

    /// QUIC stream identifier for this HTTP/3 request.
    pub fn stream_id(&self) -> u64 {
        self.inner.stream_id()
    }

    /// HTTP request method (e.g. `"POST"`, `"GET"`, `"DELETE"`).
    pub fn method(&self) -> &str {
        &self.method
    }

    /// Request target path and optional query string (e.g. `"/hello?x=1"`).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// `:scheme` pseudo-header, if present.
    pub fn scheme(&self) -> Option<&str> {
        self.scheme.as_deref()
    }

    /// `:authority` pseudo-header, if present.
    pub fn authority(&self) -> Option<&str> {
        self.authority.as_deref()
    }

    /// Regular lowercase HTTP/3 headers. Read identity from `auth_context()`.
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Returns the first header value matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` if the client or gateway cancelled/reset the stream or closed the session.
    pub fn is_cancelled(&self) -> bool {
        lock_recover(&self.inner.state).cancelled
    }

    /// Reads the next available chunk of the HTTP/3 request body (`0` on EOF).
    pub fn read_body(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut st = lock_recover(&self.inner.state);
        loop {
            if !st.in_buf.is_empty() {
                let mut copied = 0usize;
                while copied < buf.len() {
                    let Some(byte) = st.in_buf.pop_front() else {
                        break;
                    };
                    if let Some(slot) = buf.get_mut(copied) {
                        *slot = byte;
                        copied += 1;
                    }
                }
                let _ = self.inner.wake.wake();
                return Ok(copied);
            }
            if st.in_fin {
                return Ok(0);
            }
            if st.cancelled || st.closed {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    st.cancel_reason
                        .clone()
                        .unwrap_or_else(|| "H3 request stream cancelled".into()),
                ));
            }
            st = wait_recover(&self.inner.in_cv, st);
        }
    }

    /// Reads the complete HTTP/3 request body up to `max_bytes`.
    pub fn read_body_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = self.read_body(&mut chunk).map_err(Error::Io)?;
            if n == 0 {
                return Ok(out);
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(Error::Protocol("H3 request body exceeded max_bytes".into()));
            }
            if let Some(slice) = chunk.get(..n) {
                out.extend_from_slice(slice);
            }
        }
    }

    /// Sends HTTP/3 response status and headers. Set `fin = true` for bodyless responses (e.g. `202`).
    pub fn send_response_headers(
        &self,
        status: u16,
        headers: &[(String, String)],
        fin: bool,
    ) -> Result<()> {
        let mut st = lock_recover(&self.inner.state);
        if st.cancelled || st.closed {
            return Err(Error::Closed(
                st.cancel_reason
                    .clone()
                    .unwrap_or_else(|| "H3 stream cancelled".into()),
            ));
        }
        if st.head_sent || st.out_head.is_some() {
            return Err(Error::Protocol(
                "H3 response headers already queued on stream".into(),
            ));
        }
        // Drop may run before the driver sends this header-only response.
        // Mark FIN queued now, just as write_body does for a final DATA frame.
        st.out_fin = fin;
        st.out_head = Some(PendingResponseHead {
            status,
            headers: headers.to_vec(),
            fin,
        });
        drop(st);
        let _ = self.inner.wake.wake();
        Ok(())
    }

    /// Queues response body bytes (JSON or SSE event chunk) and immediately wakes the QUIC
    /// driver so chunks flush promptly. Blocks under bounded backpressure when full.
    pub fn write_body(&self, mut data: &[u8], fin: bool) -> Result<()> {
        let mut st = lock_recover(&self.inner.state);
        if !st.head_sent && st.out_head.is_none() {
            return Err(Error::Protocol(
                "send_response_headers must be called before write_body".into(),
            ));
        }
        while !data.is_empty() {
            if st.cancelled || st.closed {
                return Err(Error::Closed(
                    st.cancel_reason
                        .clone()
                        .unwrap_or_else(|| "H3 stream cancelled".into()),
                ));
            }
            let room = MAX_OUTBOUND_BODY_BYTES.saturating_sub(st.out_buf.len());
            if room == 0 {
                let (next_st, _) = self
                    .inner
                    .out_cv
                    .wait_timeout(st, Duration::from_millis(50))
                    .unwrap_or_else(|e| e.into_inner());
                st = next_st;
                continue;
            }
            let take = room.min(data.len());
            if let Some(head) = data.get(..take) {
                st.out_buf.extend(head);
            }
            data = data.get(take..).unwrap_or(&[]);
            let _ = self.inner.wake.wake();
        }
        if fin {
            st.out_fin = true;
            let _ = self.inner.wake.wake();
        }
        Ok(())
    }

    /// Marks the end of the HTTP/3 response stream (`fin = true`) and wakes the driver.
    pub fn finish(&self) -> Result<()> {
        self.write_body(&[], true)
    }

    /// Cancels/resets the HTTP/3 stream with `error_code` (defaults to `H3_INTERNAL_ERROR` if 0).
    pub fn reset(&self, error_code: u64) {
        let mut st = lock_recover(&self.inner.state);
        if !st.closed {
            st.local_reset = Some(if error_code == 0 {
                H3_INTERNAL_ERROR
            } else {
                error_code
            });
            drop(st);
            let _ = self.inner.wake.wake();
        }
    }
}

impl Drop for H3OriginRequest {
    fn drop(&mut self) {
        let mut st = lock_recover(&self.inner.state);
        if !st.closed && !st.cancelled && !st.out_fin && !st.out_fin_sent {
            st.local_reset = Some(H3_INTERNAL_ERROR);
            drop(st);
            let _ = self.inner.wake.wake();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn delegation_headers_require_gateway_transport_and_a_single_complete_set() {
        let poll = mio::Poll::new().unwrap();
        let wake = Arc::new(Waker::new(poll.registry(), mio::Token(1)).unwrap());
        let parse = |role: &str, headers: &[h3::Header]| {
            let ctx = serde_json::from_value(serde_json::json!({
                "service":"service", "membership_id":"member", "subject_id":"user",
                "auth_method": if role=="gateway" {"oauth"} else {"mtls"},
                "subject_kind": if role=="gateway" {"oauth_user"} else {"principal"},
                "transport_peer":{"role":role, "spki_sha256":"ab".repeat(32)}
            }))
            .unwrap();
            H3OriginRequest::from_h3_headers(
                headers,
                H3OriginStreamInner::new(0, true, wake.clone()),
                "route".into(),
                ctx,
                vec![],
            )
        };
        let mut headers = vec![
            h3::Header::new(b":method", b"GET"),
            h3::Header::new(b":path", b"/"),
            h3::Header::new(b"x-tklink-oauth-client-id", b"https://example.com/client"),
            h3::Header::new(b"x-tklink-oauth-scope", b"http offline_access"),
        ];
        assert!(parse("gateway", &headers).is_err());
        headers.push(h3::Header::new(b"x-tklink-oauth-exp", b"2000000000"));
        let native = parse("caller", &headers).unwrap();
        assert!(native.oauth().is_none() && native.headers().is_empty());
        let gateway = parse("gateway", &headers).unwrap();
        assert_eq!(gateway.oauth().unwrap().exp, 2_000_000_000);
        assert!(gateway.headers().is_empty());
        headers.push(h3::Header::new(b"x-tklink-oauth-exp", b"2000000001"));
        assert!(parse("gateway", &headers).is_err());
    }
}
