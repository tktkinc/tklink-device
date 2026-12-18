//! On-demand recovery for outbound peers sharing one device binding.
use super::{
    AdmissionSession, DeviceConfig, DeviceEndpoint, DialOptions, Error, RelayStream, Result,
    lock_recover, normalize_service_id, random_bytes, unique_capabilities,
};
use std::{
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// One caller identity and one shared broker connection. Clones share the
/// connection and serialize its replacement, even when several peers wake up.
#[derive(Clone)]
pub struct DeviceClient {
    early_bind: bool,
    config: Arc<DeviceConfig>,
    current: Arc<Mutex<Option<Arc<DeviceEndpoint>>>>,
}

impl DeviceClient {
    /// No network activity until the first call to endpoint or connect.
    pub fn new(config: DeviceConfig) -> Self {
        Self {
            early_bind: true,
            config: Arc::new(config),
            current: Default::default(),
        }
    }

    /// Allow 0-RTT HTTP/3 setup and binding on future reconnects (default true).
    /// Disabling early binding still permits TLS ticket resumption.
    pub fn with_early_bind(mut self, enabled: bool) -> Self {
        self.early_bind = enabled;
        self
    }

    /// Reuse the current binding or open one using the last scoped TLS ticket.
    /// An endpoint obtained here belongs to all peers. Closing it disconnects
    /// them all. Origin registrations and listeners are application-owned.
    pub fn endpoint(&self) -> Result<Arc<DeviceEndpoint>> {
        let mut current = lock_recover(&self.current);
        if let Some(endpoint) = &*current {
            if !endpoint.is_closed() {
                return Ok(endpoint.clone());
            }
        }
        let ticket = current
            .as_ref()
            .and_then(|ep| ep.control_session_ticket())
            .map(|t| t.with_early_bind(self.early_bind));
        let endpoint = Arc::new(DeviceEndpoint::connect_with_session_ticket(
            (*self.config).clone(),
            ticket,
        )?);
        *current = Some(endpoint.clone());
        Ok(endpoint)
    }

    /// Open an independent logical connection. Keep this handle across sleep.
    pub fn connect(&self, service_id: &str, alpn: &[u8]) -> Result<PeerConnection> {
        self.connect_with_options(service_id, alpn, DialOptions::default())
    }

    /// Keep these dial options, including the path strategy, across reconnects.
    pub fn connect_with_options(
        &self,
        service_id: &str,
        alpn: &[u8],
        options: DialOptions,
    ) -> Result<PeerConnection> {
        self.connect_with_options_and_capabilities(service_id, alpn, options, &[])
    }

    /// Require all listed capabilities on every admission for this peer,
    /// including reconnects and additional sessions.
    pub fn connect_with_capabilities(
        &self,
        service_id: &str,
        alpn: &[u8],
        required: &[&str],
    ) -> Result<PeerConnection> {
        self.connect_with_options_and_capabilities(
            service_id,
            alpn,
            DialOptions::default(),
            required,
        )
    }

    /// Keep both the dial options and the required capabilities across reconnects.
    pub fn connect_with_options_and_capabilities(
        &self,
        service_id: &str,
        alpn: &[u8],
        options: DialOptions,
        required: &[&str],
    ) -> Result<PeerConnection> {
        let service = normalize_service_id(service_id)?;
        if alpn.is_empty() || alpn.len() > 255 {
            return Err(Error::InvalidConfig("ALPN must be 1 to 255 bytes".into()));
        }
        let endpoint = self.endpoint()?;
        let required = unique_capabilities(required);
        let admission = endpoint
            .start_admission(&service, None, required.clone())?
            .wait()?;
        let session = endpoint.dial_with_options(&admission, alpn, options.clone())?;
        Ok(PeerConnection {
            required,
            options,
            client: self.clone(),
            service,
            alpn: alpn.to_vec(),
            session,
        })
    }
}

/// A caller's service and ALPN across successive authenticated peer sessions.
/// Applications own stream reconstruction. No application bytes are replayed.
pub struct PeerConnection {
    required: Vec<String>,
    options: DialOptions,
    client: DeviceClient,
    service: String,
    alpn: Vec<u8>,
    session: AdmissionSession,
}

impl PeerConnection {
    /// Inspect the last session without opening a connection or sending packets.
    pub fn current(&self) -> &AdmissionSession {
        &self.session
    }

    /// Return the live session or reconnect only this peer after a known close.
    /// A silent network failure may take time to detect. Use reconnect when the
    /// application already knows the old path has failed.
    pub fn session(&mut self) -> Result<&AdmissionSession> {
        if self.session.is_closed() {
            return self.reconnect();
        }
        Ok(&self.session)
    }

    /// Obtain a new admission and mutually authenticate a new peer connection.
    /// A failed attempt leaves the previous session in place for inspection.
    pub fn reconnect(&mut self) -> Result<&AdmissionSession> {
        self.replace_session(&[])?;
        Ok(&self.session)
    }

    fn replace_session(&mut self, prefix: &[u8]) -> Result<()> {
        // Detach first so late updates or closure of the old QUIC connection
        // cannot overwrite state from its replacement.
        let observers = self.session.shared.observers.take_peer();
        let result = self.dial(prefix).map(|session| self.session = session);
        self.session.attach_watchers(observers);
        result
    }

    /// Open another independent connection without closing this one. Offers
    /// the current peer ticket once and obtains a new admission and stream IDs.
    pub fn connect_another(&self) -> Result<Self> {
        self.another(&[])
    }

    /// Open another connection and start its first bidirectional stream.
    /// Only supply replay-safe bytes. If no ticket is available or accepted,
    /// send the prefix after a full handshake on the new connection.
    pub fn connect_another_with_early_data(&self, prefix: &[u8]) -> Result<(Self, RelayStream)> {
        self.check_prefix(prefix)?;
        let peer = self.another(prefix)?;
        let stream = peer.finish_prefix(prefix)?;
        Ok((peer, stream))
    }

    fn another(&self, prefix: &[u8]) -> Result<Self> {
        Ok(Self {
            required: self.required.clone(),
            options: self.options.clone(),
            client: self.client.clone(),
            service: self.service.clone(),
            alpn: self.alpn.clone(),
            session: self.dial(prefix)?,
        })
    }

    fn dial(&self, prefix: &[u8]) -> Result<AdmissionSession> {
        let endpoint = self.client.endpoint()?;
        let admission = endpoint
            .start_admission(&self.service, None, self.required.clone())?
            .wait()?;
        let plan = DialPlan {
            ticket: self
                .session
                .shared
                .ticket
                .get()
                .and_then(|slot| lock_recover(slot).take()),
            prefix: Zeroizing::new(prefix.to_vec()),
            options: self.options.clone(),
        };
        endpoint.dial_plan(&admission, &self.alpn, plan)
    }

    /// Open a bidirectional stream with a replay-safe prefix (1..=1024 bytes).
    /// A closed peer can send this prefix in 0-RTT. A live peer, missing
    /// ticket or full handshake uses ordinary stream data. Callers must allow
    /// duplicate delivery across attempts, including direct-to-relay retries.
    pub fn open_stream_with_early_data(&mut self, prefix: &[u8]) -> Result<RelayStream> {
        self.check_prefix(prefix)?;
        if self.session.is_closed() {
            self.replace_session(prefix)?;
        }
        self.finish_prefix(prefix)
    }

    fn check_prefix(&self, prefix: &[u8]) -> Result<()> {
        if prefix.is_empty() || prefix.len() > 1024 || self.alpn == b"h3" {
            return Err(Error::InvalidConfig(
                "expected 1..=1024 bytes for a raw peer stream".into(),
            ));
        }
        Ok(())
    }

    fn finish_prefix(&self, prefix: &[u8]) -> Result<RelayStream> {
        let early = lock_recover(&self.session.shared.early_stream).take();
        if let Some((mut stream, sent)) = early {
            if let Some(rest) = prefix.get(sent..) {
                stream.write_all(rest)?;
            }
            return Ok(stream);
        }
        let mut stream = self.session.open_stream()?;
        stream.write_all(prefix)?;
        Ok(stream)
    }
}

// Only this process can open tickets. Use a fresh secret after restart or
// rotation. A different origin will gracefully perform a full handshake.
pub(super) fn ticket_key(
    leaf: &[u8],
    caller: &[u8; 32],
    service: &str,
    membership: &str,
    alpns: &[&[u8]],
) -> Result<Zeroizing<[u8; 48]>> {
    type Secret = (Instant, Zeroizing<[u8; 32]>);
    static SECRET: Mutex<Option<Secret>> = Mutex::new(None);
    let mut epoch = lock_recover(&SECRET);
    if epoch
        .as_ref()
        .is_none_or(|(since, _)| since.elapsed() >= Duration::from_secs(86400))
    {
        *epoch = Some((Instant::now(), Zeroizing::new(random_bytes()?)));
    }
    let (_, key) = epoch
        .as_ref()
        .ok_or_else(|| Error::Tls("no peer ticket key".into()))?;
    let key = key.clone();
    drop(epoch);
    let mut info = b"tklink-peer-ticket-v1".to_vec();
    for field in [
        leaf,
        caller.as_slice(),
        service.as_bytes(),
        membership.as_bytes(),
    ]
    .into_iter()
    .chain(alpns.iter().copied())
    {
        info.extend_from_slice(&(field.len() as u64).to_be_bytes());
        info.extend_from_slice(field);
    }
    let mut out = Zeroizing::new([0; 48]);
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        info.push(i as u8);
        let bytes = Zeroizing::new(crate::tls::hmac_sha256(&key, &info)?);
        for (dst, src) in chunk.iter_mut().zip(bytes.iter()) {
            *dst = *src;
        }
        info.pop();
    }
    Ok(out)
}

pub(super) struct PeerTicket {
    pub(super) origin: [u8; 32],
    pub(super) bytes: Zeroizing<Vec<u8>>,
}

pub(super) struct DialPlan {
    pub(super) options: DialOptions,
    // A plan belongs to one logical peer, with fixed service, ALPN and
    // local identity. The fresh admission must also name the same origin key.
    pub(super) ticket: Option<PeerTicket>,
    pub(super) prefix: Zeroizing<Vec<u8>>,
}

impl std::ops::Deref for DialPlan {
    type Target = DialOptions;
    fn deref(&self) -> &Self::Target {
        &self.options
    }
}

impl From<DialOptions> for DialPlan {
    fn from(options: DialOptions) -> Self {
        Self {
            options,
            ticket: None,
            prefix: Zeroizing::new(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_scope_tracks_the_authorized_peer_and_protocol() -> Result<()> {
        let caller = [7; 32];
        let protocols = &[b"raw".as_slice(), b"h3"];
        let key = ticket_key(b"cert", &caller, "device", "membership", protocols)?;
        assert!(key == ticket_key(b"cert", &caller, "device", "membership", protocols)?);
        assert!(key != ticket_key(b"other", &caller, "device", "membership", protocols)?);
        assert!(key != ticket_key(b"cert", &[8; 32], "device", "membership", protocols)?);
        assert!(key != ticket_key(b"cert", &caller, "other", "membership", protocols)?);
        assert!(key != ticket_key(b"cert", &caller, "device", "other", protocols)?);
        assert!(key != ticket_key(b"cert", &caller, "device", "membership", &[b"rawh3"])?);
        Ok(())
    }
}
