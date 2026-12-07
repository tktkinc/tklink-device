//! Runnable single-service Tk Link origin demonstrating dual-accept on ONE `DeviceEndpoint`,
//! with one service UUID and one `serve_service(service_id)` registration. Enable OAuth
//! on the intended user grant with `allowed_auth_methods: ["mtls", "oauth"]`.
//!
//! 1. Service-scoped HTTP/3 request listener (`endpoint.listen_http3(&service_id)?`) handling
//!    gateway-terminated OAuth HTTP/3 requests (`H3OriginRequest`) with per-request
//!    `service_grant_id` + layered `AuthContext` and streaming bodies (no per-session accept loop
//!    and no app TLS layer to implement).
//! 2. Concurrent peer E2E mTLS QUIC sessions (`endpoint.accept_session()?`) on the exact same
//!    service and device transport, preserving `service_grant_id` + `AuthContext` on every `RelayStream`
//!    without touching opaque stream bytes.
//! 3. Ordered control/consent notices (`endpoint.accept_notice_timeout(...)`) for
//!    `OAuthAuthorized`, `Admitted`, and `Cancelled` events.
//!
//! Usage:
//!   TKLINK_BROKER_ADDR=127.0.0.1:4120 \
//!   TKLINK_BROKER_HOST=devices.tktk.test \
//!   TKLINK_SERVICE_ID=<service-uuid> \
//!   TKLINK_ORIGIN_CERT=/path/to/origin.pem \
//!   TKLINK_ORIGIN_KEY=/path/to/origin.key \
//!   TKLINK_CA_CERT=/path/to/ca.pem \
//!   cargo run --example oauth_http_origin

use std::{
    env,
    io::{Read, Write},
    net::SocketAddr,
    sync::Arc,
    thread,
    time::Duration,
};
use tklink_device::{
    AdmissionNotice, AdmissionSession, DeviceConfig, DeviceEndpoint, DeviceTimeouts,
    H3OriginRequest, TlsIdentity, TrustRoots,
};

fn env_var(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("missing required environment variable {name}"))
}

fn handle_http_request(mut req: H3OriginRequest) {
    let auth = req.auth_context().clone();
    let body = req.read_body_to_end(1024 * 1024).unwrap_or_default();
    let payload = serde_json::json!({
        "method": req.method(),
        "path": req.path(),
        "service_grant_id": req.service_grant_id(),
        "auth_context": auth,
        "echo_body": String::from_utf8_lossy(&body),
    });
    let bytes = payload.to_string().into_bytes();
    let headers = vec![
        ("content-type".to_owned(), "application/json".to_owned()),
        ("content-length".to_owned(), bytes.len().to_string()),
    ];
    if req.send_response_headers(200, &headers, false).is_ok() {
        let _ = req.write_body(&bytes, true);
    }
}

fn handle_peer_e2e_session(session: AdmissionSession) {
    while let Ok(Some(mut stream)) = session.accept_stream() {
        let grant_id = stream.service_grant_id().unwrap_or("<none>").to_owned();
        let mut buf = Vec::new();
        if stream.read_to_end(&mut buf).is_ok() {
            eprintln!(
                "peer_e2e stream {} authorized by service_grant_id={} ({} bytes)",
                stream.id(),
                grant_id,
                buf.len()
            );
            let _ = stream.write_all(&buf);
            let _ = stream.finish();
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let broker_addr: SocketAddr = env_var("TKLINK_BROKER_ADDR")?.parse()?;
    let broker_server_name = env_var("TKLINK_BROKER_HOST")?;
    let service_id = env_var("TKLINK_SERVICE_ID")?;
    let cert_pem = std::fs::read(env_var("TKLINK_ORIGIN_CERT")?)?;
    let key_pem = std::fs::read(env_var("TKLINK_ORIGIN_KEY")?)?;
    let broker_trust = match env::var("TKLINK_CA_CERT") {
        Ok(path) => TrustRoots::from_pem_file(path)?,
        Err(_) => TrustRoots::WebPkiRoots,
    };

    let endpoint = Arc::new(DeviceEndpoint::connect(DeviceConfig {
        device_service_id: service_id.clone(),
        broker_addr,
        broker_server_name,
        broker_trust,
        device_identity: TlsIdentity::from_pem(&cert_pem, &key_pem)?,
        serving_identity: None,
        inner_alpns: vec![b"h3".to_vec(), b"tk-demo/1".to_vec()],
        authorizer: None,
        handshake_verifier: None,
        max_pending_attempts: 64,
        max_sessions: 256,
        timeouts: DeviceTimeouts::default(),
    })?);

    // One ordinary registration serves BOTH gateway HTTP/3 and peer E2E QUIC.
    let reg = endpoint.serve_service(&service_id)?;
    eprintln!(
        "serving service={} on {} (ordinary serve_service, no extra opt-in)",
        reg.service_id, reg.endpoint
    );

    // Consumer 1: local service-scoped HTTP/3 request listener for OAuth gateway requests.
    let h3_listener = endpoint.listen_http3(&service_id)?;
    thread::spawn(move || {
        while let Ok(Some(req)) = h3_listener.accept() {
            thread::spawn(move || handle_http_request(req));
        }
    });

    // Optional observer: ordered control/consent notices (`OAuthAuthorized`, `Admitted`, `Cancelled`).
    let notices_ep = endpoint.clone();
    thread::spawn(move || {
        loop {
            match notices_ep.accept_notice_timeout(Duration::from_secs(30)) {
                Ok(Some(AdmissionNotice::OAuthAuthorized(n))) => {
                    eprintln!(
                        "notice[{}] oauth_authorized service_grant_id={} sub={:?} client_id={:?}",
                        n.seq,
                        n.service_grant_id,
                        n.auth_context.oauth.as_ref().map(|o| o.sub.as_str()),
                        n.auth_context.oauth.as_ref().map(|o| o.client_id.as_str()),
                    );
                }
                Ok(Some(AdmissionNotice::InviteRedeemed(n))) => {
                    eprintln!(
                        "invite {} redeemed for service {} grant {}",
                        n.invite.id, n.service_id, n.service_grant_id
                    );
                }
                Ok(Some(AdmissionNotice::Admitted(n))) => {
                    eprintln!(
                        "notice[{}] admitted mode={:?} service_grant_id={} subject={}:{}",
                        n.seq,
                        n.session_mode,
                        n.service_grant_id,
                        n.auth_context.subject_id,
                        n.admission_id
                    );
                }
                Ok(Some(AdmissionNotice::Cancelled(n))) => {
                    eprintln!(
                        "notice[{}] cancelled admission={} service_grant_id={} reason={}",
                        n.seq, n.admission_id, n.service_grant_id, n.reason
                    );
                }
                Ok(Some(AdmissionNotice::Unknown(n))) => {
                    // A type newer than this SDK: the whole JSON object is in `n.body`.
                    eprintln!("notice[{}] {} (untyped)", n.seq, n.kind);
                }
                // `AdmissionNotice` is non-exhaustive; a future typed variant lands here.
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => continue,
            }
        }
    });

    // Consumer 2: concurrent peer E2E mTLS QUIC sessions on the exact same service & UDP socket.
    while let Some(session) = endpoint.accept_session()? {
        thread::spawn(move || handle_peer_e2e_session(session));
    }

    Ok(())
}
