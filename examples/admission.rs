//! Serve and dial peer QUIC with the SDK’s automatic device transport selection.
//!
//! Run an origin with a registered certificate and an owned device service. Grant the
//! caller access to the service before dialing.
//! ```sh
//! cargo run --example admission -- serve \
//!   --broker 127.0.0.1:443 \
//!   --broker-sni devices.tktk.link \
//!   --broker-ca /path/to/broker-ca.pem \
//!   --cert /path/to/origin.crt \
//!   --key /path/to/origin.key \
//!   --device-service <service-uuid> \
//!   --alpn my-app/1 \
//!   --service <service-uuid>
//! ```
//!
//! Run a caller admitting and dialing a service (direct-first with fresh relayed fallback):
//! ```sh
//! cargo run --example admission -- dial \
//!   --broker 127.0.0.1:443 \
//!   --broker-sni devices.tktk.link \
//!   --broker-ca /path/to/broker-ca.pem \
//!   --cert /path/to/caller.crt \
//!   --key /path/to/caller.key \
//!   --device-service <own-service-uuid> \
//!   --alpn my-app/1 \
//!   --service <service-uuid> \
//!   --strategy direct-first \
//!   --message "hello native admission"
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    env,
    io::{Read, Write},
    net::SocketAddr,
    process, thread,
};
use tklink_device::{
    DeviceConfig, DeviceEndpoint, DeviceTimeouts, DialOptions, DialStrategy, TlsIdentity,
    TrustRoots,
};

fn main() {
    if let Err(err) = run() {
        eprintln!("admission example error: {err}");
        process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mode = args.next().ok_or(
        "usage: admission <serve|dial> --broker <ip:port> --broker-sni <devices.base> ...",
    )?;

    let mut broker: Option<SocketAddr> = None;
    let mut broker_sni: Option<String> = None;
    let mut broker_ca: Option<String> = None;
    let mut cert: Option<String> = None;
    let mut key: Option<String> = None;
    let mut device_service_id = None;
    let mut alpn: Option<String> = None;
    let mut service = None;
    let mut strategy = DialStrategy::DirectFirstThenRelay;
    let mut message = String::from("hello from tklink-device native admission");
    let mut repeat: usize = 1;

    while let Some(flag) = args.next() {
        let val = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--broker" => broker = Some(val.parse()?),
            "--broker-sni" => broker_sni = Some(val),
            "--broker-ca" => broker_ca = Some(val),
            "--cert" => cert = Some(val),
            "--key" => key = Some(val),
            "--alpn" => alpn = Some(val),
            "--device-service" => device_service_id = Some(val),
            "--service" if service.is_none() => service = Some(val),
            "--service" => return Err("use one --service per connection".into()),
            "--strategy" => {
                strategy = match val.as_str() {
                    "direct-first" => DialStrategy::DirectFirstThenRelay,
                    "direct-only" => DialStrategy::DirectOnly,
                    "relay-only" => DialStrategy::RelayOnly,
                    other => return Err(format!("unknown strategy: {other}").into()),
                };
            }
            "--message" => message = val,
            "--repeat" => repeat = val.parse()?,
            other => return Err(format!("unknown flag: {other}").into()),
        }
    }

    let service = service.ok_or("--service <uuid> is required")?;

    let alpn_bytes = alpn.ok_or("--alpn <protocol> is required")?.into_bytes();
    let broker_trust = match broker_ca {
        Some(path) => TrustRoots::from_pem_file(path)?,
        None => TrustRoots::WebPkiRoots,
    };

    let endpoint = DeviceEndpoint::connect(DeviceConfig {
        device_service_id: device_service_id
            .ok_or("--device-service <own-service-uuid> is required")?,
        broker_addr: broker.ok_or("--broker <ip:port> is required")?,
        broker_server_name: broker_sni.ok_or("--broker-sni <devices.base> is required")?,
        broker_trust,
        device_identity: TlsIdentity::from_pem_files(
            cert.ok_or("--cert <path> is required")?,
            key.ok_or("--key <path> is required")?,
        )?,
        serving_identity: None,
        inner_alpns: vec![alpn_bytes.clone()],
        authorizer: None,
        handshake_verifier: None,
        max_pending_attempts: 64,
        max_sessions: 256,
        timeouts: DeviceTimeouts::default(),
    })?;

    match mode.as_str() {
        "serve" => {
            let reg = endpoint.serve_service(&service)?;
            println!(
                "serving service={} created={} local={} observed={} admissions={}",
                reg.service_id,
                reg.created,
                endpoint.local_addr(),
                reg.endpoint,
                reg.admissions
            );
            while let Some(session) = endpoint.accept_session()? {
                let info = session.info().clone();
                println!(
                    "accepted admission={} service={} broker={:?} path={:?} peer={} subject={:?}",
                    info.admission_id,
                    info.service_id,
                    session.broker_transport(),
                    session.current_path()?,
                    info.peer_addr,
                    info.subject
                );
                thread::spawn(move || {
                    while let Ok(Some(mut stream)) = session.accept_stream() {
                        thread::spawn(move || {
                            let mut req = Vec::new();
                            if stream.read_to_end(&mut req).is_ok() {
                                let mut reply = b"echo:".to_vec();
                                reply.extend_from_slice(&req);
                                let _ = stream.write_all(&reply);
                                let _ = stream.finish();
                            }
                        });
                    }
                });
            }
        }
        "dial" => {
            let admission = endpoint.request_admission(&service)?.wait()?;
            println!(
                "admitted id={} hostname={} direct={:?} relay={} expires_at={:?}",
                admission.admission_id,
                admission.hostname,
                admission.direct_endpoint,
                admission.relay_endpoint,
                admission.expires_at
            );

            for attempt in 0..repeat.max(1) {
                let session = endpoint.dial_with_options(
                    &admission,
                    &alpn_bytes,
                    DialOptions {
                        strategy,
                        ..DialOptions::default()
                    },
                )?;
                println!(
                    "connected[{attempt}] broker={:?} path={:?} peer={} local={} broker_direct={:?} alpn={}",
                    session.broker_transport(),
                    session.current_path()?,
                    session.info().peer_addr,
                    session.info().local_addr,
                    session.info().broker_direct_endpoint,
                    String::from_utf8_lossy(&session.info().negotiated_alpn)
                );
                let mut stream = session.open_stream()?;
                stream.write_all(message.as_bytes())?;
                stream.finish()?;
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply)?;
                println!("reply[{attempt}]: {}", String::from_utf8_lossy(&reply));
                session.close()?;
            }
            endpoint.close()?;
        }
        other => return Err(format!("unknown mode {other:?} (expected 'serve' or 'dial')").into()),
    }

    Ok(())
}
