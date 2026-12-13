//! One receive loop per device key and broker UDP address. Each QUIC driver
//! consumes its own bounded queue and retains exclusive ownership of its TLS state.
use crate::{stream::lock_recover, wire};
use mio::{Events, Interest, Poll, Token, Waker};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    sync::{Arc, Mutex, OnceLock, Weak, mpsc},
    thread,
};

type Key = ([u8; 32], SocketAddr);
type Packet = (Vec<u8>, SocketAddr);
type Pool = Mutex<HashMap<Key, Weak<Port>>>;
static PORTS: OnceLock<Pool> = OnceLock::new();

struct Port {
    key: Key,
    socket: UdpSocket,
    stop: Waker,
    routes: Mutex<Routes>,
}
#[derive(Default)]
struct Routes {
    controls: HashMap<Vec<u8>, u64>,
    devices: HashMap<u32, u64>,
    listeners: HashMap<u64, Listener>,
    next: u64,
}
struct Listener {
    tx: mpsc::SyncSender<Packet>,
    wake: Option<Arc<Waker>>,
    device: bool,
}
impl Listener {
    fn deliver(&self, data: &[u8], source: SocketAddr) {
        if self.tx.try_send((data.to_vec(), source)).is_ok() {
            if let Some(wake) = &self.wake {
                let _ = wake.wake();
            }
        }
    }
}
impl Routes {
    fn dispatch(&self, data: &[u8], source: SocketAddr) {
        let Some(first) = data.first() else { return };
        let long = first & 0x80 != 0;
        let initial = long && first & 0x20 == 0; // QUIC v1 Initial or 0-RTT
        let dcid = if long {
            data.get(5)
                .and_then(|len| data.get(6..6 + usize::from(*len)))
        } else if first & 0x40 != 0 {
            let len = if matches!(data.get(1), Some(0xe0 | 0xe1)) {
                17
            } else {
                16
            };
            data.get(1..1 + len)
        } else {
            None
        };
        let mut owner = dcid.and_then(|cid| self.controls.get(cid));
        if owner.is_none() {
            if let Some([0xe0 | 0xe1, a, b, c, d, ..]) = dcid.filter(|cid| cid.len() == 17) {
                owner = self.devices.get(&u32::from_be_bytes([*a, *b, *c, *d]));
            }
        }
        // The first peer packet has a random destination CID. The bootstrap
        // source CID carries the intended origin's route.
        if owner.is_none() && initial {
            if let Some([17, 0xe1, _, _, _, _, a, b, c, d, ..]) =
                dcid.and_then(|cid| data.get(6 + cid.len()..))
            {
                owner = self.devices.get(&u32::from_be_bytes([*a, *b, *c, *d]));
            }
        }
        if let Some(listener) = owner.and_then(|id| self.listeners.get(id)) {
            listener.deliver(data, source);
        } else if initial
            || wire::is_discovery(data)
            || first & 0xc0 == 0
            || self.listeners.len() == 1
        {
            // Gateway Initials, peer-first discovery, STUN and direct retries
            // after an offered origin exits have no unique live destination.
            // Only endpoint drivers can validate these records.
            for listener in self.listeners.values().filter(|l| l.device) {
                listener.deliver(data, source);
            }
        }
    }
}

impl Port {
    fn open(key: Key) -> io::Result<Arc<Self>> {
        let mut pool = lock_recover(PORTS.get_or_init(Default::default));
        if let Some(port) = pool.get(&key).and_then(Weak::upgrade) {
            return Ok(port);
        }
        let bind = match key.1 {
            SocketAddr::V4(addr) => SocketAddr::from((
                if addr.ip().is_loopback() {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::UNSPECIFIED
                },
                0,
            )),
            SocketAddr::V6(addr) => SocketAddr::from((
                if addr.ip().is_loopback() {
                    Ipv6Addr::LOCALHOST
                } else {
                    Ipv6Addr::UNSPECIFIED
                },
                0,
            )),
        };
        let socket = UdpSocket::bind(bind)?;
        socket.set_nonblocking(true)?;
        let mut reader = mio::net::UdpSocket::from_std(socket.try_clone()?);
        let mut poll = Poll::new()?;
        poll.registry()
            .register(&mut reader, Token(0), Interest::READABLE)?;
        let stop = Waker::new(poll.registry(), Token(1))?;
        let port = Arc::new(Self {
            key,
            socket,
            stop,
            routes: Mutex::default(),
        });
        let weak = Arc::downgrade(&port);
        let worker = thread::Builder::new()
            .name("tklink-udp".into())
            .spawn(move || {
                let mut events = Events::with_capacity(4);
                let mut buf = [0; 65536];
                loop {
                    match poll.poll(&mut events, None) {
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return,
                        Ok(()) => {}
                    }
                    if events.iter().any(|e| e.token() == Token(1)) {
                        return;
                    }
                    loop {
                        match reader.recv_from(&mut buf) {
                            Ok((n, source)) => {
                                let Some(port) = weak.upgrade() else { return };
                                if let Some(data) = buf.get(..n) {
                                    lock_recover(&port.routes).dispatch(data, source);
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                }
            });
        if let Err(error) = worker {
            drop(pool);
            return Err(error);
        }
        pool.insert(key, Arc::downgrade(&port));
        Ok(port)
    }
}
impl Drop for Port {
    fn drop(&mut self) {
        let _ = self.stop.wake();
        if let Some(pool) = PORTS.get() {
            let mut pool = lock_recover(pool);
            if pool
                .get(&self.key)
                .is_some_and(|p| std::ptr::eq(p.as_ptr(), self))
            {
                pool.remove(&self.key);
            }
        }
    }
}

pub(crate) struct UdpLane {
    port: Arc<Port>,
    id: u64,
    rx: mpsc::Receiver<Packet>,
}
impl UdpLane {
    pub fn open(
        identity: [u8; 32],
        addr: SocketAddr,
        wake: Option<Arc<Waker>>,
        device: bool,
    ) -> io::Result<Self> {
        let port = Port::open((identity, addr))?;
        let (tx, rx) = mpsc::sync_channel(256);
        let id = {
            let mut routes = lock_recover(&port.routes);
            routes.next += 1;
            let id = routes.next;
            routes.listeners.insert(id, Listener { tx, wake, device });
            id
        };
        Ok(Self { port, id, rx })
    }
    pub fn register(&self, cid: &[u8]) {
        lock_recover(&self.port.routes)
            .controls
            .insert(cid.to_vec(), self.id);
    }
    pub fn unregister(&self, cid: &[u8]) {
        lock_recover(&self.port.routes).controls.remove(cid);
    }
    pub fn bind_route(&self, route: u32) {
        let mut routes = lock_recover(&self.port.routes);
        routes.devices.retain(|_, v| *v != self.id);
        routes.devices.insert(route, self.id);
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.port.socket.local_addr()
    }
    pub fn send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.port.socket.send_to(data, target)
    }
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (data, source) = self
            .rx
            .try_recv()
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        let n = data.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), data.get(..n)) {
            dst.copy_from_slice(src);
        }
        Ok((n, source))
    }
}
impl Drop for UdpLane {
    fn drop(&mut self) {
        let mut routes = lock_recover(&self.port.routes);
        routes.listeners.remove(&self.id);
        routes.controls.retain(|_, v| *v != self.id);
        routes.devices.retain(|_, v| *v != self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_are_isolated_and_released_independently() -> io::Result<()> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
        let first = UdpLane::open([1; 32], addr, None, true)?;
        let second = UdpLane::open([1; 32], addr, None, true)?;
        let other = UdpLane::open([2; 32], addr, None, true)?;
        assert_eq!(first.local_addr()?, second.local_addr()?);
        assert_ne!(first.local_addr()?, other.local_addr()?);
        first.register(&[7; 16]);
        second.bind_route(42);
        let deliver = |data: &[u8]| lock_recover(&second.port.routes).dispatch(data, addr);
        let mut control = vec![0x40];
        control.extend_from_slice(&[7; 16]);
        deliver(&control);
        let mut buf = [0; 256];
        assert_eq!(first.recv_from(&mut buf)?.0, control.len());
        assert!(second.recv_from(&mut buf).is_err());
        let mut initial = vec![0xc0, 0, 0, 0, 1, 8];
        initial.extend_from_slice(&[5; 8]);
        initial.extend_from_slice(&[17, 0xe1, 0, 0, 0, 4, 0, 0, 0, 42]);
        initial.extend_from_slice(&[0; 8]);
        deliver(&initial);
        assert_eq!(second.recv_from(&mut buf)?.0, initial.len());
        assert!(first.recv_from(&mut buf).is_err());
        drop(first);
        assert!(lock_recover(&second.port.routes).controls.is_empty());
        let mut peer = vec![0x40, 0xe0, 0, 0, 0, 42];
        peer.extend_from_slice(&[0; 12]);
        deliver(&peer);
        assert_eq!(second.recv_from(&mut buf)?.0, peer.len());
        Ok(())
    }
}
