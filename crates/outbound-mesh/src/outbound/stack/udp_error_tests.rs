use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use engine_outbound::{PortUnreachable, UdpEvent};
use tokio::sync::mpsc;

use super::{tests::settings, Instance, IpNet, UdpHandle};
use crate::ping::tests::error_for;

const WAIT: Duration = Duration::from_millis(100);

struct Rig {
    instance: std::sync::Arc<Instance>,
    packets: mpsc::Receiver<Vec<u8>>,
    socket: UdpHandle,
    remote: SocketAddr,
}

impl Rig {
    fn new(ipv6: bool) -> Self {
        let mut fixture = settings();
        let remote = if ipv6 {
            fixture.address_v6 = Some(IpNet::parse("2001:db8::2/64").unwrap());
            "[2001:db8:1::7]:5300"
        } else {
            "192.0.2.7:5300"
        };
        let instance = Instance::new(fixture).unwrap();
        let (to_driver, packets) = mpsc::channel(64);
        {
            let mut core = instance.lock();
            core.running = true;
            core.to_driver = Some(to_driver);
        }
        let socket = UdpHandle::open(&instance, None).unwrap();
        let remote = remote.parse().unwrap();
        socket.watch(remote);
        Self {
            instance,
            packets,
            socket,
            remote,
        }
    }

    /// Sends a datagram and returns the IP packet the stack made of it.
    async fn send(&mut self, payload: &[u8]) -> Vec<u8> {
        self.socket.send_to(payload, self.remote).await.unwrap();
        let _ = self.instance.poll(0);
        self.packets.try_recv().unwrap()
    }

    /// The error `from` returns for `sent`, quoting `quote_len` bytes.
    fn refusal(&self, sent: &[u8], from: IpAddr, quote_len: usize) -> Vec<u8> {
        let (kind, code) = if from.is_ipv4() { (3, 3) } else { (1, 4) };
        error_for(sent, from, kind, code, quote_len)
    }

    fn deliver(&self, packet: Vec<u8>) {
        self.instance.deliver(0, [packet]);
    }

    async fn next(&self) -> Option<UdpEvent> {
        tokio::time::timeout(WAIT, self.socket.recv_event(self.remote))
            .await
            .ok()
            .map(|event| event.unwrap())
    }
}

fn header_len(ipv6: bool) -> usize {
    if ipv6 {
        48
    } else {
        28
    }
}

#[tokio::test]
async fn the_destinations_refusal_reaches_the_flow_once() {
    for ipv6 in [false, true] {
        let mut rig = Rig::new(ipv6);
        let sent = rig.send(b"sample").await;
        let error = rig.refusal(&sent, rig.remote.ip(), sent.len());
        rig.deliver(error.clone());
        assert_eq!(
            rig.next().await,
            Some(UdpEvent::PortUnreachable(PortUnreachable {
                payload_len: 6,
                quoted_payload: b"sample".to_vec(),
            }))
        );
        // The datagram is answered once: a repeat names nothing waiting.
        rig.deliver(error);
        assert_eq!(rig.next().await, None);
    }
}

#[tokio::test]
async fn a_short_quote_still_names_the_datagram() {
    for ipv6 in [false, true] {
        let mut rig = Rig::new(ipv6);
        let sent = rig.send(b"sample").await;
        let error = rig.refusal(&sent, rig.remote.ip(), header_len(ipv6));
        rig.deliver(error);
        assert_eq!(
            rig.next().await,
            Some(UdpEvent::PortUnreachable(PortUnreachable {
                payload_len: 6,
                quoted_payload: Vec::new(),
            }))
        );
    }
}

#[tokio::test]
async fn only_the_destinations_own_exact_error_counts() {
    for ipv6 in [false, true] {
        let mut rig = Rig::new(ipv6);
        let sent = rig.send(b"sample").await;
        let router: IpAddr = if ipv6 {
            "2001:db8:2::1".parse().unwrap()
        } else {
            "198.51.100.1".parse().unwrap()
        };
        // A router on the way, or another host, cannot refuse for it.
        rig.deliver(rig.refusal(&sent, router, sent.len()));
        // Other codes are not a port refusal.
        let other = if ipv6 { (1, 0) } else { (3, 1) };
        rig.deliver(error_for(
            &sent,
            rig.remote.ip(),
            other.0,
            other.1,
            sent.len(),
        ));
        // A damaged checksum.
        let mut damaged = rig.refusal(&sent, rig.remote.ip(), sent.len());
        let last = damaged.len() - 1;
        damaged[last] ^= 0x55;
        rig.deliver(damaged);
        // A quote for the other port of the destination.
        let mut moved = sent.clone();
        let port = header_len(ipv6) - 6;
        moved[port + 1] ^= 1;
        rig.deliver(rig.refusal(&moved, rig.remote.ip(), moved.len()));
        assert_eq!(rig.next().await, None);
        // The datagram still waits for the real answer.
        rig.deliver(rig.refusal(&sent, rig.remote.ip(), sent.len()));
        assert!(matches!(
            rig.next().await,
            Some(UdpEvent::PortUnreachable(_))
        ));
    }
}

#[tokio::test]
async fn an_expired_datagram_is_not_answered() {
    for ipv6 in [false, true] {
        let mut rig = Rig::new(ipv6);
        let sent = rig.send(b"sample").await;
        let error = rig.refusal(&sent, rig.remote.ip(), sent.len());
        // The error is the destination's, but the datagram is too old.
        let late = Instant::now() + Duration::from_secs(5);
        let instance = &rig.instance;
        assert!(instance
            .lock()
            .finish_udp_error(&error, instance.settings(), late));
        assert_eq!(rig.next().await, None);
    }
}

#[tokio::test]
async fn what_a_flow_keeps_is_bounded() {
    for ipv6 in [false, true] {
        let mut rig = Rig::new(ipv6);
        let mut sent = Vec::new();
        for len in 1..=12usize {
            sent.push(rig.send(&vec![7; len]).await);
        }
        // Only the newest eight datagrams can still be answered.
        for packet in &sent {
            rig.deliver(rig.refusal(packet, rig.remote.ip(), packet.len()));
        }
        let mut lengths = Vec::new();
        while let Some(UdpEvent::PortUnreachable(refused)) = rig.next().await {
            lengths.push(refused.payload_len);
        }
        assert_eq!(lengths, (5..=12).collect::<Vec<_>>());
    }
}

#[tokio::test]
async fn an_unwatched_socket_and_a_released_one_keep_nothing() {
    for ipv6 in [false, true] {
        let mut rig = Rig::new(ipv6);
        let plain = UdpHandle::open(&rig.instance, None).unwrap();
        plain.send_to(b"sample", rig.remote).await.unwrap();
        let _ = rig.instance.poll(0);
        let sent = rig.packets.try_recv().unwrap();
        // The packet belongs to the unwatched socket: not taken.
        let error = rig.refusal(&sent, rig.remote.ip(), sent.len());
        let instance = &rig.instance;
        assert!(!instance
            .lock()
            .finish_udp_error(&error, instance.settings(), Instant::now()));
        assert_eq!(rig.instance.lock().udp_watches.len(), 1);
        drop(rig.socket);
        assert!(rig.instance.lock().udp_watches.is_empty());
    }
}
