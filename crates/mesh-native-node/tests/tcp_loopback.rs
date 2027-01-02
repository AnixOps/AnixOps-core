//! Two nodes over a real TCP connection on the loopback interface.
#![cfg(all(feature = "tcp", feature = "udp"))]

#[allow(dead_code)]
#[path = "support/sim.rs"]
mod sim;

use std::net::SocketAddr;
use std::time::Duration;

use mesh_native_node::udp::{Listen, UdpNode};
use mesh_native_node::{Event, NodeConfig};
use sim::{identity, packet, Directory, Rng};

async fn until_packet(
    receiver: &mut UdpNode<'_, Directory>,
    other: &mut UdpNode<'_, Directory>,
    expected: &[u8],
) {
    let exchange = async {
        loop {
            tokio::select! {
                event = receiver.next_event() => {
                    if matches!(event.unwrap(), Event::Packet { packet, .. } if packet == expected) {
                        return;
                    }
                }
                event = other.next_event() => {
                    event.unwrap();
                }
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), exchange)
        .await
        .expect("no delivery over loopback");
}

#[tokio::test]
async fn two_nodes_exchange_packets_over_tcp() {
    let (a, b) = (identity(1), identity(2));
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut nodes = Vec::new();
    for (seed, identity) in [(11, &a), (12, &b)] {
        let mut rng = Rng::new(seed);
        // No UDP socket at all: every datagram is lost.
        let node = UdpNode::bind(
            Listen::default(),
            identity,
            Directory::of(&[&a, &b]),
            NodeConfig::default(),
            None,
            Box::new(move |output: &mut [u8]| rng.fill(output)),
        )
        .await
        .unwrap();
        nodes.push(node);
    }
    let mut second = nodes.pop().unwrap();
    let mut first = nodes.pop().unwrap();
    let listening = second.listen_tcp(any).await.unwrap();

    assert!(first.connect_tcp(2, listening).await.is_some());
    first.send(2, &packet(1)).await.unwrap();
    until_packet(&mut second, &mut first, &packet(1)).await;
    second.send(1, &packet(2)).await.unwrap();
    until_packet(&mut first, &mut second, &packet(2)).await;
}
