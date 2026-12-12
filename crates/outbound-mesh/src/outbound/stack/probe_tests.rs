use std::io;
use std::time::Duration;

use tokio::sync::mpsc;

use super::{tests::settings, Instance, IpNet, ProbePath};
use crate::outbound::{ping::tests::reply_to, probe::ping_hop};
use crate::{ProbeDestination, ProbeHop, ProbeHopKind};

#[tokio::test]
async fn a_hop_probe_waits_for_startup_and_discards_a_changed_path() {
    let mut fixture = settings();
    fixture.address = IpNet::parse("192.0.2.2/24").unwrap();
    fixture.peers.clear();
    let instance = Instance::new(fixture).unwrap();
    let (to_driver, mut packets) = mpsc::channel(1);
    {
        let mut core = instance.lock();
        core.running = true;
        core.to_driver = Some(to_driver);
    }

    let dst = "192.0.2.7".parse().unwrap();
    let timeout = Duration::from_secs(3);
    let mut measurement = Box::pin(ping_hop(
        &instance,
        dst,
        1,
        2,
        b"sample",
        timeout,
        (1, 34, true),
    ));
    tokio::select! {
        biased;
        _ = &mut measurement => panic!("probe completed before the driver installed its channel"),
        () = std::future::ready(()) => {}
    }

    let (path_queries, mut queries) = mpsc::channel(1);
    instance.lock().path_queries = Some(path_queries);
    let direct = ProbePath {
        hops: vec![ProbeHop {
            address: Some(dst),
            kind: ProbeHopKind::Destination,
            measured_rtt: None,
        }],
        destination_hop: 1,
        destination_kind: ProbeDestination::Member,
    };
    let mut relayed = direct.clone();
    relayed.destination_hop = 2;
    relayed.hops.insert(
        0,
        ProbeHop {
            address: Some("192.0.2.3".parse().unwrap()),
            kind: ProbeHopKind::Relay {
                prefix_matches: true,
            },
            measured_rtt: None,
        },
    );
    let (result, ()) = tokio::time::timeout(timeout, async {
        tokio::join!(measurement, async {
            let query = queries.recv().await.unwrap();
            assert_eq!((query.destination, query.packet_len), (dst, 34));
            query.reply.send(Some(direct)).unwrap();

            let packet = packets.recv().await.unwrap();
            instance.deliver(0, [reply_to(&packet)]);

            let query = queries.recv().await.unwrap();
            assert_eq!((query.destination, query.packet_len), (dst, 34));
            query.reply.send(Some(relayed)).unwrap();
        })
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}
