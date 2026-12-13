use std::io;
use std::time::Duration;

use tokio::sync::mpsc;

use super::{tests::settings, Instance, IpNet, ProbePath};
use crate::outbound::{
    ping::tests::reply_to,
    probe::{ping_hop, transport_hop},
};
use crate::{ProbeDestination, ProbeHop, ProbeHopKind};

#[tokio::test]
async fn a_hop_probe_waits_for_startup_and_discards_a_changed_path() {
    let mut fixture = settings();
    fixture.address = IpNet::parse("192.0.2.2/24").unwrap();
    fixture.peers.clear();
    let source = fixture.address.address();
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

    let (path_queries, mut queries) = mpsc::channel(2);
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
    let relay = "192.0.2.3".parse().unwrap();
    let mut relayed = direct.clone();
    relayed.destination_hop = 2;
    relayed.hops.insert(
        0,
        ProbeHop {
            address: Some(relay),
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
            query.reply.send(Some(direct.clone())).unwrap();

            let packet = packets.recv().await.unwrap();
            instance.deliver(0, [reply_to(&packet)]);

            let query = queries.recv().await.unwrap();
            assert_eq!((query.destination, query.packet_len), (dst, 34));
            query.reply.send(Some(relayed.clone())).unwrap();
        })
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);

    let mut echo = direct;
    echo.hops[0].address = Some(relay);
    tokio::time::timeout(timeout, async {
        for limit in [2, 1] {
            let is_local: fn(std::net::IpAddr) -> bool = if limit == 2 {
                |_| panic!("unexpected source verification for terminal traffic")
            } else {
                |_| true
            };
            let (result, ()) = tokio::join!(
                transport_hop(&instance, dst, limit, 60, source, is_local),
                async {
                    let query = queries.recv().await.unwrap();
                    assert_eq!((query.destination, query.packet_len), (dst, 60));
                    query.reply.send(Some(relayed.clone())).unwrap();
                },
            );
            assert!(packets.try_recv().is_err());
            if limit == 2 {
                assert!(result.unwrap().is_none());
                continue;
            }
            let (result, ()) = tokio::join!(result.unwrap().unwrap(), async {
                let query = queries.recv().await.unwrap();
                assert_eq!((query.destination, query.packet_len), (relay, 44));
                query.reply.send(Some(echo.clone())).unwrap();
                let packet = packets.recv().await.unwrap();
                instance.deliver(0, [reply_to(&packet)]);
                let mut rechecks = [(dst, &relayed), (relay, &echo)].map(Some);
                for _ in 0..rechecks.len() {
                    let query = queries.recv().await.unwrap();
                    let index = usize::from(query.destination == relay);
                    let (dst, path) = rechecks[index].take().unwrap();
                    assert_eq!(query.destination, dst);
                    query.reply.send(Some(path.clone())).unwrap();
                }
            });
            assert_eq!(result.unwrap(), relay);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn transport_leaves_virtual_directed_broadcasts_to_the_stack() {
    let mut fixture = settings();
    fixture.address = IpNet::parse("192.0.2.10/24").unwrap();
    fixture.peers.clear();
    let source = fixture.address.address();
    let instance = Instance::new(fixture).unwrap();
    let changes = instance.changes();
    let broadcasts = ["192.0.2.255", "::ffff:192.0.2.255"];
    let is_local: fn(std::net::IpAddr) -> bool = |_| panic!("unexpected source verification");

    for text in broadcasts {
        let dst = text.parse().unwrap();
        let result = transport_hop(&instance, dst, 1, 60, source, is_local).await;
        assert!(result.unwrap().is_none(), "{text}");
    }
    assert!(!changes.has_changed().unwrap());
    assert!(!instance.state().0);

    let (path_queries, mut queries) = mpsc::channel(1);
    {
        let mut core = instance.lock();
        core.running = true;
        core.path_queries = Some(path_queries);
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        for text in broadcasts {
            let dst = text.parse().unwrap();
            let result = transport_hop(&instance, dst, 1, 60, source, is_local).await;
            assert!(result.unwrap().is_none(), "{text}");
            assert!(queries.try_recv().is_err());
        }

        for text in ["192.0.2.7", "192.0.2.0", "198.51.100.255"] {
            let dst = text.parse().unwrap();
            let (result, ()) = tokio::join!(
                transport_hop(&instance, dst, 1, 60, source, is_local),
                async {
                    let query = queries.recv().await.unwrap();
                    assert_eq!((query.destination, query.packet_len), (dst, 60));
                    query.reply.send(None).unwrap();
                }
            );
            assert!(result.is_err(), "{text}");
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn path_queries_use_the_current_driver_and_refuse_a_full_queue() {
    let mut fixture = settings();
    fixture.address = IpNet::parse("192.0.2.2/24").unwrap();
    fixture.peers.clear();
    let instance = Instance::new(fixture).unwrap();
    let destination = "192.0.2.7".parse().unwrap();
    let stopped = instance.probe_path(destination, 84).await.unwrap_err();
    assert_eq!(stopped.kind(), io::ErrorKind::NotConnected);
    let stopped = instance.wait_for_path_driver().await.unwrap_err();
    assert_eq!(stopped.kind(), io::ErrorKind::NotConnected);

    let (sender, mut queries) = mpsc::channel(1);
    let permit = sender.try_reserve().unwrap();
    instance.lock().running = true;
    let mut ready = Box::pin(instance.wait_for_path_driver());
    tokio::select! {
        biased;
        _ = &mut ready => panic!("driver became ready before installing the channel"),
        () = std::future::ready(()) => {}
    }
    instance.lock().path_queries = Some(sender.clone());
    ready.await.unwrap();
    let busy = instance.probe_path(destination, 84).await.unwrap_err();
    assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
    drop(permit);

    let (path, ()) = tokio::join!(instance.probe_path(destination, 84), async {
        let query = queries.recv().await.unwrap();
        assert_eq!(query.destination, destination);
        assert_eq!(query.packet_len, 84);
        query.reply.send(None).unwrap();
    });
    assert!(path.unwrap().is_none());

    let (path, ()) = tokio::join!(instance.probe_path(destination, 84), async {
        let query = queries.recv().await.unwrap();
        instance.retire();
        query.reply.send(None).unwrap();
    });
    assert_eq!(path.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
    let retired = instance.wait_for_path_driver().await.unwrap_err();
    assert_eq!(retired.kind(), io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn path_driver_wait_does_not_follow_a_new_generation() {
    let mut fixture = settings();
    fixture.address = IpNet::parse("192.0.2.2/24").unwrap();
    fixture.peers.clear();
    let instance = Instance::new(fixture).unwrap();
    instance.lock().running = true;
    let mut ready = Box::pin(instance.wait_for_path_driver());
    tokio::select! {
        biased;
        _ = &mut ready => panic!("driver became ready before installing the channel"),
        () = std::future::ready(()) => {}
    }
    let (sender, _queries) = mpsc::channel(1);
    {
        let mut core = instance.lock();
        core.run += 1;
        core.path_queries = Some(sender);
    }
    assert_eq!(
        ready.await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
}
