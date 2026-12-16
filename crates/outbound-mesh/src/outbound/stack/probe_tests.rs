use std::io;
use std::time::Duration;

use engine_outbound::PingHopReply;
use tokio::sync::mpsc;

use super::{tests::settings, Instance, IpNet, ProbePath};
use crate::outbound::{
    ping::tests::reply_to,
    probe::{ping_hop, transport_hop},
};
use crate::{ProbeDestination, ProbeHop, ProbeHopKind, ResolvedProbe};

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
    let direct = ResolvedProbe {
        path: ProbePath {
            hops: vec![ProbeHop {
                address: Some(dst),
                kind: ProbeHopKind::Destination,
                measured_rtt: None,
            }],
            destination_hop: 1,
            destination_kind: ProbeDestination::Member,
        },
        peer: 7,
        forwarding: vec![7],
    };
    let relay = "192.0.2.3".parse().unwrap();
    let mut relayed = direct.clone();
    relayed.path.destination_hop = 2;
    relayed.forwarding.insert(0, 3);
    relayed.path.hops.insert(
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
    echo.path.hops[0].address = Some(relay);
    echo.peer = 3;
    echo.forwarding[0] = 3;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteChange {
    Rtt,
    None,
    HopKind,
    DestinationPeer,
    AnonymousRelay,
    Retired,
}

#[tokio::test]
async fn waypoint_hops_use_a_fresh_sample_of_the_original_route() {
    let mut fixture = settings();
    fixture.address = IpNet::parse("192.0.2.10/24").unwrap();
    fixture.peers.clear();
    let source = fixture.address.address();
    let instance = Instance::new(fixture).unwrap();
    let (to_driver, mut packets) = mpsc::channel(1);
    let (path_queries, mut queries) = mpsc::channel(1);
    {
        let mut core = instance.lock();
        core.running = true;
        core.to_driver = Some(to_driver);
        core.path_queries = Some(path_queries);
    }
    let dst = "192.0.2.7".parse().unwrap();
    let waypoint = "192.0.2.3".parse().unwrap();
    let hop = |address, kind| ProbeHop {
        address,
        kind,
        measured_rtt: None,
    };
    let relay = ProbeHopKind::Relay {
        prefix_matches: true,
    };
    let route = ResolvedProbe {
        path: ProbePath {
            hops: vec![
                hop(None, relay),
                hop(Some(waypoint), ProbeHopKind::Waypoint),
                hop(Some(dst), ProbeHopKind::Destination),
            ],
            destination_hop: 3,
            destination_kind: ProbeDestination::Member,
        },
        peer: 7,
        forwarding: vec![2, 3, 7],
    };
    let waypoint_hop = 2;
    let timeout = Duration::from_secs(3);
    tokio::time::timeout(timeout, async {
        for (icmp, change) in [
            (true, RouteChange::Rtt),
            (false, RouteChange::None),
            (false, RouteChange::HopKind),
            (false, RouteChange::DestinationPeer),
            (false, RouteChange::AnonymousRelay),
            (false, RouteChange::Retired),
        ] {
            let len = if icmp { 34 } else { 60 };
            let measure = async {
                if icmp {
                    let probe = (waypoint_hop, len, true);
                    let reply = ping_hop(&instance, dst, 1, 2, b"sample", timeout, probe).await?;
                    let PingHopReply::Error {
                        source,
                        kind: 11,
                        code: 0,
                        mtu: 0,
                    } = reply
                    else {
                        panic!("expected Time Exceeded from the sampled waypoint");
                    };
                    return Ok(source);
                }
                transport_hop(&instance, dst, waypoint_hop, len, source, |_| true)
                    .await?
                    .unwrap()
                    .await
            };
            let (result, ()) = tokio::join!(measure, async {
                let query = queries.recv().await.unwrap();
                assert_eq!((query.destination, query.packet_len), (dst, len));
                assert!(query.sample.is_none());
                query.reply.send(Some(route.clone())).unwrap();

                let mut query = queries.recv().await.unwrap();
                assert_eq!((query.destination, query.packet_len), (dst, len));
                let (expected, hop, _) = query.sample.unwrap();
                assert_eq!(expected, route);
                assert_eq!(hop, usize::from(waypoint_hop));
                if change == RouteChange::Retired {
                    instance.retire();
                    query.reply.closed().await;
                    return;
                }
                query.reply.send(Some(route.clone())).unwrap();

                let query = queries.recv().await.unwrap();
                assert_eq!((query.destination, query.packet_len), (dst, len));
                assert!(query.sample.is_none());
                let mut current = route.clone();
                match change {
                    RouteChange::Rtt => {
                        current.path.hops[1].measured_rtt = Some(Duration::from_millis(5));
                    }
                    RouteChange::HopKind => current.path.hops[1].kind = relay,
                    RouteChange::DestinationPeer => {
                        current.peer = 8;
                        current.forwarding[2] = 8;
                    }
                    RouteChange::AnonymousRelay => current.forwarding[0] = 5,
                    RouteChange::None | RouteChange::Retired => {}
                }
                query.reply.send(Some(current)).unwrap();
            });
            assert!(packets.try_recv().is_err());
            match change {
                RouteChange::Rtt | RouteChange::None => assert_eq!(result.unwrap(), waypoint),
                _ => {
                    let kind = result.unwrap_err().kind();
                    assert_eq!(kind, io::ErrorKind::TimedOut, "{change:?}");
                }
            }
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

fn hop(address: &str, kind: ProbeHopKind) -> ProbeHop {
    ProbeHop {
        address: Some(address.parse().unwrap()),
        kind,
        measured_rtt: None,
    }
}

fn dual_stack_instance() -> (
    std::sync::Arc<Instance>,
    mpsc::Receiver<Vec<u8>>,
    mpsc::Receiver<crate::driver::PathQuery>,
) {
    let mut fixture = settings();
    fixture.address = IpNet::parse("192.0.2.2/24").unwrap();
    fixture.address_v6 = IpNet::parse("2001:db8::2/64");
    fixture.peers.clear();
    let instance = Instance::new(fixture).unwrap();
    let (to_driver, packets) = mpsc::channel(1);
    let (path_queries, queries) = mpsc::channel(4);
    {
        let mut core = instance.lock();
        core.running = true;
        core.to_driver = Some(to_driver);
        core.path_queries = Some(path_queries);
    }
    instance.snapshot.send_modify(|snapshot| {
        snapshot.system_routes = ["198.51.100.0/24", "2001:db8:1::/64"]
            .map(|net| IpNet::parse(net).unwrap())
            .into();
    });
    (instance, packets, queries)
}

#[tokio::test]
async fn gateway_hop_echo_keeps_the_waypoint_chosen_for_the_subnet_host() {
    let (instance, mut packets, mut queries) = dual_stack_instance();
    let timeout = Duration::from_secs(3);
    let relay = ProbeHopKind::Relay {
        prefix_matches: true,
    };
    let cases = [
        ("198.51.100.7", "192.0.2.3", "192.0.2.4", "192.0.2.5"),
        ("2001:db8:1::7", "2001:db8::3", "2001:db8::4", "2001:db8::5"),
    ];
    tokio::time::timeout(timeout, async {
        for (dst, gateway, waypoint, relay_address) in cases {
            let dst: std::net::IpAddr = dst.parse().unwrap();
            let gateway_address: std::net::IpAddr = gateway.parse().unwrap();
            let packet_len = crate::outbound::ping::header_len(dst)
                + crate::outbound::ping::ECHO_HEADER
                + b"sample".len();
            // The waypoint is followed by a relay, then the gateway: the
            // default path to the gateway cannot be this sequence.
            let route = ResolvedProbe {
                path: ProbePath {
                    hops: vec![
                        hop(waypoint, ProbeHopKind::Waypoint),
                        hop(relay_address, relay),
                        hop(gateway, ProbeHopKind::Gateway),
                    ],
                    destination_hop: 4,
                    destination_kind: ProbeDestination::Advertised,
                },
                peer: 3,
                forwarding: vec![4, 5, 3],
            };
            for moved in [false, true] {
                let probe = (3, packet_len, true);
                let (result, ()) = tokio::join!(
                    ping_hop(&instance, dst, 1, 2, b"sample", timeout, probe),
                    async {
                        let query = queries.recv().await.unwrap();
                        assert!(query.sample.is_none() && query.echo.is_none());
                        query.reply.send(Some(route.clone())).unwrap();

                        let mut query = queries.recv().await.unwrap();
                        // The Echo is routed as the subnet host's packet.
                        assert_eq!((query.destination, query.packet_len), (dst, packet_len));
                        let (packet, expected) = query.echo.take().unwrap();
                        assert_eq!(expected, route);
                        let reply = reply_to(&packet);
                        let (key, _) = crate::outbound::ping::parse_reply(&reply).unwrap();
                        assert_eq!(key.from, gateway_address);
                        instance.deliver(0, [reply]);

                        let query = queries.recv().await.unwrap();
                        assert_eq!((query.destination, query.packet_len), (dst, packet_len));
                        assert!(query.echo.is_none());
                        let mut current = route.clone();
                        if moved {
                            current.peer = 8;
                            current.forwarding[2] = 8;
                        }
                        query.reply.send(Some(current)).unwrap();
                    }
                );
                // Nothing leaves as a plain packet to the gateway address.
                assert!(packets.try_recv().is_err());
                if moved {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
                    continue;
                }
                let PingHopReply::Error {
                    source,
                    kind,
                    code: 0,
                    mtu: 0,
                } = result.unwrap()
                else {
                    panic!("expected a Time Exceeded from the gateway");
                };
                assert_eq!(source, gateway_address);
                assert_eq!(kind, if dst.is_ipv6() { 3 } else { 11 });
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn border_hop_is_measured_and_the_real_destination_answers_beyond_it() {
    let (instance, mut packets, mut queries) = dual_stack_instance();
    let timeout = Duration::from_secs(3);
    let relay = ProbeHopKind::Relay {
        prefix_matches: true,
    };
    // The entry border is the last local hop L; a remote host follows it.
    let cases = [
        ("198.51.100.20", "192.0.2.3", "192.0.2.4"),
        ("2001:db8:1::20", "2001:db8::3", "2001:db8::4"),
    ];
    tokio::time::timeout(Duration::from_secs(30), async {
        for (dst, border, local_relay) in cases {
            let dst: std::net::IpAddr = dst.parse().unwrap();
            let border_address: std::net::IpAddr = border.parse().unwrap();
            let packet_len = crate::outbound::ping::header_len(dst)
                + crate::outbound::ping::ECHO_HEADER
                + b"sample".len();
            // Without a local relay L = 1, with one L = 2: the real
            // destination moves to the next hop number.
            for relays in [0, 1] {
                let mut hops = vec![hop(border, ProbeHopKind::Gateway)];
                let mut echo_hops = vec![hop(border, ProbeHopKind::Destination)];
                let mut forwarding = vec![3];
                if relays == 1 {
                    hops.insert(0, hop(local_relay, relay));
                    echo_hops.insert(0, hop(local_relay, relay));
                    forwarding.insert(0, 4);
                }
                let last_local = hops.len();
                let route = ResolvedProbe {
                    path: ProbePath {
                        hops,
                        destination_hop: last_local + 1,
                        destination_kind: ProbeDestination::Advertised,
                    },
                    peer: 3,
                    forwarding: forwarding.clone(),
                };
                let echo = ResolvedProbe {
                    path: ProbePath {
                        hops: echo_hops,
                        destination_hop: last_local,
                        destination_kind: ProbeDestination::Member,
                    },
                    peer: 3,
                    forwarding,
                };

                // N = L: the border reports itself.
                let probe = (u8::try_from(last_local).unwrap(), packet_len, true);
                let (result, ()) = tokio::join!(
                    ping_hop(&instance, dst, 1, 2, b"sample", timeout, probe),
                    async {
                        let query = queries.recv().await.unwrap();
                        assert_eq!(query.destination, dst);
                        query.reply.send(Some(route.clone())).unwrap();
                        let query = queries.recv().await.unwrap();
                        assert_eq!(query.destination, border_address);
                        query.reply.send(Some(echo.clone())).unwrap();
                        let packet = packets.recv().await.unwrap();
                        let reply = reply_to(&packet);
                        let (key, _) = crate::outbound::ping::parse_reply(&reply).unwrap();
                        assert_eq!(key.from, border_address);
                        instance.deliver(0, [reply]);
                        for _ in 0..2 {
                            let query = queries.recv().await.unwrap();
                            let path = if query.destination == dst {
                                &route
                            } else {
                                &echo
                            };
                            query.reply.send(Some(path.clone())).unwrap();
                        }
                    }
                );
                let PingHopReply::Error { source, .. } = result.unwrap() else {
                    panic!("expected the border to report the hop");
                };
                assert_eq!(source, border_address);

                // N = L + 1: the request goes to the real destination, never
                // to the border, and the destination's answer is the result.
                let probe = (u8::try_from(last_local + 1).unwrap(), packet_len, true);
                let (result, ()) = tokio::join!(
                    ping_hop(&instance, dst, 1, 2, b"sample", timeout, probe),
                    async {
                        let query = queries.recv().await.unwrap();
                        assert_eq!(query.destination, dst);
                        query.reply.send(Some(route.clone())).unwrap();
                        let packet = packets.recv().await.unwrap();
                        let reply = reply_to(&packet);
                        let (key, _) = crate::outbound::ping::parse_reply(&reply).unwrap();
                        assert_eq!(key.from, dst);
                        instance.deliver(0, [reply]);
                        let query = queries.recv().await.unwrap();
                        assert_eq!(query.destination, dst);
                        query.reply.send(Some(route.clone())).unwrap();
                    }
                );
                assert!(matches!(result.unwrap(), PingHopReply::Echo));

                // The destination stays silent: the border does not answer
                // for it, so the hop is a timeout.
                let (result, ()) = tokio::join!(
                    ping_hop(
                        &instance,
                        dst,
                        1,
                        2,
                        b"sample",
                        Duration::from_millis(300),
                        probe
                    ),
                    async {
                        let query = queries.recv().await.unwrap();
                        query.reply.send(Some(route.clone())).unwrap();
                        let packet = packets.recv().await.unwrap();
                        let (key, _) =
                            crate::outbound::ping::parse_reply(&reply_to(&packet)).unwrap();
                        assert_eq!(key.from, dst);
                    }
                );
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
                assert!(packets.try_recv().is_err());
                assert!(instance.lock().pings.is_empty());
            }
        }
    })
    .await
    .unwrap();
}
