use std::io;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use super::{ping, tests::settings, Instance, IpNet, ProbePath};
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

#[tokio::test]
async fn mismatched_echoes_leave_the_waiter_pending_until_cancellation() {
    let mut fixture = settings();
    fixture.address = IpNet::parse("192.0.2.2/24").unwrap();
    fixture.address_v6 = IpNet::parse("2001:db8::2/64");
    fixture.peers.clear();
    let instance = Instance::new(fixture).unwrap();
    let (tx, mut packets) = mpsc::channel(1);
    {
        let mut core = instance.lock();
        core.to_driver = Some(tx);
        core.running = true;
    }
    for (dst, other) in [("192.0.2.7", "192.0.2.3"), ("2001:db8::7", "2001:db8::3")] {
        let dst = dst.parse().unwrap();
        let timeout = Duration::from_secs(3);
        let mut waiting = Box::pin(instance.ping(dst, 1, 2, b"sample", timeout));
        let request = tokio::select! {
            _ = &mut waiting => panic!("echo finished before receiving a reply"),
            packet = packets.recv() => packet.unwrap(),
        };
        let reply = reply_to(&request);
        let (key, _) = ping::parse_reply(&reply).unwrap();
        let wrong_to = ping::echo_request(other.parse().unwrap(), dst, 1, 2, b"sample").unwrap();
        let wrong_payload = ping::echo_request(key.to, dst, 1, 2, b"butter").unwrap();
        instance.deliver(0, [reply_to(&wrong_to), reply_to(&wrong_payload)]);
        assert!(instance.lock().pings[&key].reply.is_some());
        instance.lock().pings.get_mut(&key).unwrap().deadline = Instant::now();
        instance.deliver(0, [reply]);
        assert!(instance.lock().pings[&key].reply.is_some());
        drop(waiting);
        assert!(instance.lock().pings.is_empty());
    }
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
