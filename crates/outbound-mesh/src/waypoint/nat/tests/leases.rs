use std::net::IpAddr;

use ring::rand::SystemRandom;

use super::*;
use crate::waypoint::registration::{Registration, Reply};

fn lease(leases: &mut Leases, owner: [u8; 32], target: Target, now: Instant) -> u64 {
    let request = Registration {
        final_peer_id: 7,
        target,
        registration_id: 0,
    };
    match leases.register_bound(owner, B, request, now, &SystemRandom::new()) {
        Some(Reply::Granted(id)) => id,
        _ => panic!("登记失败"),
    }
}

fn ingress(sender: [u8; 32], registration: u64) -> Ingress {
    Ingress {
        sender,
        registration,
        initiator: 100,
        local: local4(),
    }
}

#[test]
fn only_the_registered_member_is_translated_and_only_within_its_target() {
    let (t0, mut leases, mut table) = (Instant::now(), Leases::isolated(), table());
    let id = lease(&mut leases, A, Target::Subnet(remote4()), t0);
    let owns = |address: IpAddr| address == host4();
    let mut packet = udp(host4(), remote4(), (5000, 53));
    translate_forward(&mut table, &leases, ingress(A, id), owns, &mut packet, t0).unwrap();
    assert_eq!(check(&packet).0, local4());

    let attempts: [(Ingress, IpAddr, IpAddr, Reject); 5] = [
        // 其他成员借用登记编号。
        (
            ingress(OTHER, id),
            host4(),
            remote4(),
            Reject::NotAuthorized,
        ),
        // 没有登记。
        (
            ingress(A, id + 1),
            host4(),
            remote4(),
            Reject::NotAuthorized,
        ),
        // 目的不在登记的目标内：不是开放代理。
        (
            ingress(A, id),
            host4(),
            ip("192.0.2.51"),
            Reject::OutOfScope,
        ),
        (
            ingress(A, id),
            host4(),
            ip("203.0.113.77"),
            Reject::OutOfScope,
        ),
        // 伪造源地址。
        (
            ingress(A, id),
            ip("198.51.100.99"),
            remote4(),
            Reject::OutOfScope,
        ),
    ];
    for (ingress, src, dst, expected) in attempts {
        let mut packet = udp(src, dst, (6000, 53));
        let before = packet.clone();
        let result = translate_forward(&mut table, &leases, ingress, owns, &mut packet, t0);
        assert_eq!(result, Err(expected));
        assert_eq!(packet, before, "拒绝的包不被改写");
    }
    assert_eq!(table.len(), 1);
}

#[test]
fn revocation_expiry_and_lost_authorization_clear_mappings_synchronously() {
    let t0 = Instant::now();
    let owns = |address: IpAddr| address == host4();
    for how in ["revoke", "expire", "retain"] {
        let (mut leases, mut table) = (Leases::isolated(), table());
        let id = lease(&mut leases, A, Target::Peer(remote4()), t0);
        let mut packet = udp(host4(), remote4(), (5000, 53));
        translate_forward(&mut table, &leases, ingress(A, id), owns, &mut packet, t0).unwrap();
        let now = match how {
            "revoke" => {
                leases.revoke(A, id);
                t0 + secs(1)
            }
            "expire" => t0 + secs(60),
            _ => {
                leases.retain_authorized(t0 + secs(1), |_, _| false);
                t0 + secs(1)
            }
        };
        leases.expire(now);
        table.retain_registrations(|id| leases.lookup(id, now).is_some(), now);
        assert_eq!(table.len(), 0, "{how}");
        // 旧应答被丢弃，新包不再被转换。
        let mut late = udp(remote4(), local4(), (53, 5000));
        let returned = translate_return(&mut table, &leases, B, local4(), &mut late, now);
        assert_eq!(returned, Err(Reject::Retired), "{how}");
        let mut again = udp(host4(), remote4(), (5001, 53));
        let result = translate_forward(&mut table, &leases, ingress(A, id), owns, &mut again, now);
        assert_eq!(result, Err(Reject::NotAuthorized), "{how}");
    }
}

#[test]
fn return_path_checks_the_lease_even_before_the_sweep() {
    let (t0, mut leases, mut table) = (Instant::now(), Leases::isolated(), table());
    let id = lease(&mut leases, A, Target::Peer(remote6()), t0);
    let ingress = Ingress {
        sender: A,
        registration: id,
        initiator: 100,
        local: local6(),
    };
    let mut packet = udp(host6(), remote6(), (5000, 53));
    let owns = |address: IpAddr| address == host6();
    translate_forward(&mut table, &leases, ingress, owns, &mut packet, t0).unwrap();
    let mut reply = udp(remote6(), local6(), (53, 5000));
    let returned = translate_return(&mut table, &leases, B, local6(), &mut reply, t0).unwrap();
    assert_eq!(
        returned,
        Returned {
            initiator: 100,
            registration: id,
            member: A
        }
    );
    assert_eq!(check(&reply), (remote6(), host6(), (53, 5000)));
    leases.revoke(A, id);
    let mut late = udp(remote6(), local6(), (53, 5000));
    let result = translate_return(&mut table, &leases, B, local6(), &mut late, t0);
    assert_eq!(result, Err(Reject::NotAuthorized));
    assert_eq!(table.len(), 0);
}
