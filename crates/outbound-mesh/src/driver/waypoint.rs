use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Instant;

use tokio::sync::watch;

use crate::config::BidirectionalWaypoint;
use crate::node::registration::WaypointAuthority;
use crate::node::Node;

/// 整表更新授权，返回前撤销每个活动驱动中已失去授权的登记。
pub struct WaypointSender {
    updates: watch::Sender<(u64, BidirectionalWaypoint)>,
    authorities: Mutex<Vec<Weak<Mutex<WaypointAuthority>>>>,
}

impl WaypointSender {
    pub fn new(initial: BidirectionalWaypoint) -> Self {
        Self {
            updates: watch::channel((0, initial)).0,
            authorities: Mutex::default(),
        }
    }

    pub fn current(&self) -> BidirectionalWaypoint {
        self.updates.borrow().1.clone()
    }

    pub fn subscribe(&self) -> WaypointUpdates {
        let mut authorities = self
            .authorities
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut receiver = self.updates.subscribe();
        let (generation, value) = receiver.borrow_and_update().clone();
        let authority = Arc::new(Mutex::new(WaypointAuthority::new(value)));
        authorities.retain(|entry| entry.strong_count() != 0);
        authorities.push(Arc::downgrade(&authority));
        WaypointUpdates {
            receiver,
            generation,
            authority,
        }
    }

    pub fn replace(&self, value: BidirectionalWaypoint) {
        let mut authorities = self
            .authorities
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.updates.send_if_modified(|(generation, current)| {
            if *current == value {
                return false;
            }
            let now = Instant::now();
            authorities.retain(|entry| {
                let Some(authority) = entry.upgrade() else {
                    return false;
                };
                authority
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .replace(value.clone(), now);
                true
            });
            if current.enabled != value.enabled {
                *generation = generation.wrapping_add(1);
            }
            *current = value;
            true
        });
    }
}

/// 本实例的双向途经点配置及起始开关版本。
pub struct WaypointUpdates {
    pub(crate) receiver: watch::Receiver<(u64, BidirectionalWaypoint)>,
    generation: u64,
    pub(crate) authority: Arc<Mutex<WaypointAuthority>>,
}

impl WaypointUpdates {
    pub fn channel(initial: BidirectionalWaypoint) -> (WaypointSender, Self) {
        let sender = WaypointSender::new(initial);
        let updates = sender.subscribe();
        (sender, updates)
    }

    pub(crate) async fn changed(&mut self) -> Option<(BidirectionalWaypoint, bool)> {
        self.receiver.changed().await.ok()?;
        Some(self.take_current())
    }

    fn take_current(&mut self) -> (BidirectionalWaypoint, bool) {
        let (generation, value) = self.receiver.borrow_and_update().clone();
        let changed = self.generation != generation;
        self.generation = generation;
        (value, changed)
    }
}

pub(super) fn attach(node: &mut Node, updates: Option<&mut WaypointUpdates>, now: Instant) {
    if let Some(updates) = updates {
        node.authority = Arc::clone(&updates.authority);
        let (value, changed) = updates.take_current();
        node.set_bidirectional_waypoint(value, changed, now);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use ring::rand::SystemRandom;
    use serde_json::json;

    use super::*;
    use crate::config::{encode_key, MeshConfig, MeshSettings, Role, SecurityMode, WaypointConfig};
    use crate::secure::noise::KeyPair;
    use crate::waypoint::leases::Leases;
    use crate::waypoint::registration::{Registration, Reply, Target};
    use crate::IpNet;

    const MEMBER: [u8; 32] = [1; 32];
    pub(crate) const FIRST: &str = "192.0.2.11";
    const SECOND: &str = "192.0.2.12";

    pub(crate) fn settings() -> MeshSettings {
        let range = IpNet::parse(crate::scope::INTRANET_RANGES[0]).unwrap();
        let IpAddr::V4(network) = range.network() else {
            panic!("测试配置需要一个 IPv4 内网");
        };
        let host = Ipv4Addr::from(u32::from(network) + 1);
        let mut settings = serde_json::from_value::<MeshConfig>(json!({
            "config_version": 1,
            "network": {"name": "office", "secret": "fixture", "kind": "legacy"},
            "node": {"address": format!("{host}/24"), "role": "access"},
            "peers": [{"server": "peer.example", "port": 40000}],
        }))
        .unwrap()
        .validate()
        .unwrap();
        // 运行时合同使用文档地址，入口校验仍须使用真实允许的内网范围。
        settings.address = IpNet::parse("192.0.2.1/24").unwrap();
        settings.role = Role::Full;
        settings.security = SecurityMode::ForwardSecrecy;
        settings.relay = true;
        settings.waypoint_relay = true;
        settings
    }

    pub(crate) fn enabled(settings: &MeshSettings, targets: &[&str]) -> BidirectionalWaypoint {
        let grants: Vec<_> = targets
            .iter()
            .map(|target| json!({"member_key": encode_key(&MEMBER), "to_peer": target}))
            .collect();
        serde_json::from_value::<WaypointConfig>(json!({"enabled": true, "grants": grants}))
            .unwrap()
            .validate(settings)
            .unwrap()
    }

    pub(crate) fn with_isolated_leases(updates: WaypointUpdates) -> WaypointUpdates {
        updates.authority.lock().unwrap().leases = Leases::isolated();
        updates
    }

    pub(crate) fn seed(
        updates: &WaypointUpdates,
        peer: u32,
        target: &str,
        now: Instant,
    ) -> Registration {
        let mut request = Registration {
            final_peer_id: peer,
            target: Target::Peer(target.parse().unwrap()),
            registration_id: 0,
        };
        let mut authority = updates.authority.lock().unwrap();
        let Some(Reply::Granted(id)) =
            authority
                .leases
                .register(MEMBER, request, now, &SystemRandom::new())
        else {
            panic!("测试登记未成功");
        };
        request.registration_id = id;
        request
    }

    pub(crate) fn has(updates: &WaypointUpdates, request: Registration, now: Instant) -> bool {
        updates
            .authority
            .lock()
            .unwrap()
            .leases
            .has_registration(MEMBER, request, now)
    }

    #[test]
    fn simulated_expiry_stays_within_its_test_subscription() {
        let enabled = enabled(&settings(), &[FIRST]);
        let (sender, first) = WaypointUpdates::channel(enabled);
        let first = with_isolated_leases(first);
        let second = with_isolated_leases(sender.subscribe());
        let now = Instant::now();
        let first_lease = seed(&first, 11, FIRST, now);
        let second_lease = seed(&second, 11, FIRST, now);
        assert!(has(&first, first_lease, now));
        assert!(has(&second, second_lease, now));

        second
            .authority
            .lock()
            .unwrap()
            .leases
            .expire(now + Duration::from_secs(90));
        assert!(!has(&second, second_lease, now));
        assert!(has(&first, first_lease, now));
    }

    #[test]
    fn removing_and_restoring_one_grant_does_not_restore_its_lease() {
        let settings = settings();
        let both = enabled(&settings, &[FIRST, SECOND]);
        let (sender, updates) = WaypointUpdates::channel(both.clone());
        let updates = with_isolated_leases(updates);
        let now = Instant::now();
        let first = seed(&updates, 11, FIRST, now);
        let second = seed(&updates, 12, SECOND, now);

        sender.replace(enabled(&settings, &[SECOND]));
        assert!(!has(&updates, first, now));
        assert!(has(&updates, second, now));

        sender.replace(both);
        assert!(updates.receiver.has_changed().unwrap());
        assert!(!has(&updates, first, now));
        assert!(has(&updates, second, now));
    }

    #[tokio::test]
    async fn disabling_revokes_every_subscriber_before_the_drivers_consume_updates() {
        let enabled = enabled(&settings(), &[FIRST]);
        let (sender, first) = WaypointUpdates::channel(enabled.clone());
        let mut first = with_isolated_leases(first);
        let second = with_isolated_leases(sender.subscribe());
        let now = Instant::now();
        let first_lease = seed(&first, 11, FIRST, now);
        let second_lease = seed(&second, 11, FIRST, now);

        sender.replace(BidirectionalWaypoint::default());
        sender.replace(enabled.clone());
        assert!(!has(&first, first_lease, now));
        assert!(!has(&second, second_lease, now));
        assert!(first.receiver.has_changed().unwrap());
        let (value, changed) = first.changed().await.unwrap();
        assert!(changed);
        assert!(value == enabled);
    }

    #[test]
    fn a_starting_driver_binds_the_authority_with_the_latest_configuration() {
        let settings = settings();
        let on = enabled(&settings, &[FIRST]);
        let (sender, mut updates) =
            WaypointUpdates::channel(settings.bidirectional_waypoint.clone());
        let closed = sender.subscribe();
        drop(closed);
        sender.replace(on.clone());
        assert_eq!(sender.authorities.lock().unwrap().len(), 1);

        let now = Instant::now();
        let rng = SystemRandom::new();
        let key = KeyPair::generate(&rng).unwrap();
        let mut node = Node::new(settings, key, &rng, now).unwrap();
        attach(&mut node, Some(&mut updates), now);
        assert!(Arc::ptr_eq(&node.authority, &updates.authority));
        assert!(node.settings().bidirectional_waypoint == on);
        assert!(!updates.receiver.has_changed().unwrap());
    }
}
