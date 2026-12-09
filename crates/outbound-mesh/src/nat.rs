//! NAT discovery of one node, without I/O (spec §20.1, §20.3): which local
//! UDP sockets have a known mapped address, when the NAT type is measured
//! again, and which socket takes part in hole punching.
//!
//! The node asks the driver to send Binding requests from a socket
//! ([`Probe`]) and is told what came back ([`Nat::finished`]). All of this
//! is this node's own design (spec §20.1, §20.3, "我方设计").

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::stun::{self, nat_type, Sample};

/// A local UDP socket of the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Endpoint {
    /// A UDP listening socket, by its port. It takes new sessions from
    /// anyone.
    Listener(u16),
    /// A socket the node opened for hole punching. It takes a new session
    /// only from an address a member asked this node to punch towards
    /// (spec §20.3, "我方设计"), and its own sessions' answers and data.
    Punch(u32),
}

/// The punch socket a node without a UDP listener measures its NAT from and
/// punches with.
pub const BASE_PUNCH: u32 = 0;
/// Punch sockets one node keeps at most, the base one included.
pub const MAX_PUNCH_SOCKETS: usize = 4;
/// A punch socket without a session, pending dial, punch window or traffic
/// for this long is closed by the driver (the base one never).
pub const PUNCH_IDLE: Duration = Duration::from_secs(2 * 60);
/// The NAT type is measured again after about this long.
pub const REFRESH: Duration = Duration::from_secs(5 * 60);
/// A measurement that found no server or no answer is repeated after this
/// long.
pub const RETRY: Duration = Duration::from_secs(30);
/// The shortest time between two measurements, whatever the reason.
pub const MIN_GAP: Duration = Duration::from_secs(5);
/// A measurement the driver does not report within this long is given up.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Servers asked in one measurement, configured ones and neighbours'
/// listening ports together.
pub const MAX_SERVERS: usize = 6;

/// What is known of one local socket.
#[derive(Clone, Debug)]
pub struct Slot {
    /// The port the socket is bound to.
    pub local_port: u16,
    pub mapped_v4: Option<SocketAddr>,
    pub mapped_v6: Option<SocketAddr>,
    /// A member was told this socket's mapped address by a `force_new`
    /// call of `SelectPunchListener`.
    pub handed: bool,
}

impl Slot {
    fn new(local_port: u16) -> Self {
        Self {
            local_port,
            mapped_v4: None,
            mapped_v6: None,
            handed: false,
        }
    }

    /// The mapped address for a peer of the family of `peer`.
    pub fn mapped_for(&self, peer: SocketAddr) -> Option<SocketAddr> {
        if peer.ip().to_canonical().is_ipv4() {
            self.mapped_v4
        } else {
            self.mapped_v6
        }
    }

    fn any_mapped(&self) -> Option<SocketAddr> {
        self.mapped_v4.or(self.mapped_v6)
    }
}

/// The result of the measurement of the primary socket, for the route
/// information and the status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatInfo {
    /// A `NatType` value (spec §2.2).
    pub nat_type: i32,
    pub mapped_v4: Option<SocketAddr>,
    pub mapped_v6: Option<SocketAddr>,
    /// Unix time of the measurement: seconds and nanoseconds.
    pub checked_at: Option<(i64, i32)>,
}

/// A measurement the driver is asked to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub endpoint: Endpoint,
    /// Echoed in the report, so that a late one is told from the current.
    pub round: u64,
    /// Servers by address.
    pub servers: Vec<SocketAddr>,
    /// Configured servers as `host:port` text; the driver resolves them.
    pub names: Vec<String>,
}

struct Running {
    endpoint: Endpoint,
    round: u64,
    started: Instant,
}

/// Why `SelectPunchListener` has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectError {
    /// No suitable socket has a mapped address (yet).
    NoMapping,
}

/// The NAT discovery state of a node.
pub struct Nat {
    configured: Vec<String>,
    slots: BTreeMap<Endpoint, Slot>,
    /// Punch sockets asked for and not yet open.
    opening: BTreeSet<u32>,
    next_id: u32,
    /// UDP listening ports of neighbours, from their `GetIpList`.
    neighbour_ports: BTreeMap<u32, Vec<u16>>,
    running: Option<Running>,
    round: u64,
    info: NatInfo,
    /// Something changed that calls for a new measurement.
    dirty: bool,
    last_start: Option<Instant>,
    next_at: Option<Instant>,
    /// Distinct server addresses of the last measurement.
    last_servers: usize,
    /// A spare punch socket was asked for (`force_new`).
    spare_wanted: bool,
}

impl Nat {
    /// `configured`: the `stun` setting, `host:port` each.
    pub fn new(configured: Vec<String>) -> Self {
        Self {
            configured,
            slots: BTreeMap::new(),
            opening: BTreeSet::new(),
            next_id: BASE_PUNCH + 1,
            neighbour_ports: BTreeMap::new(),
            running: None,
            round: 0,
            info: NatInfo::default(),
            dirty: false,
            last_start: None,
            next_at: None,
            last_servers: 0,
            spare_wanted: false,
        }
    }

    /// The result of the last measurement.
    pub fn info(&self) -> NatInfo {
        self.info
    }

    /// The listeners the driver bound: one slot for each UDP port.
    pub fn set_listeners(&mut self, ports: &[u16]) {
        self.slots
            .retain(|endpoint, _| !matches!(endpoint, Endpoint::Listener(_)));
        for port in ports {
            self.slots
                .insert(Endpoint::Listener(*port), Slot::new(*port));
        }
        self.dirty = true;
    }

    /// The socket the node's own NAT type is measured from: the first UDP
    /// listener, else the base punch socket.
    pub fn primary(&self) -> Endpoint {
        self.slots
            .keys()
            .find(|endpoint| matches!(endpoint, Endpoint::Listener(_)))
            .copied()
            .unwrap_or(Endpoint::Punch(BASE_PUNCH))
    }

    /// The addresses or the network of this machine changed: measure
    /// again.
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// The UDP listening ports `peer` announced.
    pub fn set_neighbour_ports(&mut self, peer: u32, ports: Vec<u16>) {
        self.neighbour_ports.insert(peer, ports);
    }

    pub fn neighbour_ports(&self, peer: u32) -> Option<&[u16]> {
        self.neighbour_ports.get(&peer).map(Vec::as_slice)
    }

    /// Forgets neighbours that are gone.
    pub fn retain_neighbours(&mut self, keep: &BTreeSet<u32>) {
        self.neighbour_ports.retain(|peer, _| keep.contains(peer));
    }

    /// The slot of a socket, if the node knows it.
    pub fn slot(&self, endpoint: Endpoint) -> Option<&Slot> {
        self.slots.get(&endpoint)
    }

    /// A punch socket is open on `local_port`.
    pub fn punch_opened(&mut self, id: u32, local_port: u16) {
        self.opening.remove(&id);
        self.slots
            .insert(Endpoint::Punch(id), Slot::new(local_port));
        // A new socket is measured soon; the primary one also starts the
        // node's own measurement.
        if Endpoint::Punch(id) == self.primary() {
            self.dirty = true;
        }
    }

    /// A punch socket could not be opened or is closed.
    pub fn punch_closed(&mut self, id: u32) {
        self.opening.remove(&id);
        self.slots.remove(&Endpoint::Punch(id));
    }

    fn punch_count(&self) -> usize {
        self.slots
            .keys()
            .filter(|endpoint| matches!(endpoint, Endpoint::Punch(_)))
            .count()
            + self.opening.len()
    }

    /// An id for one more punch socket, when the limit allows.
    pub fn open_spare(&mut self) -> Option<u32> {
        if self.punch_count() >= MAX_PUNCH_SOCKETS {
            return None;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.opening.insert(id);
        Some(id)
    }

    /// The base punch socket is wanted and not there: its id.
    fn base_missing(&self) -> bool {
        self.primary() == Endpoint::Punch(BASE_PUNCH)
            && !self.slots.contains_key(&Endpoint::Punch(BASE_PUNCH))
            && !self.opening.contains(&BASE_PUNCH)
    }

    /// `SelectPunchListener` (spec §20.3 step 1): the socket a member
    /// punches towards and its mapped address. Without `force_new` the
    /// first UDP listener with a mapped address, else the base punch
    /// socket; with it a punch socket that no member was handed yet (one
    /// is opened for the next call when there is none).
    pub fn select(&mut self, force_new: bool) -> Result<(Endpoint, SocketAddr), SelectError> {
        let pick = |slots: &BTreeMap<Endpoint, Slot>, wanted: &dyn Fn(Endpoint, &Slot) -> bool| {
            slots
                .iter()
                .find(|(endpoint, slot)| wanted(**endpoint, slot) && slot.any_mapped().is_some())
                .map(|(endpoint, slot)| (*endpoint, slot.any_mapped()))
        };
        let found = if force_new {
            pick(&self.slots, &|endpoint, slot| {
                matches!(endpoint, Endpoint::Punch(id) if id != BASE_PUNCH) && !slot.handed
            })
        } else {
            pick(&self.slots, &|endpoint, _| {
                matches!(endpoint, Endpoint::Listener(_))
            })
            .or_else(|| {
                pick(&self.slots, &|endpoint, _| {
                    endpoint == Endpoint::Punch(BASE_PUNCH)
                })
            })
        };
        if force_new {
            // The next call finds a fresh one.
            self.spare_wanted = true;
        }
        match found {
            Some((endpoint, Some(mapped))) => {
                if force_new {
                    if let Some(slot) = self.slots.get_mut(&endpoint) {
                        slot.handed = true;
                    }
                }
                Ok((endpoint, mapped))
            }
            _ => Err(SelectError::NoMapping),
        }
    }

    /// The socket a member's `SendPunchPacketCone` names by the mapped
    /// address it was given.
    pub fn socket_of(&self, mapped: SocketAddr) -> Option<Endpoint> {
        let mapped = canonical(mapped);
        self.slots
            .iter()
            .find(|(_, slot)| {
                slot.mapped_v4.map(canonical) == Some(mapped)
                    || slot.mapped_v6.map(canonical) == Some(mapped)
            })
            .map(|(endpoint, _)| *endpoint)
    }

    /// The socket this node dials from when it is behind a NAT, and its
    /// mapped address towards `peer` (spec §20.2 step 3, §20.3 step 3): the
    /// first UDP listener with a mapped address towards the family of
    /// `peer`, else the base punch socket.
    pub fn dial_socket(&self, peer: SocketAddr) -> Option<(Endpoint, SocketAddr)> {
        let mut candidates: Vec<(Endpoint, &Slot)> = self
            .slots
            .iter()
            .map(|(endpoint, slot)| (*endpoint, slot))
            .collect();
        candidates.sort_by_key(|(endpoint, _)| match endpoint {
            Endpoint::Listener(_) => (0, 0),
            Endpoint::Punch(id) => (1, *id),
        });
        candidates
            .into_iter()
            .find_map(|(endpoint, slot)| slot.mapped_for(peer).map(|mapped| (endpoint, mapped)))
    }

    /// Whether this node may be reached from outside by hole punching: its
    /// own measurement found no NAT or a cone.
    pub fn punchable(&self) -> bool {
        matches!(
            stun::NatClass::from_wire(self.info.nat_type),
            stun::NatClass::Open | stun::NatClass::Cone
        )
    }

    /// Works out what the node does now: the measurement to ask the driver
    /// for, if one is due. `neighbours` are the addresses of connected
    /// neighbours' UDP listening ports (already filtered); `local_ips` the
    /// addresses of this machine, which must be known; `jitter` any `u32`.
    pub fn plan(
        &mut self,
        neighbours: &[SocketAddr],
        local_ips: &[IpAddr],
        now: Instant,
        jitter: u32,
    ) -> Plan {
        let mut plan = Plan::default();
        if let Some(running) = &self.running {
            if now.saturating_duration_since(running.started) < PROBE_TIMEOUT {
                return plan;
            }
            // Never reported: treated as an empty answer.
            let (endpoint, round) = (running.endpoint, running.round);
            self.running = None;
            self.finished(endpoint, round, &[], local_ips, now, None, jitter);
        }
        if local_ips.is_empty() {
            return plan;
        }
        let mut servers: Vec<SocketAddr> = Vec::new();
        let mut names: Vec<String> = Vec::new();
        for entry in &self.configured {
            match entry.parse::<SocketAddr>() {
                Ok(address) => {
                    if !servers.contains(&address) {
                        servers.push(address);
                    }
                }
                Err(_) => names.push(entry.clone()),
            }
        }
        for address in neighbours {
            if !servers.contains(address) {
                servers.push(*address);
            }
        }
        servers.truncate(MAX_SERVERS);
        names.truncate(MAX_SERVERS.saturating_sub(servers.len()));
        if servers.is_empty() && names.is_empty() {
            return plan;
        }
        // The base punch socket is opened once there is somebody to ask.
        if self.base_missing() {
            self.opening.insert(BASE_PUNCH);
            plan.open.push(BASE_PUNCH);
        }
        if self.spare_wanted {
            if let Some(id) = self.open_spare() {
                self.spare_wanted = false;
                plan.open.push(id);
            }
        }
        // A socket whose mapped address is not known yet comes first.
        let unmeasured = self
            .slots
            .iter()
            .find(|(endpoint, slot)| **endpoint != self.primary() && slot.any_mapped().is_none())
            .map(|(endpoint, _)| *endpoint);
        let primary = self.primary();
        if !self.slots.contains_key(&primary) {
            return plan;
        }
        let too_soon = self
            .last_start
            .is_some_and(|at| now.saturating_duration_since(at) < MIN_GAP);
        let distinct: BTreeSet<IpAddr> = servers
            .iter()
            .map(|address| address.ip().to_canonical())
            .collect();
        let more_servers = distinct.len() > self.last_servers
            && stun::NatClass::from_wire(self.info.nat_type) == stun::NatClass::Unknown;
        let primary_due = self.dirty
            || self.last_start.is_none()
            || self.next_at.is_some_and(|at| now >= at)
            || more_servers;
        let endpoint = match unmeasured {
            Some(endpoint) if !too_soon => endpoint,
            _ if primary_due && !too_soon => primary,
            _ => return plan,
        };
        self.round += 1;
        self.running = Some(Running {
            endpoint,
            round: self.round,
            started: now,
        });
        self.last_start = Some(now);
        if endpoint == primary {
            self.dirty = false;
            self.last_servers = distinct.len();
            // Another measurement in case this one gets no answer.
            self.next_at = Some(now + jittered(RETRY, jitter));
        }
        plan.probe = Some(Probe {
            endpoint,
            round: self.round,
            servers,
            names,
        });
        plan
    }

    /// The driver reports what a measurement got: `samples` are the
    /// servers' answers as (server, mapped address). Returns whether the
    /// node's own result changed.
    #[allow(clippy::too_many_arguments)]
    pub fn finished(
        &mut self,
        endpoint: Endpoint,
        round: u64,
        samples: &[Sample],
        local_ips: &[IpAddr],
        now: Instant,
        unix: Option<(i64, i32)>,
        jitter: u32,
    ) -> bool {
        let current = self
            .running
            .as_ref()
            .map(|running| (running.endpoint, running.round));
        match current {
            Some((running, current)) if running == endpoint && current == round => {
                self.running = None;
            }
            // A report of a measurement that is not the current one.
            Some(_) => return false,
            None => {}
        }
        let mapped_of = |want_v4: bool| {
            samples
                .iter()
                .find(|sample| sample.server.ip().to_canonical().is_ipv4() == want_v4)
                .map(|sample| canonical(sample.mapped))
        };
        let (mapped_v4, mapped_v6) = (mapped_of(true), mapped_of(false));
        let local_port = match self.slots.get_mut(&endpoint) {
            Some(slot) => {
                slot.mapped_v4 = mapped_v4;
                slot.mapped_v6 = mapped_v6;
                slot.local_port
            }
            None => return false,
        };
        if endpoint != self.primary() {
            return false;
        }
        let next = NatInfo {
            nat_type: if samples.is_empty() {
                nat_type::UNKNOWN
            } else {
                stun::classify(local_port, local_ips, samples)
            },
            mapped_v4,
            mapped_v6,
            checked_at: unix,
        };
        self.next_at =
            Some(now + jittered(if samples.is_empty() { RETRY } else { REFRESH }, jitter));
        let changed = (next.nat_type, next.mapped_v4, next.mapped_v6)
            != (self.info.nat_type, self.info.mapped_v4, self.info.mapped_v6);
        self.info = next;
        changed
    }
}

/// What [`Nat::plan`] decided.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Punch sockets to open (ids).
    pub open: Vec<u32>,
    /// A measurement to make.
    pub probe: Option<Probe>,
}

/// An IPv4-mapped IPv6 address as IPv4.
pub fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

/// `base` spread by up to 20 % either way with `jitter` (any `u32`).
fn jittered(base: Duration, jitter: u32) -> Duration {
    let permille = 800 + u64::from(jitter) * 400 / u64::from(u32::MAX);
    Duration::from_millis(base.as_millis() as u64 * permille / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn sample(server: &str, mapped: &str) -> Sample {
        Sample {
            server: sa(server),
            mapped: sa(mapped),
        }
    }

    fn base_nat() -> Nat {
        let mut nat = Nat::new(Vec::new());
        nat.set_listeners(&[]);
        nat
    }

    #[test]
    fn nothing_is_measured_without_a_server_or_without_the_machines_addresses() {
        let now = Instant::now();
        let mut nat = base_nat();
        assert_eq!(nat.plan(&[], &[ip("192.168.1.2")], now, 0), Plan::default());
        let servers = [sa("198.18.1.1:11010")];
        assert_eq!(nat.plan(&servers, &[], now, 0), Plan::default());
    }

    #[test]
    fn the_base_punch_socket_is_opened_once_a_server_exists_and_measured_after() {
        let now = Instant::now();
        let mut nat = base_nat();
        let servers = [sa("198.18.1.1:11010")];
        let locals = [ip("192.168.1.2")];
        let plan = nat.plan(&servers, &locals, now, 0);
        assert_eq!(plan.open, vec![BASE_PUNCH]);
        assert!(plan.probe.is_none());
        // Not asked for again while it opens.
        assert!(nat.plan(&servers, &locals, now, 0).open.is_empty());
        nat.punch_opened(BASE_PUNCH, 40000);
        let plan = nat.plan(&servers, &locals, now, 0);
        let probe = plan.probe.unwrap();
        assert_eq!(probe.endpoint, Endpoint::Punch(BASE_PUNCH));
        assert_eq!(probe.servers, servers.to_vec());
        // One measurement at a time.
        assert_eq!(nat.plan(&servers, &locals, now, 0), Plan::default());
    }

    #[test]
    fn a_cone_is_found_with_two_servers_and_the_result_is_kept() {
        let now = Instant::now();
        let mut nat = base_nat();
        let servers = [sa("198.18.1.1:11010"), sa("198.18.1.4:11010")];
        let locals = [ip("192.168.1.2")];
        nat.plan(&servers, &locals, now, 0);
        nat.punch_opened(BASE_PUNCH, 40000);
        let probe = nat.plan(&servers, &locals, now, 0).probe.unwrap();
        let samples = [
            sample("198.18.1.1:11010", "203.0.113.5:40000"),
            sample("198.18.1.4:11010", "203.0.113.5:40000"),
        ];
        let changed = nat.finished(
            probe.endpoint,
            probe.round,
            &samples,
            &locals,
            now,
            Some((7, 0)),
            0,
        );
        assert!(changed);
        let info = nat.info();
        assert_eq!(info.nat_type, nat_type::PORT_RESTRICTED_CONE);
        assert_eq!(info.mapped_v4, Some(sa("203.0.113.5:40000")));
        assert_eq!(info.checked_at, Some((7, 0)));
        assert!(nat.punchable());
        // The same result again is no change.
        let later = now + Duration::from_secs(400);
        let probe = nat.plan(&servers, &locals, later, 0).probe.unwrap();
        assert!(!nat.finished(
            probe.endpoint,
            probe.round,
            &samples,
            &locals,
            later,
            None,
            0
        ));
    }

    #[test]
    fn a_report_of_an_old_round_is_ignored() {
        let now = Instant::now();
        let mut nat = base_nat();
        let servers = [sa("198.18.1.1:11010")];
        let locals = [ip("192.168.1.2")];
        nat.plan(&servers, &locals, now, 0);
        nat.punch_opened(BASE_PUNCH, 40000);
        let probe = nat.plan(&servers, &locals, now, 0).probe.unwrap();
        let stale = [sample("198.18.1.1:11010", "198.18.1.9:1")];
        assert!(!nat.finished(
            probe.endpoint,
            probe.round + 5,
            &stale,
            &locals,
            now,
            None,
            0
        ));
        assert_eq!(nat.info(), NatInfo::default());
    }

    #[test]
    fn a_probe_that_is_never_reported_is_given_up_and_the_type_is_unknown() {
        let now = Instant::now();
        let mut nat = base_nat();
        let servers = [sa("198.18.1.1:11010")];
        let locals = [ip("192.168.1.2")];
        nat.plan(&servers, &locals, now, 0);
        nat.punch_opened(BASE_PUNCH, 40000);
        assert!(nat.plan(&servers, &locals, now, 0).probe.is_some());
        let later = now + PROBE_TIMEOUT + Duration::from_secs(1);
        // The give-up and the next measurement may come in one step.
        nat.plan(&servers, &locals, later, 0);
        assert_eq!(nat.info().nat_type, nat_type::UNKNOWN);
    }

    #[test]
    fn a_change_of_addresses_or_a_new_server_brings_the_next_measurement_forward() {
        let now = Instant::now();
        let mut nat = base_nat();
        let locals = [ip("192.168.1.2")];
        let one = [sa("198.18.1.1:11010")];
        nat.plan(&one, &locals, now, 0);
        nat.punch_opened(BASE_PUNCH, 40000);
        let probe = nat.plan(&one, &locals, now, 0).probe.unwrap();
        nat.finished(
            probe.endpoint,
            probe.round,
            &[sample("198.18.1.1:11010", "203.0.113.5:40000")],
            &locals,
            now,
            None,
            0,
        );
        // One server: type unknown; a second one is worth measuring again,
        // but not within the minimum gap.
        let two = [sa("198.18.1.1:11010"), sa("198.18.1.4:11010")];
        assert!(nat
            .plan(&two, &locals, now + Duration::from_secs(1), 0)
            .probe
            .is_none());
        let soon = now + MIN_GAP + Duration::from_secs(1);
        assert!(nat.plan(&two, &locals, soon, 0).probe.is_some());
    }

    #[test]
    fn listeners_are_measured_before_anything_else_and_are_the_primary_socket() {
        let now = Instant::now();
        let mut nat = Nat::new(vec![
            "198.18.1.9:3478".into(),
            "stun.example.net:3478".into(),
        ]);
        nat.set_listeners(&[11010]);
        assert_eq!(nat.primary(), Endpoint::Listener(11010));
        let plan = nat.plan(&[sa("198.18.1.1:11010")], &[ip("192.168.1.2")], now, 0);
        assert!(plan.open.is_empty());
        let probe = plan.probe.unwrap();
        assert_eq!(probe.endpoint, Endpoint::Listener(11010));
        assert_eq!(
            probe.servers,
            vec![sa("198.18.1.9:3478"), sa("198.18.1.1:11010")]
        );
        assert_eq!(probe.names, vec!["stun.example.net:3478".to_string()]);
    }

    #[test]
    fn at_most_six_servers_are_asked() {
        let now = Instant::now();
        let mut nat = base_nat();
        let servers: Vec<SocketAddr> = (1..=10)
            .map(|n| sa(&format!("198.18.1.{n}:11010")))
            .collect();
        nat.plan(&servers, &[ip("192.168.1.2")], now, 0);
        nat.punch_opened(BASE_PUNCH, 40000);
        let probe = nat
            .plan(&servers, &[ip("192.168.1.2")], now, 0)
            .probe
            .unwrap();
        assert_eq!(probe.servers.len(), MAX_SERVERS);
    }

    fn punchable_nat(now: Instant) -> Nat {
        let mut nat = base_nat();
        let locals = [ip("192.168.1.2")];
        let servers = [sa("198.18.1.1:11010"), sa("198.18.1.4:11010")];
        nat.plan(&servers, &locals, now, 0);
        nat.punch_opened(BASE_PUNCH, 40000);
        let probe = nat.plan(&servers, &locals, now, 0).probe.unwrap();
        nat.finished(
            probe.endpoint,
            probe.round,
            &[
                sample("198.18.1.1:11010", "203.0.113.5:40000"),
                sample("198.18.1.4:11010", "203.0.113.5:40000"),
            ],
            &locals,
            now,
            None,
            0,
        );
        nat
    }

    #[test]
    fn select_hands_out_the_base_socket_and_names_it_by_its_mapped_address() {
        let now = Instant::now();
        let mut nat = punchable_nat(now);
        let (endpoint, mapped) = nat.select(false).unwrap();
        assert_eq!(endpoint, Endpoint::Punch(BASE_PUNCH));
        assert_eq!(mapped, sa("203.0.113.5:40000"));
        assert_eq!(nat.socket_of(sa("203.0.113.5:40000")), Some(endpoint));
        assert_eq!(nat.socket_of(sa("203.0.113.5:40001")), None);
        // The mapped IPv4 address also matches as a mapped IPv6 one.
        assert_eq!(
            nat.socket_of(sa("[::ffff:203.0.113.5]:40000")),
            Some(endpoint)
        );
    }

    #[test]
    fn select_without_a_mapped_address_fails() {
        let now = Instant::now();
        let mut nat = base_nat();
        assert_eq!(nat.select(false), Err(SelectError::NoMapping));
        assert_eq!(nat.select(true), Err(SelectError::NoMapping));
    }

    #[test]
    fn force_new_waits_for_a_spare_socket_and_hands_each_out_once() {
        let now = Instant::now();
        let mut nat = punchable_nat(now);
        // No spare yet: the call fails and one is opened.
        assert_eq!(nat.select(true), Err(SelectError::NoMapping));
        let servers = [sa("198.18.1.1:11010"), sa("198.18.1.4:11010")];
        let locals = [ip("192.168.1.2")];
        let later = now + MIN_GAP + Duration::from_secs(1);
        let plan = nat.plan(&servers, &locals, later, 0);
        assert_eq!(plan.open, vec![1]);
        nat.punch_opened(1, 41000);
        let probe = nat.plan(&servers, &locals, later, 0).probe.unwrap();
        assert_eq!(probe.endpoint, Endpoint::Punch(1));
        nat.finished(
            probe.endpoint,
            probe.round,
            &[sample("198.18.1.1:11010", "203.0.113.5:41000")],
            &locals,
            later,
            None,
            0,
        );
        // The spare's answer does not change the node's own result.
        assert_eq!(nat.info().mapped_v4, Some(sa("203.0.113.5:40000")));
        let (endpoint, mapped) = nat.select(true).unwrap();
        assert_eq!(endpoint, Endpoint::Punch(1));
        assert_eq!(mapped, sa("203.0.113.5:41000"));
        // Handed out: the next force_new needs another.
        assert_eq!(nat.select(true), Err(SelectError::NoMapping));
    }

    #[test]
    fn at_most_four_punch_sockets_exist() {
        let now = Instant::now();
        let mut nat = punchable_nat(now);
        for expected in 1..MAX_PUNCH_SOCKETS as u32 {
            let id = nat.open_spare().unwrap();
            assert_eq!(id, expected);
            nat.punch_opened(id, 41000 + id as u16);
        }
        assert_eq!(nat.open_spare(), None);
        nat.punch_closed(2);
        assert!(nat.open_spare().is_some());
    }

    #[test]
    fn the_dial_socket_prefers_a_listener_and_matches_the_family() {
        let now = Instant::now();
        let mut nat = Nat::new(Vec::new());
        nat.set_listeners(&[11010]);
        let locals = [ip("192.168.1.2")];
        let servers = [sa("198.18.1.1:11010"), sa("198.18.1.4:11010")];
        let probe = nat.plan(&servers, &locals, now, 0).probe.unwrap();
        nat.finished(
            probe.endpoint,
            probe.round,
            &[
                sample("198.18.1.1:11010", "203.0.113.5:11010"),
                sample("198.18.1.4:11010", "203.0.113.5:11010"),
            ],
            &locals,
            now,
            None,
            0,
        );
        assert_eq!(
            nat.dial_socket(sa("198.18.2.1:11010")),
            Some((Endpoint::Listener(11010), sa("203.0.113.5:11010")))
        );
        // No IPv6 mapping: no dial socket towards an IPv6 peer.
        assert_eq!(nat.dial_socket(sa("[2001:db8::1]:11010")), None);
    }
}
