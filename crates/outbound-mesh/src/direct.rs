//! Direct connections to members learned from the route table (spec §20.2),
//! without I/O: the `DirectConnectorRpc` messages, the candidate filter,
//! the retry schedule and the per-member state that the status shows.
//!
//! The pieces the specification leaves open are this node's own design
//! (spec §20.2, "我方策略"): who is tried (always on a legacy network's full
//! node, on demand otherwise), how candidates are filtered, how often a
//! member is tried again, and how `SendUdpHolePunchPacket` is limited.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::config::{NetworkKind, Role, Transport};
use crate::nat::Endpoint;
use crate::net::IpNet;
use crate::route::messages::{decode_ipv4, decode_ipv6, encode_ipv4, encode_ipv6};
use crate::stun::NatClass;
use crate::wire::pb::{PbError, Reader, Writer};

/// Service name (spec §11.4).
pub const SERVICE: &str = "DirectConnectorRpc";
/// `GetIpList` method.
pub const METHOD_GET_IP_LIST: u32 = 1;
/// `SendUdpHolePunchPacket` method.
pub const METHOD_SEND_UDP_HOLE_PUNCH_PACKET: u32 = 2;

/// Service name of the hole punching methods (spec §11.4, §20.3).
pub const PUNCH_SERVICE: &str = "UdpHolePunchRpc";
/// `SelectPunchListener` method.
pub const METHOD_SELECT_PUNCH_LISTENER: u32 = 1;
/// `SendPunchPacketCone` method.
pub const METHOD_SEND_PUNCH_PACKET_CONE: u32 = 2;

/// Packets per batch of a `SendPunchPacketCone` call at most (a larger
/// request is cut down to it).
pub const CONE_MAX_PER_BATCH: u32 = 4;
/// Batches of one call at most.
pub const CONE_MAX_BATCHES: u32 = 10;
/// Shortest wait between batches, in milliseconds.
pub const CONE_MIN_INTERVAL_MS: u32 = 100;
/// Packets of one call at most, whatever the product of the three.
pub const CONE_MAX_PACKETS: u32 = 40;
/// What this node asks for (spec §20.3 step 2): 2 packets, 5 batches, 400 ms
/// apart.
pub const CONE_ASK: ConeSchedule = ConeSchedule {
    per_batch: 2,
    batches: 5,
    interval_ms: 400,
};
/// Time between the `SendPunchPacketCone` call and the first Syn (spec
/// §20.3 step 3); the Syn also waits for the answer to the call.
pub const PUNCH_SYN_DELAY: Duration = Duration::from_millis(200);
/// Time between two Syns of a hole punching dial until the Sack comes (spec
/// §20.3.1 item 7, "我方设计"; an ordinary dial never resends, spec §3.2).
pub const PUNCH_SYN_RESEND: Duration = Duration::from_millis(200);
/// How long a hole punching dial resends its Syn: past the member's whole
/// punching ([`CONE_ASK`]: 5 batches 400 ms apart) and the first delay, and
/// no longer than a dial waits for a Sack.
pub const PUNCH_SYN_WINDOW: Duration = Duration::from_secs(3);
/// HolePunch packets sent from the punching socket to the member's mapped
/// address right before the first Syn (spec §20.3.1 item 7).
pub const PUNCH_OPENERS: u8 = 2;

/// When, counted from the first Syn of a hole punching dial, its Syn is sent
/// again: every [`PUNCH_SYN_RESEND`], while the time is short of
/// [`PUNCH_SYN_WINDOW`]. The dial stops sending at the Sack, or when the
/// offsets run out.
pub fn punch_syn_offsets() -> impl Iterator<Item = Duration> {
    let step = PUNCH_SYN_RESEND;
    (1u32..)
        .map(move |n| step * n)
        .take_while(|offset| *offset < PUNCH_SYN_WINDOW)
}
/// Time a step of a punch (an answer to a call) may take.
pub const PUNCH_STEP_TIMEOUT: Duration = Duration::from_secs(6);
/// Wait before the first Syn to a UDP candidate that the member was asked to
/// punch towards (spec §20.2 step 3), so that its packet leads the Syn.
pub const ASSIST_DELAY: Duration = Duration::from_millis(250);
/// UDP ports of one member `SendUdpHolePunchPacket` is asked for.
pub const MAX_ASSIST_PORTS: usize = 2;

/// Most candidate endpoints tried for one member in one attempt.
pub const MAX_CANDIDATES: usize = 16;
/// Members tried at the same time (asking for addresses or dialling).
pub const MAX_CONCURRENT: usize = 8;
/// First wait after a failed attempt.
pub const BACKOFF_MIN: Duration = Duration::from_secs(30);
/// Longest wait after failed attempts.
pub const BACKOFF_MAX: Duration = Duration::from_secs(10 * 60);
/// Wait after a connection that was up and then ended, before the next
/// attempt; the failure count is not raised by it.
pub const REDIAL_AFTER_SUCCESS: Duration = BACKOFF_MIN;
/// A member counts as in use for this long after the last packet to or
/// from it (on-demand networks, spec §1.3.1, §15.6).
pub const ON_DEMAND_WINDOW: Duration = Duration::from_secs(60);
/// Entries of one repeated field of an address list this node accepts.
pub const MAX_LIST_ENTRIES: usize = 64;
/// Longest listener URL accepted.
const MAX_URL: usize = 256;
/// Members whose last traffic is remembered.
const MAX_TRAFFIC: usize = 4096;

/// Hole punching one peer may ask for per second.
pub const PUNCH_PER_PEER_PER_SECOND: u32 = 2;
/// Hole punching all peers together may ask for per minute.
pub const PUNCH_PER_MINUTE: u32 = 60;
/// Peers the hole punching limit keeps a record of.
const PUNCH_PEERS: usize = 1024;

/// `GetIpList` answer (spec §20.2): 1 Ipv4Addr public address, 2 `rep`
/// Ipv4Addr interface addresses, 3 Ipv6Addr public address, 4 `rep`
/// Ipv6Addr interface addresses, 5 `rep` Url listeners.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpList {
    pub public_ipv4: Option<Ipv4Addr>,
    pub interface_ipv4: Vec<Ipv4Addr>,
    pub public_ipv6: Option<Ipv6Addr>,
    pub interface_ipv6: Vec<Ipv6Addr>,
    /// Listener URLs such as `tcp://0.0.0.0:11010` (spec §2.2).
    pub listeners: Vec<String>,
}

impl IpList {
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        if let Some(address) = self.public_ipv4 {
            writer.message(1, &encode_ipv4(address));
        }
        for address in &self.interface_ipv4 {
            writer.message(2, &encode_ipv4(*address));
        }
        if let Some(address) = self.public_ipv6 {
            writer.message(3, &encode_ipv6(address));
        }
        for address in &self.interface_ipv6 {
            writer.message(4, &encode_ipv6(*address));
        }
        for url in &self.listeners {
            let mut message = Writer::new();
            message.str(1, url);
            writer.message(5, &message.finish());
        }
        writer.finish()
    }

    /// Fields this node does not know are skipped; a repeated field with
    /// more than [`MAX_LIST_ENTRIES`] entries is refused.
    pub fn decode(message: &[u8]) -> Result<Self, PbError> {
        let mut list = Self::default();
        let mut reader = Reader::new(message);
        while let Some((field, value)) = reader.next()? {
            match field {
                1 => list.public_ipv4 = Some(decode_ipv4(value.bytes(field)?)?),
                2 => {
                    if list.interface_ipv4.len() >= MAX_LIST_ENTRIES {
                        return Err(PbError::TooMany(field));
                    }
                    list.interface_ipv4.push(decode_ipv4(value.bytes(field)?)?);
                }
                3 => list.public_ipv6 = Some(decode_ipv6(value.bytes(field)?)?),
                4 => {
                    if list.interface_ipv6.len() >= MAX_LIST_ENTRIES {
                        return Err(PbError::TooMany(field));
                    }
                    list.interface_ipv6.push(decode_ipv6(value.bytes(field)?)?);
                }
                5 => {
                    if list.listeners.len() >= MAX_LIST_ENTRIES {
                        return Err(PbError::TooMany(field));
                    }
                    list.listeners.push(decode_url(value.bytes(field)?)?);
                }
                _ => {}
            }
        }
        Ok(list)
    }
}

fn decode_url(message: &[u8]) -> Result<String, PbError> {
    let mut url = String::new();
    let mut reader = Reader::new(message);
    while let Some((field, value)) = reader.next()? {
        if field == 1 {
            let text = value.str(field)?;
            if text.len() > MAX_URL {
                return Err(PbError::BadValue(field));
            }
            url = text.to_owned();
        }
    }
    Ok(url)
}

/// `SendUdpHolePunchPacket` request (spec §20.2 step 3): 1 SocketAddr
/// `connector_addr`, 2 `uint32` `listener_port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HolePunchRequest {
    pub connector: SocketAddr,
    pub listener_port: u32,
}

impl HolePunchRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer
            .message(1, &encode_socket_addr(self.connector))
            .u32(2, self.listener_port);
        writer.finish()
    }

    pub fn decode(message: &[u8]) -> Result<Self, PbError> {
        let mut connector = None;
        let mut listener_port = 0;
        let mut reader = Reader::new(message);
        while let Some((field, value)) = reader.next()? {
            match field {
                1 => connector = Some(decode_socket_addr(value.bytes(field)?)?),
                2 => listener_port = value.u32(field)?,
                _ => {}
            }
        }
        Ok(Self {
            connector: connector.ok_or(PbError::BadValue(1))?,
            listener_port,
        })
    }
}

/// `UdpHolePunchRpc.SelectPunchListener` request (spec §20.3 step 1): 1
/// `bool` `force_new`, 2 `bool` `prefer_port_mapping`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelectRequest {
    pub force_new: bool,
    pub prefer_port_mapping: bool,
}

impl SelectRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer
            .bool(1, self.force_new)
            .bool(2, self.prefer_port_mapping);
        writer.finish()
    }

    pub fn decode(message: &[u8]) -> Result<Self, PbError> {
        let mut request = Self::default();
        let mut reader = Reader::new(message);
        while let Some((field, value)) = reader.next()? {
            match field {
                1 => request.force_new = value.bool(field)?,
                2 => request.prefer_port_mapping = value.bool(field)?,
                _ => {}
            }
        }
        Ok(request)
    }
}

/// The `SelectPunchListener` answer: 1 SocketAddr, the mapped address of
/// the chosen socket.
pub fn encode_select_response(mapped: SocketAddr) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.message(1, &encode_socket_addr(mapped));
    writer.finish()
}

pub fn decode_select_response(message: &[u8]) -> Result<SocketAddr, PbError> {
    let mut mapped = None;
    let mut reader = Reader::new(message);
    while let Some((field, value)) = reader.next()? {
        if field == 1 {
            mapped = Some(decode_socket_addr(value.bytes(field)?)?);
        }
    }
    mapped.ok_or(PbError::BadValue(1))
}

/// How many packets `SendPunchPacketCone` sends and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConeSchedule {
    /// Packets in each batch.
    pub per_batch: u32,
    pub batches: u32,
    /// Milliseconds between batches.
    pub interval_ms: u32,
}

/// Longest wait between batches, in milliseconds.
pub const CONE_MAX_INTERVAL_MS: u32 = 2000;

impl ConeSchedule {
    /// The request cut down to this node's limits: at most
    /// [`CONE_MAX_PER_BATCH`] packets a batch, [`CONE_MAX_BATCHES`] batches,
    /// at least [`CONE_MIN_INTERVAL_MS`] (and at most
    /// [`CONE_MAX_INTERVAL_MS`]) between them, [`CONE_MAX_PACKETS`] in all.
    /// `None` for a request that asks for no packet at all.
    pub fn clamped(self) -> Option<Self> {
        if self.per_batch == 0 || self.batches == 0 {
            return None;
        }
        let per_batch = self.per_batch.min(CONE_MAX_PER_BATCH);
        let batches = self
            .batches
            .min(CONE_MAX_BATCHES)
            .min(CONE_MAX_PACKETS / per_batch);
        Some(Self {
            per_batch,
            batches,
            interval_ms: self
                .interval_ms
                .clamp(CONE_MIN_INTERVAL_MS, CONE_MAX_INTERVAL_MS),
        })
    }

    /// Packets the schedule sends.
    pub fn packets(&self) -> u32 {
        self.per_batch * self.batches
    }
}

/// `UdpHolePunchRpc.SendPunchPacketCone` request (spec §20.3 step 2): 1
/// SocketAddr `listener_mapped_addr` (the receiver's own mapped address, to
/// say which socket sends), 2 SocketAddr `dest_addr` (the caller's mapped
/// address, where the packets go), 3 `uint32` `transaction_id`, 4 `uint32`
/// packets a batch, 5 `uint32` batches, 6 `uint32` milliseconds between
/// batches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConeRequest {
    pub listener_mapped: SocketAddr,
    pub dest: SocketAddr,
    pub transaction_id: u32,
    pub schedule: ConeSchedule,
}

impl ConeRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer
            .message(1, &encode_socket_addr(self.listener_mapped))
            .message(2, &encode_socket_addr(self.dest))
            .u32(3, self.transaction_id)
            .u32(4, self.schedule.per_batch)
            .u32(5, self.schedule.batches)
            .u32(6, self.schedule.interval_ms);
        writer.finish()
    }

    pub fn decode(message: &[u8]) -> Result<Self, PbError> {
        let mut listener_mapped = None;
        let mut dest = None;
        let mut request = ConeSchedule {
            per_batch: 0,
            batches: 0,
            interval_ms: 0,
        };
        let mut transaction_id = 0;
        let mut reader = Reader::new(message);
        while let Some((field, value)) = reader.next()? {
            match field {
                1 => listener_mapped = Some(decode_socket_addr(value.bytes(field)?)?),
                2 => dest = Some(decode_socket_addr(value.bytes(field)?)?),
                3 => transaction_id = value.u32(field)?,
                4 => request.per_batch = value.u32(field)?,
                5 => request.batches = value.u32(field)?,
                6 => request.interval_ms = value.u32(field)?,
                _ => {}
            }
        }
        Ok(Self {
            listener_mapped: listener_mapped.ok_or(PbError::BadValue(1))?,
            dest: dest.ok_or(PbError::BadValue(2))?,
            transaction_id,
            schedule: request,
        })
    }
}

/// Whether the hole punching writes its steps to stderr: the environment
/// variable `ANIXOPS_MESH_DEBUG` names `punch` (spec §20.3.1 item 7).
pub fn punch_debug() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("ANIXOPS_MESH_DEBUG")
            .is_ok_and(|value| value.split(',').any(|word| word.trim() == "punch"))
    })
}

/// What a node does when the direct candidates of a member failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchDecision {
    /// Hole punching may work: try it.
    Go,
    /// It cannot, or there is nothing to punch; the attempt fails with this
    /// reason, or with the reason of the failed dialling when `None`.
    Skip(Option<Reason>),
}

/// Whether to punch, from the NAT classes of this node and the member
/// (spec §20.3, "我方设计"): hole punching helps when at least one end is
/// behind a NAT and not both are symmetric; a node that does not know its
/// own NAT cannot tell the member where to send. The classes are the
/// node's own measurement and the member's announced `udp_nat`.
pub fn punch_decision(own: NatClass, peer: NatClass) -> PunchDecision {
    match (own, peer) {
        (NatClass::Unknown, NatClass::Cone | NatClass::Symmetric) => {
            PunchDecision::Skip(Some(Reason::NatUnknown))
        }
        (NatClass::Unknown, _) | (NatClass::Open, NatClass::Open) => PunchDecision::Skip(None),
        (NatClass::Symmetric, NatClass::Symmetric) => {
            PunchDecision::Skip(Some(Reason::SymmetricNat))
        }
        _ => PunchDecision::Go,
    }
}

/// [`punch_decision`] for a node whose own NAT type is unknown but whose
/// mapped address was measured (spec §20.3.1 item 1): it is behind a NAT
/// and knows where to tell the member to send, only a single server answered
/// so cone and symmetric cannot be told apart. It tries as a cone would
/// unless the member is symmetric; a failed attempt backs off as usual.
pub fn punch_decision_mapped(own: NatClass, own_mapped: bool, peer: NatClass) -> PunchDecision {
    if own == NatClass::Unknown && own_mapped && peer != NatClass::Symmetric {
        return PunchDecision::Go;
    }
    punch_decision(own, peer)
}

/// Where the hole punching of one member is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchStep {
    /// `SelectPunchListener` was asked; the call times out at `deadline`.
    Selecting { deadline: Instant },
    /// `SendPunchPacketCone` was asked for the member's socket at `remote`.
    /// The Syn goes out at `syn_at` or when the answer arrives, whichever is
    /// later (spec §20.3 step 3).
    Sending {
        remote: SocketAddr,
        syn_at: Instant,
        answered: bool,
        deadline: Instant,
    },
    /// The Syn went out; the driver reports how it ended.
    Dialing,
}

/// The hole punching this node runs towards one member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchSession {
    pub attempt: u64,
    /// The local socket the Syn leaves from.
    pub endpoint: Endpoint,
    /// That socket's mapped address, where the member sends its packets.
    pub local: SocketAddr,
    pub step: PunchStep,
}

/// `SocketAddr` (spec §2.2): 1 Ipv4Addr or 2 Ipv6Addr, 3 `uint32` port.
fn encode_socket_addr(address: SocketAddr) -> Vec<u8> {
    let mut writer = Writer::new();
    match address.ip() {
        IpAddr::V4(ip) => writer.message(1, &encode_ipv4(ip)),
        IpAddr::V6(ip) => writer.message(2, &encode_ipv6(ip)),
    };
    writer.u32(3, u32::from(address.port()));
    writer.finish()
}

fn decode_socket_addr(message: &[u8]) -> Result<SocketAddr, PbError> {
    let mut ip = None;
    let mut port = 0;
    let mut reader = Reader::new(message);
    while let Some((field, value)) = reader.next()? {
        match field {
            1 => ip = Some(IpAddr::V4(decode_ipv4(value.bytes(field)?)?)),
            2 => ip = Some(IpAddr::V6(decode_ipv6(value.bytes(field)?)?)),
            3 => port = u16::try_from(value.u32(field)?).map_err(|_| PbError::BadValue(field))?,
            _ => {}
        }
    }
    Ok(SocketAddr::new(ip.ok_or(PbError::BadValue(1))?, port))
}

fn scheme(transport: Transport) -> &'static str {
    match transport {
        Transport::Tcp => "tcp",
        Transport::Udp => "udp",
    }
}

/// The URL a listener is announced as: `tcp://1.2.3.4:11010`,
/// `udp://[::]:11010` (an unspecified address stands for every address of
/// the machine).
pub fn listener_url(transport: Transport, address: SocketAddr) -> String {
    format!("{}://{address}", scheme(transport))
}

/// A listener URL: its transport, the address it names (`None` for an
/// unspecified address or a name, which stand for the candidate addresses)
/// and its port. `None` for another scheme, a missing or zero port.
pub fn parse_url(url: &str) -> Option<(Transport, Option<IpAddr>, u16)> {
    let (name, rest) = url.split_once("://")?;
    let transport = match name.to_ascii_lowercase().as_str() {
        "tcp" => Transport::Tcp,
        "udp" => Transport::Udp,
        _ => return None,
    };
    let authority = rest.split(['/', '?']).next()?;
    let (host, port) = authority.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let address = host
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
        .filter(|ip| !ip.is_unspecified());
    Some((transport, address, port))
}

/// What a candidate address is checked against.
pub struct Filter<'a> {
    /// This machine's own addresses.
    pub local: &'a [IpAddr],
    /// The mesh's own address space: virtual subnets and installed routes
    /// (a connection to an address there would run inside the tunnel).
    pub mesh: &'a [IpNet],
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_link_local(),
        IpAddr::V6(ip) => ip.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// Addresses nothing is ever sent to: unspecified, loopback, multicast,
/// broadcast, and the IPv4 "this network" and reserved blocks.
fn is_special(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return true;
    }
    match ip {
        IpAddr::V4(ip) => ip.is_broadcast() || ip.octets()[0] == 0 || ip.octets()[0] >= 240,
        IpAddr::V6(_) => false,
    }
}

/// Whether this node may try to connect to `ip` (spec §20.2 step 2, and
/// this node's filter): not special, not link-local, not this machine's own
/// address, and not inside the mesh's own address space.
pub fn candidate_ok(ip: IpAddr, filter: &Filter<'_>) -> bool {
    let ip = ip.to_canonical();
    !is_special(ip)
        && !is_link_local(ip)
        && !filter.local.iter().any(|own| own.to_canonical() == ip)
        && !filter.mesh.iter().any(|net| net.contains(ip))
}

/// Whether a hole punching packet may be sent to `address`: a real port and
/// no unspecified, loopback, multicast or broadcast address.
pub fn punch_target_ok(address: SocketAddr) -> bool {
    address.port() != 0 && !is_special(address.ip().to_canonical())
}

/// One endpoint to try.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub transport: Transport,
    pub address: SocketAddr,
}

/// The endpoints to try for an answer (spec §20.2 step 2): every listener's
/// transport and port with every acceptable address, interface addresses
/// first, then the public ones, then addresses named by a listener URL. At
/// most `max`, each endpoint once.
pub fn targets(list: &IpList, filter: &Filter<'_>, max: usize) -> Vec<Target> {
    let listeners: Vec<(Transport, Option<IpAddr>, u16)> = list
        .listeners
        .iter()
        .filter_map(|url| parse_url(url))
        .collect();
    let mut ips: Vec<IpAddr> = Vec::new();
    let mut add = |ip: IpAddr| {
        let ip = ip.to_canonical();
        if !ips.contains(&ip) && candidate_ok(ip, filter) {
            ips.push(ip);
        }
    };
    list.interface_ipv4
        .iter()
        .for_each(|ip| add(IpAddr::V4(*ip)));
    list.interface_ipv6
        .iter()
        .for_each(|ip| add(IpAddr::V6(*ip)));
    list.public_ipv4
        .into_iter()
        .for_each(|ip| add(IpAddr::V4(ip)));
    list.public_ipv6
        .into_iter()
        .for_each(|ip| add(IpAddr::V6(ip)));
    listeners
        .iter()
        .filter_map(|(_, ip, _)| *ip)
        .for_each(&mut add);
    let mut out: Vec<Target> = Vec::new();
    for ip in ips {
        for (transport, named, port) in &listeners {
            // A listener bound to one address is reached at that address
            // only.
            if named.is_some_and(|named| named != ip) {
                continue;
            }
            let target = Target {
                transport: *transport,
                address: SocketAddr::new(ip, *port),
            };
            if !out.contains(&target) {
                out.push(target);
                if out.len() >= max {
                    return out;
                }
            }
        }
    }
    out
}

/// Whether this node tries every member (a full node of a legacy network,
/// like the reference behaviour) or only the members in use (spec §20.2,
/// "我方策略").
pub fn always_attempts(kind: NetworkKind, role: Role) -> bool {
    kind == NetworkKind::Legacy && role == Role::Full
}

/// The wait after the `failures`-th failed attempt in a row: 30 s doubling
/// up to 10 min, spread by up to 20 % either way with `jitter` (any `u32`).
pub fn backoff_delay(failures: u32, jitter: u32) -> Duration {
    let doubled = failures.saturating_sub(1).min(16);
    let base = (BACKOFF_MIN.as_millis() as u64)
        .saturating_mul(1u64 << doubled)
        .min(BACKOFF_MAX.as_millis() as u64);
    // 800_000..=1_200_000 per million: fine enough that the middle of the
    // spread is the plain value to well under a millisecond per second.
    let ppm = 800_000 + u64::from(jitter) * 400_000 / u64::from(u32::MAX);
    Duration::from_micros(base * ppm / 1000).min(BACKOFF_MAX)
}

/// What the status shows about the direct connection to a member
/// (`mesh-status.md`, `members[].direct.state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Connected,
    Trying,
    Backoff,
    Disabled,
    NotAttempted,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Connected => "connected",
            State::Trying => "trying",
            State::Backoff => "backoff",
            State::Disabled => "disabled",
            State::NotAttempted => "not_attempted",
        }
    }
}

/// Why a member is in its state (`members[].direct.reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The member announces `disable_p2p`.
    PeerDisableP2p,
    /// This node's own `node.p2p` is `false`: it makes no direct attempts
    /// (spec §20.2.1).
    LocalDisableP2p,
    /// Its answer held no candidate this node may try.
    NoCandidates,
    /// Every candidate failed to connect or to complete the handshake.
    AllCandidatesFailed,
    /// The address list could not be fetched (no answer, an error).
    RpcFailed,
    /// A direct connection was up and ended; the next attempt waits a
    /// while.
    ConnectionEnded,
    /// On-demand networks: no packet to or from the member lately.
    OnDemandIdle,
    /// The member's route information has not arrived yet.
    NoRouteInfo,
    /// Waiting for a free place among [`MAX_CONCURRENT`] attempts.
    Queued,
    /// Both ends are behind a symmetric NAT (or the member is, and it asks
    /// not to be connected to): hole punching cannot work (spec §20.3).
    SymmetricNat,
    /// Hole punching was tried and no connection came up.
    PunchFailed,
    /// Hole punching could not start: this node has no socket with a
    /// measured mapped address.
    PunchNoSocket,
    /// The member did not name a usable socket (`SelectPunchListener`
    /// timed out, was refused or answered with an unusable address).
    PunchSelectFailed,
    /// The member did not agree to send packets (`SendPunchPacketCone`
    /// timed out or was refused).
    PunchConeFailed,
    /// The direct candidates failed and this node does not know its own
    /// NAT type (no STUN answer), so it cannot punch.
    NatUnknown,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::PeerDisableP2p => "peer_disable_p2p",
            Reason::LocalDisableP2p => "local_disable_p2p",
            Reason::NoCandidates => "no_candidates",
            Reason::AllCandidatesFailed => "all_candidates_failed",
            Reason::RpcFailed => "rpc_failed",
            Reason::ConnectionEnded => "connection_ended",
            Reason::OnDemandIdle => "on_demand_idle",
            Reason::NoRouteInfo => "no_route_info",
            Reason::Queued => "queued",
            Reason::SymmetricNat => "symmetric_nat",
            Reason::PunchFailed => "punch_failed",
            Reason::PunchNoSocket => "punch_no_socket",
            Reason::PunchSelectFailed => "punch_select_failed",
            Reason::PunchConeFailed => "punch_cone_failed",
            Reason::NatUnknown => "nat_unknown",
        }
    }
}

/// How a direct connection came up (`members[].direct.method`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// By dialling an address the member listens on (spec §20.2).
    Listener,
    /// By hole punching (spec §20.3).
    Punch,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Listener => "listener",
            Method::Punch => "punch",
        }
    }
}

/// Where an attempt to connect to a member is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Waiting for the member's address list.
    Asking,
    /// Dialling its candidates.
    Dialing,
    /// Hole punching.
    Punching,
}

/// The direct connection to one member, for the status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub reason: Option<Reason>,
    /// Failed attempts in a row.
    pub failures: u32,
    /// How the connection came up, while `state` is `connected`: `punch`
    /// for any connection made by hole punching (this node's Syn, or the
    /// member's after this node was asked to punch towards it), `listener`
    /// for one this node dialled to a listening address; `None` for a
    /// connection the member opened to this node's own listener (not told
    /// apart) and when unknown.
    pub method: Option<Method>,
}

/// What [`Connector::round`] needs to know about a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberFacts {
    pub peer: u32,
    /// A direct connection to it is up.
    pub neighbour: bool,
    /// Its route information has arrived.
    pub known: bool,
    /// It announces `disable_p2p`.
    pub peer_disables: bool,
    /// It announces `need_p2p`: it asks to be connected to even when no
    /// packet goes its way.
    pub peer_needs: bool,
}

/// What [`Connector::round`] decided.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Members to ask for their address list: (member, attempt).
    pub ask: Vec<(u32, u64)>,
    /// Members whose attempt in progress is cancelled.
    pub cancel: Vec<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Idle,
    /// The address list was asked for; the attempt number.
    Asking(u64),
    /// Dialling the candidates of this attempt.
    Dialing(u64),
    /// Hole punching, after the candidates failed (spec §20.3).
    Punching(u64),
}

struct Entry {
    stage: Stage,
    failures: u32,
    retry_at: Option<Instant>,
    shown: Status,
    /// How the connection that is up came up.
    method: Option<Method>,
}

impl Entry {
    fn new() -> Self {
        Self {
            stage: Stage::Idle,
            failures: 0,
            retry_at: None,
            shown: Status {
                state: State::NotAttempted,
                reason: Some(Reason::NoRouteInfo),
                failures: 0,
                method: None,
            },
            method: None,
        }
    }

    fn show(&mut self, state: State, reason: Option<Reason>) {
        self.shown = Status {
            state,
            reason,
            failures: self.failures,
            method: if state == State::Connected {
                self.method
            } else {
                None
            },
        };
    }
}

/// The direct connector of one node: which members are tried now, and the
/// state of each.
pub struct Connector {
    always: bool,
    /// `node.p2p` is `false`: no member is ever tried.
    switched_off: bool,
    entries: BTreeMap<u32, Entry>,
    traffic: BTreeMap<u32, Instant>,
    next_attempt: u64,
}

impl Connector {
    /// `always`: see [`always_attempts`].
    pub fn new(always: bool) -> Self {
        Self {
            always,
            switched_off: false,
            entries: BTreeMap::new(),
            traffic: BTreeMap::new(),
            next_attempt: 1,
        }
    }

    /// With `p2p` false (`node.p2p`, spec §20.2.1) no member is tried and
    /// each shows as disabled by this node's own setting.
    pub fn with_p2p(mut self, p2p: bool) -> Self {
        self.switched_off = !p2p;
        self
    }

    /// A packet went to, or came from, `peer`.
    pub fn note_traffic(&mut self, peer: u32, now: Instant) {
        if self.always {
            return;
        }
        if self.traffic.len() >= MAX_TRAFFIC && !self.traffic.contains_key(&peer) {
            self.traffic
                .retain(|_, at| now.saturating_duration_since(*at) < ON_DEMAND_WINDOW);
            if self.traffic.len() >= MAX_TRAFFIC {
                return;
            }
        }
        self.traffic.insert(peer, now);
    }

    fn in_use(&self, peer: u32, now: Instant) -> bool {
        self.traffic
            .get(&peer)
            .is_some_and(|at| now.saturating_duration_since(*at) < ON_DEMAND_WINDOW)
    }

    /// The state to show for `peer`.
    pub fn status(&self, peer: u32) -> Option<Status> {
        self.entries.get(&peer).map(|entry| entry.shown)
    }

    /// Members that have an attempt in progress.
    pub fn trying(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.stage != Stage::Idle)
            .count()
    }

    /// Works out what to do now. `members` are the reachable members except
    /// this node.
    pub fn round(&mut self, now: Instant, members: &[MemberFacts]) -> Plan {
        let mut plan = Plan::default();
        self.entries.retain(|peer, entry| {
            let present = members.iter().any(|member| member.peer == *peer);
            if !present && entry.stage != Stage::Idle {
                plan.cancel.push(*peer);
            }
            present
        });
        self.traffic
            .retain(|_, at| now.saturating_duration_since(*at) < ON_DEMAND_WINDOW);
        let mut trying = self.trying();
        for member in members {
            let wanted = self.always || member.peer_needs || self.in_use(member.peer, now);
            let entry = self.entries.entry(member.peer).or_insert_with(Entry::new);
            let active = entry.stage != Stage::Idle;
            if member.neighbour {
                if active {
                    plan.cancel.push(member.peer);
                    trying = trying.saturating_sub(1);
                }
                // The attempt in progress is the one that made it.
                match entry.stage {
                    Stage::Punching(_) => entry.method = Some(Method::Punch),
                    Stage::Asking(_) | Stage::Dialing(_) => entry.method = Some(Method::Listener),
                    Stage::Idle => {}
                }
                entry.stage = Stage::Idle;
                entry.failures = 0;
                entry.retry_at = None;
                entry.show(State::Connected, None);
                continue;
            }
            // `node.p2p` is off: nothing is tried, whatever the member says.
            if self.switched_off {
                entry.show(State::Disabled, Some(Reason::LocalDisableP2p));
                continue;
            }
            // The direct connection ended: the next attempt waits, so that
            // a peer that keeps closing it is not dialled every second.
            if entry.shown.state == State::Connected {
                entry.method = None;
                entry.retry_at = Some(now + REDIAL_AFTER_SUCCESS);
                entry.show(State::Backoff, Some(Reason::ConnectionEnded));
            }
            if !member.known || member.peer_disables {
                if active {
                    plan.cancel.push(member.peer);
                    trying = trying.saturating_sub(1);
                    entry.stage = Stage::Idle;
                }
                if member.known {
                    entry.show(State::Disabled, Some(Reason::PeerDisableP2p));
                } else {
                    entry.show(State::NotAttempted, Some(Reason::NoRouteInfo));
                }
                continue;
            }
            if active {
                entry.show(State::Trying, None);
                continue;
            }
            if !wanted {
                entry.show(State::NotAttempted, Some(Reason::OnDemandIdle));
                continue;
            }
            if let Some(at) = entry.retry_at {
                if now < at {
                    let reason = entry
                        .shown
                        .reason
                        .filter(|_| entry.shown.state == State::Backoff);
                    entry.show(State::Backoff, reason.or(Some(Reason::AllCandidatesFailed)));
                    continue;
                }
            }
            if trying >= MAX_CONCURRENT {
                entry.show(State::NotAttempted, Some(Reason::Queued));
                continue;
            }
            let attempt = self.next_attempt;
            self.next_attempt += 1;
            entry.stage = Stage::Asking(attempt);
            entry.method = None;
            entry.show(State::Trying, None);
            trying += 1;
            plan.ask.push((member.peer, attempt));
        }
        plan
    }

    /// Records how the connection to `peer` came up when no attempt of this
    /// node's own did (see [`Status::method`]); only while it is up.
    pub fn note_method(&mut self, peer: u32, method: Method) {
        if let Some(entry) = self.entries.get_mut(&peer) {
            // A punched connection stays punched whichever side's Syn made
            // it; a listener one is only noted when nothing else says.
            let wins = entry.method.is_none() || method == Method::Punch;
            if wins && entry.method != Some(method) && entry.shown.state == State::Connected {
                entry.method = Some(method);
                entry.show(State::Connected, None);
            }
        }
    }

    /// Whether `attempt` is the one in progress for `peer`.
    pub fn is_current(&self, peer: u32, attempt: u64) -> bool {
        self.phase(peer, attempt).is_some()
    }

    /// Where `attempt` is, if it is the one in progress for `peer`.
    pub fn phase(&self, peer: u32, attempt: u64) -> Option<Phase> {
        self.entries.get(&peer).and_then(|entry| match entry.stage {
            Stage::Asking(current) if current == attempt => Some(Phase::Asking),
            Stage::Dialing(current) if current == attempt => Some(Phase::Dialing),
            Stage::Punching(current) if current == attempt => Some(Phase::Punching),
            _ => None,
        })
    }

    /// The candidates failed and the attempt goes on with hole punching.
    /// `false` when `attempt` is not the one in progress.
    pub fn punching(&mut self, peer: u32, attempt: u64) -> bool {
        if !self.is_current(peer, attempt) {
            return false;
        }
        if let Some(entry) = self.entries.get_mut(&peer) {
            entry.stage = Stage::Punching(attempt);
            entry.show(State::Trying, None);
        }
        true
    }

    /// The address list arrived and has candidates: the attempt dials.
    pub fn dialing(&mut self, peer: u32, attempt: u64) {
        if let Some(entry) = self.entries.get_mut(&peer) {
            if entry.stage == Stage::Asking(attempt) {
                entry.stage = Stage::Dialing(attempt);
            }
        }
    }

    /// The attempt failed; the member is tried again after a wait that
    /// grows with each failure in a row. `jitter` is any `u32`.
    pub fn failed(&mut self, peer: u32, attempt: u64, reason: Reason, now: Instant, jitter: u32) {
        if !self.is_current(peer, attempt) {
            return;
        }
        if let Some(entry) = self.entries.get_mut(&peer) {
            entry.stage = Stage::Idle;
            entry.failures = entry.failures.saturating_add(1);
            entry.retry_at = Some(now + backoff_delay(entry.failures, jitter));
            entry.show(State::Backoff, Some(reason));
        }
    }

    /// A connection of the attempt was established and has ended (or the
    /// member became a neighbour): no failure, but the next attempt waits
    /// [`REDIAL_AFTER_SUCCESS`].
    pub fn succeeded(&mut self, peer: u32, attempt: u64, now: Instant) {
        if !self.is_current(peer, attempt) {
            return;
        }
        if let Some(entry) = self.entries.get_mut(&peer) {
            // The driver reports the attempt as soon as its connection is
            // up, usually before `round` sees the neighbour: take the
            // method from the stage that made it now, before it is reset.
            match entry.stage {
                Stage::Punching(_) => entry.method = Some(Method::Punch),
                Stage::Asking(_) | Stage::Dialing(_) => entry.method = Some(Method::Listener),
                Stage::Idle => {}
            }
            entry.stage = Stage::Idle;
            entry.failures = 0;
            entry.retry_at = Some(now + REDIAL_AFTER_SUCCESS);
            entry.show(State::Backoff, Some(Reason::ConnectionEnded));
        }
    }
}

/// Limits `SendUdpHolePunchPacket` (spec §20.2 step 3): the call makes this
/// node send a packet to an address the caller names, so it is limited per
/// caller and in total.
#[derive(Default)]
pub struct PunchLimiter {
    peers: BTreeMap<u32, (Instant, u32)>,
    minute: Option<(Instant, u32)>,
}

impl PunchLimiter {
    /// Whether `peer` may have a packet sent now; counts it when it may.
    pub fn allow(&mut self, peer: u32, now: Instant) -> bool {
        let total = match self.minute {
            Some((start, count))
                if now.saturating_duration_since(start) < Duration::from_secs(60) =>
            {
                (start, count)
            }
            _ => (now, 0),
        };
        if total.1 >= PUNCH_PER_MINUTE {
            self.minute = Some(total);
            return false;
        }
        if self.peers.len() >= PUNCH_PEERS {
            self.peers.retain(|_, (start, _)| {
                now.saturating_duration_since(*start) < Duration::from_secs(1)
            });
        }
        let own = match self.peers.get(&peer) {
            Some(&(start, count))
                if now.saturating_duration_since(start) < Duration::from_secs(1) =>
            {
                (start, count)
            }
            _ => (now, 0),
        };
        if own.1 >= PUNCH_PER_PEER_PER_SECOND {
            self.peers.insert(peer, own);
            return false;
        }
        if !self.peers.contains_key(&peer) && self.peers.len() >= PUNCH_PEERS {
            return false;
        }
        self.peers.insert(peer, (own.0, own.1 + 1));
        self.minute = Some((total.0, total.1 + 1));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn net(text: &str) -> IpNet {
        IpNet::parse(text).unwrap()
    }

    #[test]
    fn the_address_list_round_trips_with_the_specified_field_numbers() {
        let list = IpList {
            public_ipv4: Some("203.0.113.9".parse().unwrap()),
            interface_ipv4: vec!["192.168.1.5".parse().unwrap(), "10.0.0.2".parse().unwrap()],
            public_ipv6: Some("2001:db8::9".parse().unwrap()),
            interface_ipv6: vec!["fd00::5".parse().unwrap()],
            listeners: vec!["tcp://0.0.0.0:11010".into(), "udp://[::]:11010".into()],
        };
        let bytes = list.encode();
        assert_eq!(IpList::decode(&bytes), Ok(list));
        // Field 1 is a message holding the big-endian address in its field
        // 1 (spec §2.2): tag 0x0a, length 6, tag 0x08, varint of 0xCB007109.
        assert_eq!(bytes[0], 0x0a);
        assert_eq!(&bytes[2..4], &[0x08, 0x89]);
        // An empty list is an empty message.
        assert!(IpList::default().encode().is_empty());
        assert_eq!(IpList::decode(&[]), Ok(IpList::default()));
    }

    #[test]
    fn listener_urls_are_the_wire_strings_of_field_five() {
        let list = IpList {
            listeners: vec!["tcp://1.2.3.4:11010".into()],
            ..IpList::default()
        };
        // Field 5, length 21: a Url message whose field 1 is the string.
        let mut expected = vec![0x2a, 21, 0x0a, 19];
        expected.extend_from_slice(b"tcp://1.2.3.4:11010");
        assert_eq!(list.encode(), expected);
        assert_eq!(
            listener_url(Transport::Udp, "[::]:7".parse().unwrap()),
            "udp://[::]:7"
        );
    }

    #[test]
    fn a_list_with_too_many_entries_or_a_long_url_is_refused() {
        let many = IpList {
            interface_ipv4: vec![Ipv4Addr::new(192, 168, 1, 1); MAX_LIST_ENTRIES + 1],
            ..IpList::default()
        };
        assert_eq!(IpList::decode(&many.encode()), Err(PbError::TooMany(2)));
        let long = IpList {
            listeners: vec!["x".repeat(MAX_URL + 1)],
            ..IpList::default()
        };
        assert_eq!(IpList::decode(&long.encode()), Err(PbError::BadValue(1)));
    }

    #[test]
    fn the_hole_punch_request_round_trips() {
        for connector in ["198.51.100.7:40000", "[2001:db8::1]:5"] {
            let request = HolePunchRequest {
                connector: connector.parse().unwrap(),
                listener_port: 11010,
            };
            assert_eq!(HolePunchRequest::decode(&request.encode()), Ok(request));
        }
        // Field 1 is the SocketAddr message, field 2 the port.
        let request = HolePunchRequest {
            connector: "1.2.3.4:5".parse().unwrap(),
            listener_port: 7,
        };
        assert_eq!(
            request.encode(),
            vec![0x0a, 9, 0x0a, 5, 0x08, 0x84, 0x86, 0x88, 0x08, 0x18, 5, 0x10, 7]
        );
        // No address, or a port that is not 16 bits: refused.
        assert!(HolePunchRequest::decode(&[0x10, 7]).is_err());
        let mut writer = Writer::new();
        writer.message(1, &{
            let mut address = Writer::new();
            address.message(1, &encode_ipv4(Ipv4Addr::new(1, 2, 3, 4)));
            address.u32(3, 70_000);
            address.finish()
        });
        assert!(HolePunchRequest::decode(&writer.finish()).is_err());
    }

    #[test]
    fn urls_name_a_transport_a_port_and_maybe_an_address() {
        assert_eq!(
            parse_url("tcp://0.0.0.0:11010"),
            Some((Transport::Tcp, None, 11010))
        );
        assert_eq!(
            parse_url("UDP://[::]:11010"),
            Some((Transport::Udp, None, 11010))
        );
        assert_eq!(
            parse_url("tcp://192.168.1.5:80/"),
            Some((Transport::Tcp, Some(ip("192.168.1.5")), 80))
        );
        assert_eq!(
            parse_url("udp://[fd00::5]:9"),
            Some((Transport::Udp, Some(ip("fd00::5")), 9))
        );
        assert_eq!(
            parse_url("tcp://host.example:5"),
            Some((Transport::Tcp, None, 5))
        );
        for bad in [
            "ws://1.2.3.4:80",
            "tcp://1.2.3.4",
            "tcp://1.2.3.4:0",
            "1.2.3.4:5",
            "",
        ] {
            assert_eq!(parse_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn special_addresses_are_never_candidates() {
        let filter = Filter {
            local: &[ip("192.168.1.5")],
            mesh: &[net("10.144.1.0/24"), net("172.20.0.0/16"), net("fd44::/64")],
        };
        for refused in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "240.0.0.1",
            "169.254.7.7",
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            // This machine's own address, the mesh's own space.
            "192.168.1.5",
            "::ffff:192.168.1.5",
            "10.144.1.9",
            "172.20.3.4",
            "fd44::7",
        ] {
            assert!(!candidate_ok(ip(refused), &filter), "{refused}");
        }
        for accepted in [
            "192.168.1.6",
            "198.18.1.3",
            "203.0.113.9",
            "2001:db8::1",
            "fd00::1",
        ] {
            assert!(candidate_ok(ip(accepted), &filter), "{accepted}");
        }
    }

    #[test]
    fn the_candidates_are_listeners_times_acceptable_addresses() {
        let filter = Filter {
            local: &[ip("192.168.1.5")],
            mesh: &[net("10.144.1.0/24")],
        };
        let list = IpList {
            public_ipv4: Some("203.0.113.9".parse().unwrap()),
            interface_ipv4: vec![
                "192.168.1.5".parse().unwrap(),
                "10.144.1.9".parse().unwrap(),
                "192.168.1.6".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
                "192.168.1.6".parse().unwrap(),
            ],
            public_ipv6: None,
            interface_ipv6: vec!["fe80::1".parse().unwrap()],
            listeners: vec![
                "tcp://0.0.0.0:11010".into(),
                "udp://[::]:11010".into(),
                "ws://0.0.0.0:11011".into(),
            ],
        };
        let at = |address: &str, transport| Target {
            transport,
            address: address.parse().unwrap(),
        };
        assert_eq!(
            targets(&list, &filter, MAX_CANDIDATES),
            vec![
                at("192.168.1.6:11010", Transport::Tcp),
                at("192.168.1.6:11010", Transport::Udp),
                at("203.0.113.9:11010", Transport::Tcp),
                at("203.0.113.9:11010", Transport::Udp),
            ]
        );
        // The cap applies to the endpoints.
        assert_eq!(targets(&list, &filter, 3).len(), 3);
        // Without a listener, or without an acceptable address: nothing.
        let none = IpList {
            listeners: Vec::new(),
            ..list.clone()
        };
        assert!(targets(&none, &filter, MAX_CANDIDATES).is_empty());
        assert!(targets(&IpList::default(), &filter, MAX_CANDIDATES).is_empty());
    }

    #[test]
    fn a_listener_bound_to_one_address_is_reached_there_only() {
        let filter = Filter {
            local: &[],
            mesh: &[],
        };
        let list = IpList {
            interface_ipv4: vec!["192.168.1.6".parse().unwrap(), "10.9.9.9".parse().unwrap()],
            listeners: vec!["tcp://10.9.9.9:11010".into()],
            ..IpList::default()
        };
        assert_eq!(
            targets(&list, &filter, MAX_CANDIDATES),
            vec![Target {
                transport: Transport::Tcp,
                address: "10.9.9.9:11010".parse().unwrap()
            }]
        );
        // The named address is a candidate even when the list lacks it.
        let named = IpList {
            listeners: vec!["udp://203.0.113.5:9".into()],
            ..IpList::default()
        };
        assert_eq!(targets(&named, &filter, MAX_CANDIDATES).len(), 1);
    }

    #[test]
    fn the_cap_counts_endpoints_not_addresses() {
        let filter = Filter {
            local: &[],
            mesh: &[],
        };
        let list = IpList {
            interface_ipv4: (1..=40).map(|i| Ipv4Addr::new(192, 168, 1, i)).collect(),
            listeners: vec!["tcp://0.0.0.0:1".into(), "udp://0.0.0.0:1".into()],
            ..IpList::default()
        };
        assert_eq!(
            targets(&list, &filter, MAX_CANDIDATES).len(),
            MAX_CANDIDATES
        );
    }

    #[test]
    fn a_legacy_full_node_always_tries_and_the_others_when_in_use() {
        assert!(always_attempts(NetworkKind::Legacy, Role::Full));
        assert!(!always_attempts(NetworkKind::Legacy, Role::Access));
        assert!(!always_attempts(NetworkKind::Managed, Role::Full));
        assert!(!always_attempts(NetworkKind::Managed, Role::Access));
    }

    #[test]
    fn the_wait_doubles_to_ten_minutes_with_a_fifth_of_jitter() {
        let secs = |failures, jitter| backoff_delay(failures, jitter).as_secs_f64();
        // Middle of the spread: the plain value.
        let mid = u32::MAX / 2;
        assert!((secs(1, mid) - 30.0).abs() < 0.1);
        assert!((secs(2, mid) - 60.0).abs() < 0.1);
        assert!((secs(3, mid) - 120.0).abs() < 0.1);
        assert!((secs(5, mid) - 480.0).abs() < 0.1);
        assert!(secs(6, mid) >= 479.0 && secs(6, mid) <= 600.0);
        // Never beyond the limit, however many failures.
        for failures in [6, 10, 100, u32::MAX] {
            assert!(backoff_delay(failures, mid) <= BACKOFF_MAX);
            assert!(backoff_delay(failures, u32::MAX) <= BACKOFF_MAX);
        }
        // The spread is 80 % to 120 % of the plain wait.
        assert!((secs(1, 0) - 24.0).abs() < 0.1);
        assert!((secs(1, u32::MAX) - 36.0).abs() < 0.1);
        assert!((secs(2, 0) - 48.0).abs() < 0.1);
        // No failure counts as the first.
        assert_eq!(backoff_delay(0, mid), backoff_delay(1, mid));
    }

    fn member(peer: u32) -> MemberFacts {
        MemberFacts {
            peer,
            neighbour: false,
            known: true,
            peer_disables: false,
            peer_needs: false,
        }
    }

    #[test]
    fn with_p2p_off_no_member_is_tried_and_each_shows_the_local_reason() {
        let now = Instant::now();
        // The strictest setting, a legacy full node, still asks nobody.
        let mut connector = Connector::new(true).with_p2p(false);
        let members = [
            member(1),
            MemberFacts {
                neighbour: true,
                ..member(2)
            },
            MemberFacts {
                peer_disables: true,
                ..member(3)
            },
            MemberFacts {
                known: false,
                ..member(4)
            },
            MemberFacts {
                peer_needs: true,
                ..member(5)
            },
        ];
        for round in 0..3 {
            let plan = connector.round(now + Duration::from_secs(round * 40), &members);
            assert!(plan.ask.is_empty());
            assert!(plan.cancel.is_empty());
            let shown = |peer| connector.status(peer).map(|s| (s.state, s.reason));
            let off = Some((State::Disabled, Some(Reason::LocalDisableP2p)));
            for peer in [1, 3, 4, 5] {
                assert_eq!(shown(peer), off, "member {peer}");
            }
            // A connection that exists (a configured peer) is not touched.
            assert_eq!(shown(2), Some((State::Connected, None)));
        }
        assert_eq!(Reason::LocalDisableP2p.as_str(), "local_disable_p2p");
        // On: the same members are asked again.
        let mut on = Connector::new(true).with_p2p(true);
        assert_eq!(on.round(now, &members).ask.len(), 2);
    }

    #[test]
    fn a_legacy_full_node_asks_every_member_that_allows_it() {
        let now = Instant::now();
        let mut connector = Connector::new(true);
        let members = [
            member(1),
            MemberFacts {
                neighbour: true,
                ..member(2)
            },
            MemberFacts {
                peer_disables: true,
                ..member(3)
            },
            MemberFacts {
                known: false,
                ..member(4)
            },
        ];
        let plan = connector.round(now, &members);
        assert_eq!(plan.ask.len(), 1);
        assert_eq!(plan.ask[0].0, 1);
        assert!(plan.cancel.is_empty());
        let shown = |peer| connector.status(peer).map(|s| (s.state, s.reason));
        assert_eq!(shown(1), Some((State::Trying, None)));
        assert_eq!(shown(2), Some((State::Connected, None)));
        assert_eq!(
            shown(3),
            Some((State::Disabled, Some(Reason::PeerDisableP2p)))
        );
        assert_eq!(
            shown(4),
            Some((State::NotAttempted, Some(Reason::NoRouteInfo)))
        );
        // Nothing new while the attempt runs.
        assert!(connector.round(now, &members).ask.is_empty());
    }

    #[test]
    fn an_on_demand_node_asks_only_members_with_recent_traffic() {
        let start = Instant::now();
        let mut connector = Connector::new(false);
        let members = [member(1), member(2)];
        let plan = connector.round(start, &members);
        assert!(plan.ask.is_empty());
        for peer in [1, 2] {
            let status = connector.status(peer).unwrap();
            assert_eq!(
                (status.state, status.reason),
                (State::NotAttempted, Some(Reason::OnDemandIdle))
            );
        }
        connector.note_traffic(2, start);
        let plan = connector.round(start + Duration::from_secs(1), &members);
        assert_eq!(
            plan.ask.iter().map(|(peer, _)| *peer).collect::<Vec<_>>(),
            vec![2]
        );
        // The window closes: a member without further traffic is idle again
        // once its attempt is over.
        let (peer, attempt) = plan.ask[0];
        connector.failed(peer, attempt, Reason::NoCandidates, start, 0);
        let later = start + ON_DEMAND_WINDOW + Duration::from_secs(1);
        assert!(connector.round(later, &members).ask.is_empty());
        let status = connector.status(2).unwrap();
        assert_eq!(
            (status.state, status.reason),
            (State::NotAttempted, Some(Reason::OnDemandIdle))
        );
        // A member that asks for it is tried without traffic.
        let mut asked = Connector::new(false);
        let plan = asked.round(
            start,
            &[MemberFacts {
                peer_needs: true,
                ..member(5)
            }],
        );
        assert_eq!(plan.ask.len(), 1);
        // A node that always tries ignores traffic records.
        let mut always = Connector::new(true);
        always.note_traffic(1, start);
        assert!(always.traffic.is_empty());
    }

    #[test]
    fn a_failed_attempt_waits_and_waits_longer_each_time() {
        let start = Instant::now();
        let mut connector = Connector::new(true);
        let members = [member(1)];
        let mid = u32::MAX / 2;
        let mut now = start;
        let mut waits = Vec::new();
        for round in 0..4 {
            let plan = connector.round(now, &members);
            assert_eq!(plan.ask.len(), 1, "round {round}");
            let (peer, attempt) = plan.ask[0];
            connector.dialing(peer, attempt);
            assert!(connector.is_current(peer, attempt));
            connector.failed(peer, attempt, Reason::AllCandidatesFailed, now, mid);
            let status = connector.status(1).unwrap();
            assert_eq!(status.state, State::Backoff);
            assert_eq!(status.reason, Some(Reason::AllCandidatesFailed));
            assert_eq!(status.failures, round + 1);
            // Not before the wait is over.
            let wait = backoff_delay(round + 1, mid);
            waits.push(wait);
            assert!(connector
                .round(now + wait - Duration::from_millis(1), &members)
                .ask
                .is_empty());
            assert_eq!(connector.status(1).unwrap().state, State::Backoff);
            now += wait;
        }
        assert!(waits.windows(2).all(|pair| pair[1] > pair[0]));
        // A late answer of an old attempt changes nothing.
        let plan = connector.round(now, &members);
        let (peer, attempt) = plan.ask[0];
        connector.failed(peer, attempt - 1, Reason::RpcFailed, now, mid);
        assert_eq!(connector.status(1).unwrap().state, State::Trying);
    }

    #[test]
    fn a_member_that_became_a_neighbour_or_left_cancels_the_attempt() {
        let now = Instant::now();
        let mut connector = Connector::new(true);
        let plan = connector.round(now, &[member(1), member(2)]);
        assert_eq!(plan.ask.len(), 2);
        let plan = connector.round(
            now,
            &[MemberFacts {
                neighbour: true,
                ..member(1)
            }],
        );
        let mut cancelled = plan.cancel.clone();
        cancelled.sort_unstable();
        assert_eq!(cancelled, vec![1, 2]);
        assert_eq!(connector.trying(), 0);
        assert_eq!(connector.status(1).unwrap().state, State::Connected);
        assert!(connector.status(2).is_none());
        // The failure count starts over with a connection.
        assert_eq!(connector.status(1).unwrap().failures, 0);
    }

    #[test]
    fn a_connection_that_ended_is_dialled_again_after_a_wait() {
        let now = Instant::now();
        let mut connector = Connector::new(true);
        let up = MemberFacts {
            neighbour: true,
            ..member(1)
        };
        connector.round(now, &[up]);
        assert_eq!(connector.status(1).unwrap().state, State::Connected);
        let down = [member(1)];
        let later = now + Duration::from_secs(10);
        assert!(connector.round(later, &down).ask.is_empty());
        let status = connector.status(1).unwrap();
        assert_eq!(
            (status.state, status.reason),
            (State::Backoff, Some(Reason::ConnectionEnded))
        );
        assert!(connector
            .round(
                later + REDIAL_AFTER_SUCCESS - Duration::from_millis(1),
                &down
            )
            .ask
            .is_empty());
        assert_eq!(
            connector
                .round(later + REDIAL_AFTER_SUCCESS, &down)
                .ask
                .len(),
            1
        );
    }

    #[test]
    fn at_most_eight_members_are_tried_at_once() {
        let now = Instant::now();
        let mut connector = Connector::new(true);
        let members: Vec<MemberFacts> = (1..=12).map(member).collect();
        let plan = connector.round(now, &members);
        assert_eq!(plan.ask.len(), MAX_CONCURRENT);
        assert_eq!(connector.trying(), MAX_CONCURRENT);
        let status = connector.status(12).unwrap();
        assert_eq!(
            (status.state, status.reason),
            (State::NotAttempted, Some(Reason::Queued))
        );
        // A place frees up: the next member goes.
        let (peer, attempt) = plan.ask[0];
        connector.failed(peer, attempt, Reason::RpcFailed, now, 0);
        let next = connector.round(now, &members);
        assert_eq!(next.ask.len(), 1);
        assert_eq!(next.ask[0].0, 9);
    }

    #[test]
    fn an_established_connection_that_ended_is_not_dialled_again_at_once() {
        let now = Instant::now();
        let mut connector = Connector::new(true);
        let members = [member(1)];
        let plan = connector.round(now, &members);
        let (peer, attempt) = plan.ask[0];
        connector.dialing(peer, attempt);
        connector.succeeded(peer, attempt, now);
        assert_eq!(connector.status(1).unwrap().failures, 0);
        assert!(connector
            .round(now + Duration::from_secs(1), &members)
            .ask
            .is_empty());
        assert_eq!(
            connector
                .round(now + REDIAL_AFTER_SUCCESS, &members)
                .ask
                .len(),
            1
        );
    }

    #[test]
    fn a_punched_connection_reported_before_the_neighbour_shows_is_punch() {
        let now = Instant::now();
        let mut connector = Connector::new(true);
        let mut members = [member(1)];
        let plan = connector.round(now, &members);
        let (peer, attempt) = plan.ask[0];
        connector.dialing(peer, attempt);
        assert!(connector.punching(peer, attempt));
        // The driver reports the attempt first, then the neighbour shows.
        connector.succeeded(peer, attempt, now);
        members[0].neighbour = true;
        connector.round(now, &members);
        let status = connector.status(1).unwrap();
        assert_eq!(status.state, State::Connected);
        assert_eq!(status.method, Some(Method::Punch));
    }

    #[test]
    fn a_dialled_connection_reported_before_the_neighbour_shows_is_listener() {
        let now = Instant::now();
        let mut connector = Connector::new(true);
        let mut members = [member(1)];
        let plan = connector.round(now, &members);
        let (peer, attempt) = plan.ask[0];
        connector.dialing(peer, attempt);
        connector.succeeded(peer, attempt, now);
        members[0].neighbour = true;
        connector.round(now, &members);
        assert_eq!(connector.status(1).unwrap().method, Some(Method::Listener));
    }

    #[test]
    fn a_punch_asked_by_the_member_wins_over_a_concurrent_dial() {
        let now = Instant::now();
        let mut connector = Connector::new(true);
        let mut members = [member(1)];
        connector.round(now, &members);
        members[0].neighbour = true;
        connector.round(now, &members);
        // Came up while an own attempt was dialling: listener, then the
        // member's punch request says it was a punch.
        assert_eq!(connector.status(1).unwrap().method, Some(Method::Listener));
        connector.note_method(1, Method::Punch);
        assert_eq!(connector.status(1).unwrap().method, Some(Method::Punch));
        // Both sides punching: still punch; a later listener note does not
        // take it back.
        connector.note_method(1, Method::Listener);
        assert_eq!(connector.status(1).unwrap().method, Some(Method::Punch));
    }

    #[test]
    fn a_connection_with_no_attempt_of_ours_is_punch_only_when_the_member_punched() {
        let now = Instant::now();
        let mut connector = Connector::new(false);
        let mut members = [member(1)];
        connector.round(now, &members);
        members[0].neighbour = true;
        connector.round(now, &members);
        let status = connector.status(1).unwrap();
        assert_eq!((status.state, status.method), (State::Connected, None));
        connector.note_method(1, Method::Punch);
        assert_eq!(connector.status(1).unwrap().method, Some(Method::Punch));
    }

    #[test]
    fn hole_punching_is_limited_per_peer_and_in_total() {
        let start = Instant::now();
        let mut limiter = PunchLimiter::default();
        // Two a second for one peer.
        assert!(limiter.allow(7, start));
        assert!(limiter.allow(7, start));
        assert!(!limiter.allow(7, start + Duration::from_millis(500)));
        assert!(limiter.allow(7, start + Duration::from_millis(1000)));
        // Another peer has its own allowance.
        assert!(limiter.allow(8, start + Duration::from_millis(500)));
        // The total per minute: four grants so far, so 56 more.
        let mut now = start + Duration::from_secs(2);
        let mut granted = 0;
        for peer in 100..200 {
            if limiter.allow(peer, now) {
                granted += 1;
            }
            now += Duration::from_millis(1);
        }
        // The four above plus those granted here reach the limit.
        assert_eq!(granted, PUNCH_PER_MINUTE - 4);
        assert!(!limiter.allow(300, now));
        // The minute is over.
        assert!(limiter.allow(300, start + Duration::from_secs(61)));
    }

    #[test]
    fn hole_punch_targets_must_be_real_unicast_addresses() {
        for refused in [
            "0.0.0.0:5",
            "127.0.0.1:5",
            "224.0.0.1:5",
            "255.255.255.255:5",
            "[::]:5",
            "[::1]:5",
            "[ff02::1]:5",
            "[::ffff:127.0.0.1]:5",
            "198.51.100.7:0",
        ] {
            assert!(!punch_target_ok(refused.parse().unwrap()), "{refused}");
        }
        for accepted in ["198.51.100.7:5", "192.168.1.5:40000", "[2001:db8::1]:5"] {
            assert!(punch_target_ok(accepted.parse().unwrap()), "{accepted}");
        }
    }

    #[test]
    fn punch_requests_round_trip() {
        let select = SelectRequest {
            force_new: true,
            prefer_port_mapping: false,
        };
        assert_eq!(SelectRequest::decode(&select.encode()).unwrap(), select);
        assert_eq!(
            SelectRequest::decode(&[]).unwrap(),
            SelectRequest::default()
        );
        let mapped: SocketAddr = "203.0.113.7:40001".parse().unwrap();
        assert_eq!(
            decode_select_response(&encode_select_response(mapped)).unwrap(),
            mapped
        );
        assert!(decode_select_response(&[]).is_err());

        let cone = ConeRequest {
            listener_mapped: mapped,
            dest: "198.51.100.9:5000".parse().unwrap(),
            transaction_id: 77,
            schedule: CONE_ASK,
        };
        assert_eq!(ConeRequest::decode(&cone.encode()).unwrap(), cone);
        // Both addresses are required.
        assert!(ConeRequest::decode(&[]).is_err());
    }

    #[test]
    fn a_punching_syn_is_resent_every_200_ms_over_the_whole_punching_of_the_member() {
        let offsets: Vec<Duration> = punch_syn_offsets().collect();
        assert_eq!(offsets.first(), Some(&Duration::from_millis(200)));
        assert!(offsets
            .windows(2)
            .all(|pair| pair[1] - pair[0] == PUNCH_SYN_RESEND));
        // Every resend is short of the window, and the window is no longer
        // than a dial waits for its Sack.
        assert!(offsets.iter().all(|offset| *offset < PUNCH_SYN_WINDOW));
        assert_eq!(offsets.len(), 14);
        assert!(PUNCH_SYN_WINDOW <= crate::driver::SACK_TIMEOUT);
        // The resends reach past the last batch of the member's packets,
        // which leaves 4 * 400 ms after the call, and the first Syn delay.
        let last_batch =
            Duration::from_millis(u64::from(CONE_ASK.interval_ms * (CONE_ASK.batches - 1)));
        assert!(PUNCH_SYN_DELAY + *offsets.last().unwrap() >= last_batch);
    }

    #[test]
    fn the_cone_schedule_is_cut_down_to_the_limits() {
        let asked = |per_batch, batches, interval_ms| ConeSchedule {
            per_batch,
            batches,
            interval_ms,
        };
        assert_eq!(CONE_ASK.clamped(), Some(CONE_ASK));
        assert_eq!(asked(0, 5, 400).clamped(), None);
        assert_eq!(asked(2, 0, 400).clamped(), None);
        let huge = asked(u32::MAX, u32::MAX, 0).clamped().unwrap();
        assert_eq!(huge.per_batch, CONE_MAX_PER_BATCH);
        assert!(huge.batches <= CONE_MAX_BATCHES);
        assert!(huge.packets() <= CONE_MAX_PACKETS);
        assert_eq!(huge.interval_ms, CONE_MIN_INTERVAL_MS);
        assert_eq!(
            asked(1, 1, u32::MAX).clamped().unwrap().interval_ms,
            CONE_MAX_INTERVAL_MS
        );
    }

    #[test]
    fn every_punch_failure_has_its_own_reason_text() {
        let texts = [
            Reason::PunchFailed,
            Reason::PunchNoSocket,
            Reason::PunchSelectFailed,
            Reason::PunchConeFailed,
        ]
        .map(Reason::as_str);
        assert_eq!(
            texts,
            [
                "punch_failed",
                "punch_no_socket",
                "punch_select_failed",
                "punch_cone_failed"
            ]
        );
    }

    #[test]
    fn punching_depends_on_both_nat_classes() {
        use NatClass::{Cone, Open, Symmetric, Unknown};
        let go = PunchDecision::Go;
        assert_eq!(punch_decision(Cone, Cone), go);
        assert_eq!(punch_decision(Cone, Open), go);
        assert_eq!(punch_decision(Open, Cone), go);
        assert_eq!(punch_decision(Cone, Symmetric), go);
        assert_eq!(punch_decision(Symmetric, Cone), go);
        // Nothing to punch: the reason stays the dialling's.
        assert_eq!(punch_decision(Open, Open), PunchDecision::Skip(None));
        assert_eq!(punch_decision(Unknown, Open), PunchDecision::Skip(None));
        assert_eq!(punch_decision(Unknown, Unknown), PunchDecision::Skip(None));
        assert_eq!(
            punch_decision(Unknown, Cone),
            PunchDecision::Skip(Some(Reason::NatUnknown))
        );
        assert_eq!(
            punch_decision(Symmetric, Symmetric),
            PunchDecision::Skip(Some(Reason::SymmetricNat))
        );
    }

    #[test]
    fn unknown_nat_with_a_mapping_punches_unless_the_member_is_symmetric() {
        use NatClass::{Cone, Open, Symmetric, Unknown};
        for peer in [Open, Cone, Unknown] {
            assert_eq!(punch_decision_mapped(Unknown, true, peer), PunchDecision::Go);
        }
        assert_eq!(
            punch_decision_mapped(Unknown, true, Symmetric),
            PunchDecision::Skip(Some(Reason::NatUnknown))
        );
        // Without a mapping nothing changes.
        assert_eq!(
            punch_decision_mapped(Unknown, false, Cone),
            PunchDecision::Skip(Some(Reason::NatUnknown))
        );
        assert_eq!(
            punch_decision_mapped(Unknown, false, Unknown),
            PunchDecision::Skip(None)
        );
        // Classified nodes are judged as before.
        assert_eq!(punch_decision_mapped(Open, true, Open), punch_decision(Open, Open));
        assert_eq!(
            punch_decision_mapped(Symmetric, true, Symmetric),
            punch_decision(Symmetric, Symmetric)
        );
    }
}
