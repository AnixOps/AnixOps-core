//! Separate, fail-closed host FIB evidence for the legacy forwarding planner.
//! The existing foreign-route scanner has intentionally different semantics.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use outbound_mesh::legacy_forwarding::{
    Interface, RouteClass, RouteOrigin, RouteProof, SelectedRoute,
};
use outbound_mesh::node::MAX_SYSTEM_ROUTES;
use outbound_mesh::scope::is_intranet_network;
use outbound_mesh::IpNet;

use super::{
    align, dump_request, next_sequence, route_socket, send, u16_at, u32_at, NLMSG_DONE,
    NLMSG_ERROR, NLMSG_HEADER, NLM_F_DUMP_INTR, RTA_DST, RTA_MULTIPATH, RTA_OIF, RTMSG,
    RTM_NEWROUTE, RTN_UNICAST,
};

const RTM_NEWRULE: u16 = 32;
const RTM_GETRULE: u16 = 34;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP_FILTERED: u16 = 0x20;
const FR_ACT_TO_TBL: u8 = 1;
const FIB_RULE_PERMANENT: u32 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_SUPPRESS_IFGROUP: u16 = 13;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_PROTOCOL: u16 = 21;
const TABLE_COMPAT: u32 = 252;
const TABLE_DEFAULT: u32 = 253;
const TABLE_MAIN: u32 = 254;
const TABLE_LOCAL: u32 = 255;

const RTN_LOCAL: u8 = 2;
const RTN_BROADCAST: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_CACHEINFO: u16 = 12;
const RTA_TABLE: u16 = 15;
const RTA_VIA: u16 = 18;
const RTA_PREF: u16 = 20;
const RTA_ENCAP_TYPE: u16 = 21;
const RTA_ENCAP: u16 = 22;
const RTA_EXPIRES: u16 = 23;
const RTA_PAD: u16 = 24;
const RTA_NH_ID: u16 = 30;

const MAX_RULES: usize = 3;
const DUMP_DEADLINE: Duration = Duration::from_secs(5);

/// Evidence for one entry under the qualified policy. An owned entry can
/// still contain stricter blockers elsewhere in the same family snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FibRoute {
    Owned(NonZeroU32),
    Blocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRouteKind {
    Local,
    Broadcast,
    Other,
}

/// These higher-priority routes always block in this reader. The future
/// adapter can separately correlate exact local-delivery exceptions with
/// addresses on the same paired interface and a verified filter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalRoute {
    pub prefix: IpNet,
    pub ifindex: Option<NonZeroU32>,
    pub kind: LocalRouteKind,
    pub protocol: u8,
    pub scope: u8,
    /// Ordinary route metadata without flags, expiry or a complex next hop.
    pub plain: bool,
}

/// Identify only kernel-generated local delivery entries belonging to the
/// exact paired TUN's virtual prefix. This classification alone does not
/// authorize forwarding; the caller must verify the interface and filter.
pub fn paired_tun_local_route(
    row: &LocalRoute,
    address: IpNet,
    virtual_prefix: IpNet,
    interface: Interface,
    expected_class: RouteClass,
    proof: RouteProof,
) -> bool {
    if !matches!(expected_class, RouteClass::LegacyVirtual | RouteClass::HomeVirtual)
        || proof.class != expected_class
        || proof.owner != interface
        || row.ifindex != Some(interface.ifindex)
        || !row.plain
        || row.protocol != 2 // RTPROT_KERNEL
        || address.trunc() != virtual_prefix
        || virtual_prefix.address() != virtual_prefix.network()
    {
        return false;
    }
    match (row.kind, address.address()) {
        (LocalRouteKind::Local, host) => row.scope == 254 && row.prefix == IpNet::host(host),
        (LocalRouteKind::Broadcast, IpAddr::V4(_)) if address.prefix() <= 30 => {
            let IpAddr::V4(network) = address.network() else {
                return false;
            };
            let host_mask = u32::MAX >> address.prefix();
            let broadcast = Ipv4Addr::from(u32::from(network) | host_mask);
            row.scope == RT_SCOPE_LINK
                && (row.prefix == IpNet::host(network.into())
                    || row.prefix == IpNet::host(broadcast.into()))
        }
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct FamilyFib {
    pub namespace: NonZeroU64,
    /// Feed the whole route map into overlap checks, including blockers.
    pub routes: BTreeMap<IpNet, FibRoute>,
    pub local: Vec<LocalRoute>,
    // A local entry and a main-table entry can share a prefix. Never erase
    // the latter when classifying the former as local delivery.
    main_prefixes: BTreeSet<IpNet>,
}

/// A subscription covering link, address, route and rule changes that can
/// invalidate an observation, including a change followed by restoration.
pub struct FibFence {
    pub namespace: NonZeroU64,
    socket: OwnedFd,
    invalidated: AtomicBool,
}

impl FibFence {
    pub fn open() -> io::Result<Self> {
        let namespace = namespace()?;
        let socket = route_socket()?;
        // SAFETY: a zeroed sockaddr_nl is valid with the family set. The
        // kernel allocates a socket port ID for the zero nl_pid.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let result = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&address as *const libc::sockaddr_nl).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        for group in [
            libc::RTNLGRP_LINK,
            libc::RTNLGRP_IPV4_IFADDR,
            libc::RTNLGRP_IPV4_ROUTE,
            libc::RTNLGRP_IPV4_RULE,
            libc::RTNLGRP_IPV6_IFADDR,
            libc::RTNLGRP_IPV6_ROUTE,
            libc::RTNLGRP_IPV6_RULE,
            libc::RTNLGRP_IPV6_NETCONF,
        ] {
            // SAFETY: group is an initialized integer of the length passed.
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_NETLINK,
                    libc::NETLINK_ADD_MEMBERSHIP,
                    (&group as *const libc::c_uint).cast(),
                    std::mem::size_of_val(&group) as libc::socklen_t,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            namespace,
            socket,
            invalidated: AtomicBool::new(false),
        })
    }

    /// Leave an event queued so any later use of the observation also fails.
    /// ENOBUFS, unexpected replies and all other errors invalidate it too.
    pub fn unchanged(&self) -> bool {
        if self.invalidated.load(Ordering::Acquire) {
            return false;
        }
        let mut byte = 0u8;
        // SAFETY: byte is a writable one-byte buffer and the socket is live.
        let result = unsafe {
            libc::recv(
                self.socket.as_raw_fd(),
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_DONTWAIT | libc::MSG_PEEK,
            )
        };
        let unchanged = result < 0
            && io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock
            && namespace().is_ok_and(|current| current == self.namespace);
        if !unchanged {
            self.invalidated.store(true, Ordering::Release);
        }
        unchanged && !self.invalidated.load(Ordering::Acquire)
    }
}

/// A route selected by the active driver, independently checked by the caller.
#[derive(Clone, Copy)]
pub struct ActiveFibClaim {
    pub prefix: IpNet,
    pub proof: RouteProof,
    /// The exact address on this interface for a virtual route, if known.
    pub paired_address: Option<IpNet>,
    /// True only after the caller verifies the paired input filter policy.
    pub input_policy_verified: bool,
}

/// Exact local prefixes that would otherwise shadow the paired virtual FIB
/// route. These can be guarded, then omitted only after live policy readback.
pub fn paired_local_delivery(fib: &FamilyFib, claim: &ActiveFibClaim) -> Vec<IpNet> {
    let Some(address) = claim.paired_address else {
        return Vec::new();
    };
    if claim.proof.owner.namespace != fib.namespace
        || fib.routes.get(&claim.prefix) != Some(&FibRoute::Owned(claim.proof.owner.ifindex))
    {
        return Vec::new();
    }
    fib.local
        .iter()
        .filter(|row| {
            paired_tun_local_route(
                row,
                address,
                claim.prefix,
                claim.proof.owner,
                claim.proof.class,
                claim.proof,
            ) && !fib.main_prefixes.contains(&row.prefix)
                && fib
                    .local
                    .iter()
                    .filter(|other| other.prefix == row.prefix)
                    .count()
                    == 1
        })
        .map(|row| row.prefix)
        .collect()
}

/// Convert the qualified host FIB to planner evidence without changing it.
/// Missing, duplicate, conflicting or wrong-namespace claims remain blockers.
/// The caller must recheck the live interface and selection generations.
pub fn selected_routes(fib: &FamilyFib, claims: &[ActiveFibClaim]) -> Vec<SelectedRoute> {
    let mut selected = Vec::with_capacity(fib.routes.len());
    for (&prefix, &route) in &fib.routes {
        let mut matching = claims.iter().filter(|claim| claim.prefix == prefix);
        let unique = match (matching.next(), matching.next()) {
            (Some(claim), None) => Some(claim),
            _ => None,
        };
        let origin = match (route, unique) {
            (FibRoute::Owned(ifindex), Some(claim))
                if claim.proof.owner.ifindex == ifindex
                    && claim.prefix.address() == claim.prefix.network()
                    && claim.proof.owner.namespace == fib.namespace =>
            {
                RouteOrigin::Proven(claim.proof)
            }
            _ => RouteOrigin::Blocked,
        };
        if origin == RouteOrigin::Blocked && !fib.main_prefixes.contains(&prefix) {
            let mut local = fib.local.iter().filter(|row| row.prefix == prefix);
            if let (Some(row), None) = (local.next(), local.next()) {
                let mut eligible = claims.iter().filter(|claim| {
                    claim.input_policy_verified
                        && claim.proof.owner.namespace == fib.namespace
                        && claims
                            .iter()
                            .filter(|other| other.prefix == claim.prefix)
                            .count()
                            == 1
                        && fib.routes.get(&claim.prefix)
                            == Some(&FibRoute::Owned(claim.proof.owner.ifindex))
                        && claim.paired_address.is_some_and(|address| {
                            paired_tun_local_route(
                                row,
                                address,
                                claim.prefix,
                                claim.proof.owner,
                                claim.proof.class,
                                claim.proof,
                            )
                        })
                });
                if eligible.next().is_some() && eligible.next().is_none() {
                    continue;
                }
            }
        }
        selected.push(SelectedRoute { prefix, origin });
    }
    selected
}

#[derive(Debug)]
pub struct LegacyFib {
    pub ipv4: io::Result<FamilyFib>,
    pub ipv6: io::Result<FamilyFib>,
}

/// Read the two families independently. Supply only exact claims already
/// tied to live mesh interfaces in this thread's namespace. Consumers must
/// recheck claim and interface generations after this read and before
/// using it, and withdraw on a changed FIB or local eligibility.
pub fn legacy_fib(owned: &[(IpNet, NonZeroU32)]) -> LegacyFib {
    let mut claims = BTreeMap::new();
    for &(prefix, ifindex) in owned {
        claims
            .entry(prefix.trunc())
            .and_modify(|existing| {
                if *existing != Some(ifindex) {
                    *existing = None;
                }
            })
            .or_insert(Some(ifindex));
    }
    LegacyFib {
        ipv4: read_family(libc::AF_INET as u8, &claims),
        ipv6: read_family(libc::AF_INET6 as u8, &claims),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn namespace() -> io::Result<NonZeroU64> {
    NonZeroU64::new(std::fs::metadata("/proc/thread-self/ns/net")?.ino())
        .ok_or_else(|| invalid("missing network namespace identity"))
}

fn read_family(family: u8, claims: &BTreeMap<IpNet, Option<NonZeroU32>>) -> io::Result<FamilyFib> {
    let netns = namespace()?;
    let socket = route_socket()?;
    let mut buffer = vec![0; 64 * 1024];
    let before = read_rules(&socket, &mut buffer, family)?;
    let rows = read_dump(
        &socket,
        &mut buffer,
        family,
        RTM_NEWROUTE,
        MAX_SYSTEM_ROUTES,
        |payload| route(payload, family),
    )?;
    if before != read_rules(&socket, &mut buffer, family)? || netns != namespace()? {
        return Err(invalid(
            "routing policy or namespace changed during observation",
        ));
    }
    Ok(qualify(netns, rows, claims))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rule {
    priority: u32,
    table: u32,
}

fn read_rules(socket: &OwnedFd, buffer: &mut [u8], family: u8) -> io::Result<Vec<Rule>> {
    let rules = read_dump(socket, buffer, family, RTM_NEWRULE, MAX_RULES, |payload| {
        rule(payload, family).map(Some)
    })?;
    qualify_rules(rules, family)
}

fn qualify_rules(mut rules: Vec<Rule>, family: u8) -> io::Result<Vec<Rule>> {
    rules.sort_unstable();
    let expected = [
        Rule {
            priority: 0,
            table: TABLE_LOCAL,
        },
        Rule {
            priority: 32766,
            table: TABLE_MAIN,
        },
        Rule {
            priority: 32767,
            table: TABLE_DEFAULT,
        },
    ];
    if rules.as_slice() == &expected[..2]
        || (family == libc::AF_INET as u8 && rules.as_slice() == expected.as_slice())
    {
        return Ok(rules);
    }
    Err(invalid("unsupported routing policy rule sequence"))
}

fn rule(payload: &[u8], family: u8) -> io::Result<Rule> {
    let header = payload
        .get(..RTMSG)
        .ok_or_else(|| invalid("truncated routing rule"))?;
    // fib_rule_hdr: no source, destination, TOS or extra match flags.
    if header[0] != family
        || header[1..4] != [0, 0, 0]
        || header[5..7] != [0, 0]
        || header[7] != FR_ACT_TO_TBL
        || u32_at(header, 8).unwrap_or_default() & !FIB_RULE_PERMANENT != 0
    {
        return Err(invalid("unsupported conditional routing rule"));
    }
    let mut table = u32::from(header[4]);
    let mut priority = 0;
    for (kind, value) in strict_attributes(&payload[RTMSG..])? {
        match kind {
            FRA_TABLE => table = extended_table(table, value)?,
            FRA_PRIORITY => priority = word(value)?,
            FRA_PROTOCOL if value.len() == 1 => {}
            FRA_SUPPRESS_IFGROUP | FRA_SUPPRESS_PREFIXLEN if word(value)? == u32::MAX => {}
            _ => return Err(invalid("unsupported routing rule attribute")),
        }
    }
    Ok(Rule { priority, table })
}

fn strict_attributes(mut bytes: &[u8]) -> io::Result<BTreeMap<u16, &[u8]>> {
    let mut attributes = BTreeMap::new();
    while !bytes.is_empty() {
        let (Some(length), Some(kind)) = (u16_at(bytes, 0), u16_at(bytes, 2)) else {
            return Err(invalid("truncated routing attribute"));
        };
        let length = usize::from(length);
        if length < 4 || align(length) > bytes.len() {
            return Err(invalid("truncated routing attribute payload"));
        }
        // Only the nested flags of these known route attributes are
        // understood. A nested next hop is never a positive proof.
        let kind = match kind {
            nested if nested == (0x8000 | RTA_METRICS) => RTA_METRICS,
            nested if nested == (0x8000 | RTA_ENCAP) => RTA_ENCAP,
            plain if plain <= 0x3fff => plain,
            _ => return Err(invalid("unsupported routing attribute flags")),
        };
        if attributes.insert(kind, &bytes[4..length]).is_some() {
            return Err(invalid("repeated routing attribute"));
        }
        bytes = &bytes[align(length)..];
    }
    Ok(attributes)
}

fn word(bytes: &[u8]) -> io::Result<u32> {
    let value = bytes
        .try_into()
        .map_err(|_| invalid("invalid routing integer width"))?;
    Ok(u32::from_ne_bytes(value))
}

fn extended_table(header: u32, payload: &[u8]) -> io::Result<u32> {
    let table = word(payload)?;
    if header == table || header == TABLE_COMPAT && table > 255 {
        Ok(table)
    } else {
        Err(invalid("conflicting routing tables"))
    }
}

fn address(family: u8, value: &[u8]) -> io::Result<IpAddr> {
    match (i32::from(family), value.len()) {
        (libc::AF_INET, 4) => {
            let octets: [u8; 4] = value
                .try_into()
                .map_err(|_| invalid("invalid AF_INET address"))?;
            Ok(Ipv4Addr::from(octets).into())
        }
        (libc::AF_INET6, 16) => {
            let octets: [u8; 16] = value
                .try_into()
                .map_err(|_| invalid("invalid AF_INET6 address"))?;
            Ok(Ipv6Addr::from(octets).into())
        }
        _ => Err(invalid("invalid routing address family or width")),
    }
}

#[derive(Clone, Copy)]
enum Row {
    Local(LocalRoute),
    Main {
        prefix: IpNet,
        direct: Option<NonZeroU32>,
    },
}

fn route(payload: &[u8], family: u8) -> io::Result<Option<Row>> {
    let header = payload
        .get(..RTMSG)
        .ok_or_else(|| invalid("truncated route"))?;
    if header[0] != family {
        return Err(invalid("wrong route family"));
    }
    let attrs = strict_attributes(&payload[RTMSG..])?;
    let table = u32::from(header[4]);
    let table = match attrs.get(&RTA_TABLE) {
        Some(value) => extended_table(table, value)?,
        None => table,
    };
    if table == 0 {
        return Err(invalid("route without a table"));
    }
    if !matches!(table, TABLE_LOCAL | TABLE_MAIN) {
        // The optional default table is fallback after the main table.
        // Unknown tables are not reached by the qualified policy.
        return Ok(None);
    }
    if header[2] != 0 || header[3] != 0 {
        return Err(invalid("source-specific or TOS-specific host route"));
    }
    let zero: IpAddr = if i32::from(family) == libc::AF_INET {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let dest = match attrs.get(&RTA_DST) {
        Some(value) => address(family, value)?,
        None if header[1] == 0 => zero,
        None => return Err(invalid("non-default route without a destination")),
    };
    let prefix = IpNet::new(dest, header[1])
        .filter(|net| net.network() == dest)
        .ok_or_else(|| invalid("invalid route prefix"))?;
    let oif = match attrs.get(&RTA_OIF) {
        Some(value) => {
            Some(NonZeroU32::new(word(value)?).ok_or_else(|| invalid("zero route OIF"))?)
        }
        None => None,
    };
    let protocol = header[5];
    let scope = header[6];
    let kind = header[7];
    let mut simple = u32_at(header, 8) == Some(0);
    for (attribute, value) in attrs {
        match attribute {
            RTA_DST | RTA_OIF | RTA_TABLE => {}
            RTA_PRIORITY if value.len() == 4 => {}
            RTA_PREFSRC => {
                address(family, value)?;
            }
            RTA_PREF if value.len() == 1 => {}
            RTA_CACHEINFO if value.len() == 32 => {
                // rta_cacheinfo's expiry and error fields.
                simple &= u32_at(value, 8) == Some(0) && u32_at(value, 12) == Some(0);
            }
            RTA_PAD if value.is_empty() => {}
            RTA_GATEWAY | RTA_MULTIPATH | RTA_METRICS | RTA_VIA | RTA_NH_ID | RTA_ENCAP_TYPE
            | RTA_ENCAP | RTA_EXPIRES => simple = false,
            _ => return Err(invalid("unsupported host route selector or attribute")),
        }
    }
    if table == TABLE_LOCAL {
        let kind = match kind {
            RTN_LOCAL => LocalRouteKind::Local,
            RTN_BROADCAST => LocalRouteKind::Broadcast,
            _ => LocalRouteKind::Other,
        };
        return Ok(Some(Row::Local(LocalRoute {
            prefix,
            ifindex: oif,
            kind,
            protocol,
            scope,
            plain: simple,
        })));
    }
    let link_scope = scope == RT_SCOPE_LINK
        || (i32::from(family) == libc::AF_INET6 && scope == RT_SCOPE_UNIVERSE);
    let direct = if kind == RTN_UNICAST && simple && link_scope {
        oif
    } else {
        None
    };
    Ok(Some(Row::Main { prefix, direct }))
}

fn qualify(
    namespace: NonZeroU64,
    rows: Vec<Row>,
    claims: &BTreeMap<IpNet, Option<NonZeroU32>>,
) -> FamilyFib {
    let mut local = Vec::new();
    for row in &rows {
        if let Row::Local(route) = row {
            local.push(*route);
        }
    }
    let mut routes = BTreeMap::new();
    for route in &local {
        routes.insert(route.prefix, FibRoute::Blocked);
    }
    let mut main = BTreeSet::new();
    for row in rows {
        let Row::Main { prefix, direct } = row else {
            continue;
        };
        let competing_local = local.iter().any(|route| route.prefix.covers(&prefix));
        let first = main.insert(prefix);
        let output = if prefix.prefix() != 0
            && is_intranet_network(&prefix)
            && first
            && !competing_local
            && claims.get(&prefix).copied().flatten() == direct
        {
            direct.map_or(FibRoute::Blocked, FibRoute::Owned)
        } else {
            FibRoute::Blocked
        };
        routes.insert(prefix, output);
    }
    FamilyFib {
        namespace,
        routes,
        local,
        main_prefixes: main,
    }
}

fn read_dump<T>(
    socket: &OwnedFd,
    buffer: &mut [u8],
    family: u8,
    expected: u16,
    limit: usize,
    decode: impl Fn(&[u8]) -> io::Result<Option<T>>,
) -> io::Result<Vec<T>> {
    let sequence = next_sequence();
    let mut request = dump_request(family, sequence);
    if expected == RTM_NEWRULE {
        request[4..6].copy_from_slice(&RTM_GETRULE.to_ne_bytes());
    }
    send(socket, &request)?;
    let mut proof = Dump {
        sequence,
        expected,
        limit,
        received: 0,
        rows: Vec::new(),
    };
    let deadline = Instant::now() + DUMP_DEADLINE;
    while Instant::now() < deadline {
        if proof.read(receive_kernel(socket, buffer)?, &decode)? {
            return Ok(proof.rows);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "routing proof dump timed out",
    ))
}

struct Dump<T> {
    sequence: u32,
    expected: u16,
    limit: usize,
    received: usize,
    rows: Vec<T>,
}

impl<T> Dump<T> {
    fn read(
        &mut self,
        mut bytes: &[u8],
        decode: &impl Fn(&[u8]) -> io::Result<Option<T>>,
    ) -> io::Result<bool> {
        while !bytes.is_empty() {
            let header = bytes
                .get(..NLMSG_HEADER)
                .ok_or_else(|| invalid("truncated routing message"))?;
            let length = u32_at(header, 0).unwrap_or_default() as usize;
            let flags = u16_at(header, 6).unwrap_or_default();
            if length < NLMSG_HEADER
                || length > bytes.len()
                || u32_at(header, 8) != Some(self.sequence)
                || flags & (NLM_F_DUMP_INTR | NLM_F_DUMP_FILTERED) != 0
            {
                return Err(invalid("stale, interrupted or truncated routing message"));
            }
            let payload = &bytes[NLMSG_HEADER..length];
            bytes = bytes
                .get(align(length)..)
                .ok_or_else(|| invalid("truncated routing padding"))?;
            match u16_at(header, 4).unwrap_or_default() {
                NLMSG_DONE if payload == [0; 4] && bytes.is_empty() => return Ok(true),
                NLMSG_ERROR => {
                    let code = u32_at(payload, 0).unwrap_or_default() as i32;
                    return match code.checked_neg() {
                        Some(errno) if errno > 0 => Err(io::Error::from_raw_os_error(errno)),
                        _ => Err(invalid("unexpected routing dump acknowledgement")),
                    };
                }
                kind if kind == self.expected && flags & NLM_F_MULTI != 0 => {
                    self.received += 1;
                    if self.received > self.limit {
                        return Err(invalid("routing proof exceeds its row limit"));
                    }
                    self.rows.extend(decode(payload)?);
                }
                _ => return Err(invalid("unexpected routing dump message")),
            }
        }
        Ok(false)
    }
}

fn receive_kernel<'a>(socket: &OwnedFd, buffer: &'a mut [u8]) -> io::Result<&'a [u8]> {
    // SAFETY: A zero-initialized sockaddr_nl is valid for recvfrom. All
    // buffer and address pointers are writable for the lengths passed.
    let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut sender_len = std::mem::size_of_val(&sender) as libc::socklen_t;
    let received = unsafe {
        libc::recvfrom(
            socket.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            libc::MSG_TRUNC,
            (&mut sender as *mut libc::sockaddr_nl).cast(),
            &mut sender_len,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received == 0
        || received as usize > buffer.len()
        || sender_len as usize != std::mem::size_of_val(&sender)
        || i32::from(sender.nl_family) != libc::AF_NETLINK
        || sender.nl_pid != 0
        || sender.nl_groups != 0
    {
        return Err(invalid("empty, truncated or non-kernel routing reply"));
    }
    Ok(&buffer[..received as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: u8 = libc::AF_INET as u8;
    const V6: u8 = libc::AF_INET6 as u8;

    fn attr(payload: &mut Vec<u8>, kind: u16, value: &[u8]) {
        payload.extend_from_slice(&((4 + value.len()) as u16).to_ne_bytes());
        payload.extend_from_slice(&kind.to_ne_bytes());
        payload.extend_from_slice(value);
        payload.resize(align(payload.len()), 0);
    }

    fn rule_record(family: u8, table: u8, priority: u32) -> Vec<u8> {
        let mut payload = vec![family, 0, 0, 0, table, 0, 0, FR_ACT_TO_TBL];
        payload.extend_from_slice(&FIB_RULE_PERMANENT.to_ne_bytes());
        attr(&mut payload, FRA_TABLE, &u32::from(table).to_ne_bytes());
        attr(&mut payload, FRA_PROTOCOL, &[2]);
        if priority > 0 {
            attr(&mut payload, FRA_PRIORITY, &priority.to_ne_bytes());
        }
        payload
    }

    #[test]
    fn only_builtin_policy_is_qualified_for_each_family() {
        let local = rule_record(V4, TABLE_LOCAL as u8, 0);
        let main = rule_record(V4, TABLE_MAIN as u8, 32766);
        let default = rule_record(V4, TABLE_DEFAULT as u8, 32767);
        assert!(qualify_rules(
            vec![
                rule(&main, V4).unwrap(),
                rule(&local, V4).unwrap(),
                rule(&default, V4).unwrap(),
            ],
            V4
        )
        .is_ok());
        assert!(qualify_rules(
            vec![
                rule(&rule_record(V6, TABLE_LOCAL as u8, 0), V6).unwrap(),
                rule(&rule_record(V6, TABLE_MAIN as u8, 32766), V6).unwrap(),
            ],
            V6
        )
        .is_ok());
        let mut marked = main.clone();
        attr(&mut marked, 10, &1u32.to_ne_bytes()); // FRA_FWMARK
        assert!(rule(&marked, V4).is_err());
        let mut suppress = main.clone();
        attr(&mut suppress, FRA_SUPPRESS_PREFIXLEN, &0u32.to_ne_bytes());
        assert!(rule(&suppress, V4).is_err());
        let mut source_specific = main.clone();
        source_specific[2] = 24;
        assert!(rule(&source_specific, V4).is_err());
        let mut output_interface = main.clone();
        attr(&mut output_interface, 17, b"vpn0\0"); // FRA_OIFNAME
        assert!(rule(&output_interface, V4).is_err());
        let mut inverted = main.clone();
        inverted[8..12].copy_from_slice(&2u32.to_ne_bytes());
        assert!(rule(&inverted, V4).is_err());
        assert!(
            qualify_rules(vec![rule(&main, V4).unwrap(), rule(&main, V4).unwrap()], V4).is_err()
        );
        assert!(qualify_rules(vec![rule(&local, V4).unwrap()], V4).is_err());
    }

    fn net(cidr: &str) -> IpNet {
        IpNet::parse(cidr).unwrap()
    }

    fn route_record(cidr: &str, table: u32, kind: u8, scope: u8, oif: u32) -> Vec<u8> {
        let prefix = net(cidr);
        let family = if prefix.is_ipv4() { V4 } else { V6 };
        let mut payload = vec![family, prefix.prefix(), 0, 0, table as u8, 2, scope, kind];
        payload.extend_from_slice(&0u32.to_ne_bytes());
        if prefix.prefix() > 0 {
            match prefix.network() {
                IpAddr::V4(address) => attr(&mut payload, RTA_DST, &address.octets()),
                IpAddr::V6(address) => attr(&mut payload, RTA_DST, &address.octets()),
            }
        }
        if oif > 0 {
            attr(&mut payload, RTA_OIF, &oif.to_ne_bytes());
        }
        attr(&mut payload, RTA_TABLE, &table.to_ne_bytes());
        payload
    }

    fn index(index: u32) -> Option<NonZeroU32> {
        NonZeroU32::new(index)
    }

    #[test]
    fn adapter_keeps_blockers_and_requires_unique_current_claim_and_policy() {
        let namespace = NonZeroU64::new(42).unwrap();
        let owner = Interface {
            namespace,
            ifindex: index(7).unwrap(),
            generation: NonZeroU64::new(1).unwrap(),
        };
        let claim = ActiveFibClaim {
            prefix: net("10.80.0.0/24"),
            proof: RouteProof {
                owner,
                class: RouteClass::LegacyVirtual,
                selection_generation: NonZeroU64::new(1).unwrap(),
            },
            paired_address: Some(net("10.80.0.5/24")),
            input_policy_verified: true,
        };
        let main = route(
            &route_record("10.80.0.0/24", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 7),
            V4,
        )
        .unwrap()
        .unwrap();
        let own = route(
            &route_record("10.80.0.5/32", TABLE_LOCAL, RTN_LOCAL, 254, 7),
            V4,
        )
        .unwrap()
        .unwrap();
        let foreign = route(
            &route_record("10.80.0.6/32", TABLE_LOCAL, RTN_LOCAL, 254, 8),
            V4,
        )
        .unwrap()
        .unwrap();
        let claims = BTreeMap::from([(claim.prefix, index(7))]);
        let fib = qualify(namespace, vec![main, own, foreign], &claims);
        assert_eq!(paired_local_delivery(&fib, &claim), [net("10.80.0.5/32")]);
        assert_eq!(
            paired_local_delivery(
                &fib,
                &ActiveFibClaim {
                    input_policy_verified: false,
                    ..claim
                }
            ),
            [net("10.80.0.5/32")]
        );
        let result = selected_routes(&fib, &[claim]);
        assert!(result.iter().any(
            |row| row.prefix == claim.prefix && row.origin == RouteOrigin::Proven(claim.proof)
        ));
        assert!(!result.iter().any(|row| row.prefix == net("10.80.0.5/32")));
        assert!(result
            .iter()
            .any(|row| row.prefix == net("10.80.0.6/32") && row.origin == RouteOrigin::Blocked));
        for bad in [
            ActiveFibClaim {
                input_policy_verified: false,
                ..claim
            },
            ActiveFibClaim {
                proof: RouteProof {
                    owner: Interface {
                        namespace: NonZeroU64::new(43).unwrap(),
                        ..owner
                    },
                    ..claim.proof
                },
                ..claim
            },
            ActiveFibClaim {
                proof: RouteProof {
                    class: RouteClass::LegacyBusiness,
                    ..claim.proof
                },
                ..claim
            },
        ] {
            assert!(
                selected_routes(&fib, &[bad])
                    .iter()
                    .any(|row| row.prefix == net("10.80.0.5/32")
                        && row.origin == RouteOrigin::Blocked)
            );
        }
        assert!(selected_routes(&fib, &[claim, claim])
            .iter()
            .all(|row| row.origin == RouteOrigin::Blocked));

        let collision = route(
            &route_record("10.80.0.5/32", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 8),
            V4,
        )
        .unwrap()
        .unwrap();
        let main = route(
            &route_record("10.80.0.0/24", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 7),
            V4,
        )
        .unwrap()
        .unwrap();
        let own = route(
            &route_record("10.80.0.5/32", TABLE_LOCAL, RTN_LOCAL, 254, 7),
            V4,
        )
        .unwrap()
        .unwrap();
        let fib = qualify(namespace, vec![main, own, collision], &claims);
        assert!(paired_local_delivery(&fib, &claim).is_empty());
        assert!(selected_routes(&fib, &[claim])
            .iter()
            .any(|row| row.prefix == net("10.80.0.5/32") && row.origin == RouteOrigin::Blocked));
    }

    #[test]
    fn paired_local_exceptions_require_exact_address_interface_and_virtual_proof() {
        let owner = Interface {
            namespace: NonZeroU64::new(42).unwrap(),
            ifindex: index(7).unwrap(),
            generation: NonZeroU64::new(1).unwrap(),
        };
        let proof = RouteProof {
            owner,
            class: RouteClass::LegacyVirtual,
            selection_generation: NonZeroU64::new(1).unwrap(),
        };
        let address = net("10.80.0.5/24");
        let prefix = net("10.80.0.0/24");
        let local = LocalRoute {
            prefix: net("10.80.0.5/32"),
            ifindex: index(7),
            kind: LocalRouteKind::Local,
            protocol: 2,
            scope: 254,
            plain: true,
        };
        let allowed = |row: &LocalRoute, address, prefix, interface, class, proof| {
            paired_tun_local_route(row, address, prefix, interface, class, proof)
        };
        assert!(allowed(&local, address, prefix, owner, proof.class, proof));
        for cidr in ["10.80.0.0/32", "10.80.0.255/32"] {
            let row = LocalRoute {
                prefix: net(cidr),
                kind: LocalRouteKind::Broadcast,
                scope: 253,
                ..local
            };
            assert!(allowed(&row, address, prefix, owner, proof.class, proof));
        }
        for row in [
            LocalRoute {
                prefix: net("10.80.0.6/32"),
                ..local
            },
            LocalRoute {
                prefix: net("10.80.0.0/24"),
                ..local
            },
            LocalRoute {
                ifindex: index(8),
                ..local
            },
            LocalRoute {
                ifindex: None,
                ..local
            },
            LocalRoute {
                plain: false,
                ..local
            },
            LocalRoute {
                protocol: 3,
                ..local
            },
            LocalRoute {
                scope: 253,
                ..local
            },
            LocalRoute {
                kind: LocalRouteKind::Other,
                ..local
            },
            LocalRoute {
                prefix: net("10.80.0.4/32"),
                kind: LocalRouteKind::Broadcast,
                scope: 253,
                ..local
            },
        ] {
            assert!(!allowed(&row, address, prefix, owner, proof.class, proof));
        }
        assert!(!allowed(
            &local,
            address,
            net("10.80.0.0/25"),
            owner,
            proof.class,
            proof
        ));
        assert!(!allowed(
            &local,
            address,
            prefix,
            owner,
            RouteClass::HomeVirtual,
            proof
        ));
        assert!(!allowed(
            &local,
            address,
            prefix,
            owner,
            RouteClass::LegacyBusiness,
            RouteProof {
                class: RouteClass::LegacyBusiness,
                ..proof
            }
        ));
        assert!(!allowed(
            &local,
            address,
            prefix,
            Interface {
                generation: NonZeroU64::new(2).unwrap(),
                ..owner
            },
            proof.class,
            proof
        ));

        let v6 = LocalRoute {
            prefix: net("fd80::5/128"),
            ..local
        };
        assert!(allowed(
            &v6,
            net("fd80::5/64"),
            net("fd80::/64"),
            owner,
            proof.class,
            proof
        ));
        assert!(!allowed(
            &LocalRoute {
                kind: LocalRouteKind::Broadcast,
                scope: 253,
                ..v6
            },
            net("fd80::5/64"),
            net("fd80::/64"),
            owner,
            proof.class,
            proof
        ));
    }

    #[test]
    fn proves_exact_oif_and_preserves_shadowing_and_foreign_local_rows() {
        let mut rows = Vec::new();
        for (cidr, table, kind, scope, oif) in [
            ("10.80.0.0/24", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 7),
            ("10.80.0.51/32", TABLE_LOCAL, RTN_LOCAL, 254, 12),
            ("10.80.0.79/32", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 7),
            ("10.80.0.93/32", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 12),
            ("10.81.0.0/24", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 7),
            ("10.81.0.0/24", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 11),
            ("10.82.0.0/24", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 7),
            ("10.82.0.0/16", TABLE_LOCAL, RTN_LOCAL, 254, 1),
            ("10.83.0.0/24", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 7),
            (
                "10.83.0.0/24",
                TABLE_DEFAULT,
                RTN_UNICAST,
                RT_SCOPE_LINK,
                22,
            ),
            ("0.0.0.0/0", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_LINK, 7),
        ] {
            let row = route(&route_record(cidr, table, kind, scope, oif), V4).unwrap();
            rows.extend(row);
        }
        let claims = BTreeMap::from([
            (net("10.80.0.0/24"), index(7)),
            (net("10.80.0.79/32"), index(7)),
            (net("10.80.0.93/32"), index(7)),
            (net("10.81.0.0/24"), index(7)),
            (net("10.82.0.0/24"), index(7)),
            (net("10.83.0.0/24"), index(7)),
            (net("0.0.0.0/0"), index(7)),
        ]);
        let proof = qualify(NonZeroU64::new(42).unwrap(), rows, &claims);
        assert_eq!(
            proof.routes[&net("10.80.0.0/24")],
            FibRoute::Owned(index(7).unwrap())
        );
        assert_eq!(
            proof.routes[&net("10.80.0.79/32")],
            FibRoute::Owned(index(7).unwrap())
        );
        assert_eq!(
            proof.routes[&net("10.83.0.0/24")],
            FibRoute::Owned(index(7).unwrap())
        );
        for cidr in [
            "10.80.0.51/32",
            "10.80.0.93/32",
            "10.81.0.0/24",
            "10.82.0.0/24",
            "0.0.0.0/0",
        ] {
            assert_eq!(proof.routes[&net(cidr)], FibRoute::Blocked);
        }
        assert!(proof.local.contains(&LocalRoute {
            prefix: net("10.80.0.51/32"),
            ifindex: index(12),
            kind: LocalRouteKind::Local,
            protocol: 2,
            scope: 254,
            plain: true,
        }));
    }

    #[test]
    fn ipv6_direct_routes_can_prove_a_prefix_but_complex_nexthops_cannot() {
        let mut direct = route_record("fd80::/64", TABLE_MAIN, RTN_UNICAST, RT_SCOPE_UNIVERSE, 8);
        attr(&mut direct, RTA_PRIORITY, &1u32.to_ne_bytes());
        attr(&mut direct, RTA_CACHEINFO, &[0; 32]);
        attr(&mut direct, RTA_PREF, &[0]);
        assert!(
            matches!(route(&direct, V6).unwrap(), Some(Row::Main { direct: Some(found), .. }) if found.get() == 8)
        );
        let via_nexthop = |kind, payload: &[u8]| {
            let mut route_payload = direct.clone();
            attr(&mut route_payload, kind, payload);
            route_payload
        };
        for kind in [RTA_MULTIPATH, RTA_NH_ID, RTA_GATEWAY, RTA_EXPIRES] {
            assert!(matches!(
                route(&via_nexthop(kind, &9u32.to_ne_bytes()), V6).unwrap(),
                Some(Row::Main { direct: None, .. })
            ));
        }
        assert!(route(&via_nexthop(2, &[0; 16]), V6).is_err()); // RTA_SRC
        assert!(route(&via_nexthop(RTA_OIF, &8u32.to_ne_bytes()), V6).is_err());
        direct[1] = 129;
        assert!(route(&direct, V6).is_err());
    }

    #[test]
    fn complex_local_rows_are_never_reusable_plain_exceptions() {
        let mut local = route_record("fd80::53/128", TABLE_LOCAL, RTN_LOCAL, 254, 8);
        let mut cache = [0; 32];
        cache[8..12].copy_from_slice(&42u32.to_ne_bytes());
        attr(&mut local, RTA_CACHEINFO, &cache);
        let row = route(&local, V6).unwrap().unwrap();
        assert!(matches!(row, Row::Local(LocalRoute { plain: false, .. })));
        let claims = BTreeMap::from([(net("fd80::53/128"), index(8))]);
        let proof = qualify(NonZeroU64::new(42).unwrap(), vec![row], &claims);
        assert_eq!(proof.routes[&net("fd80::53/128")], FibRoute::Blocked);
    }

    fn message(kind: u16, flags: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let length = NLMSG_HEADER + payload.len();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(length as u32).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize(align(length), 0);
        bytes
    }

    #[test]
    fn strict_dump_requires_complete_matching_bounded_replies() {
        let decode = |_: &[u8]| Ok(Some(42));
        let mut proof = Dump {
            sequence: 7,
            expected: RTM_NEWROUTE,
            limit: 1,
            received: 0,
            rows: Vec::new(),
        };
        let row = message(RTM_NEWROUTE, NLM_F_MULTI, 7, &[1]);
        assert!(!proof.read(&row, &decode).unwrap());
        let done = message(NLMSG_DONE, NLM_F_MULTI, 7, &[0; 4]);
        assert!(proof.read(&done, &decode).unwrap());
        assert_eq!(proof.rows, [42]);
        assert!(proof.read(&row, &decode).is_err());
        assert!(proof
            .read(&message(NLMSG_DONE, NLM_F_DUMP_INTR, 7, &[0; 4]), &decode)
            .is_err());
        assert!(proof
            .read(&message(NLMSG_DONE, NLM_F_MULTI, 8, &[0; 4]), &decode)
            .is_err());
        assert!(proof
            .read(
                &message(NLMSG_DONE, NLM_F_MULTI, 7, &(-libc::EINTR).to_ne_bytes()),
                &decode
            )
            .is_err());
        assert!(proof.read(&done[..done.len() - 1], &decode).is_err());
    }
}
