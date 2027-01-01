//! Member (kind 1) and region directory (kind 2) records, with their
//! root-controlled projections (§11.2).

use crate::signatures::valid_x25519_key;
use crate::wire::Reader;
use crate::{Capabilities, CertificateHashes, Ed25519PublicKey, GraphError, Member, Prefix, Role};

const FLAG_NATIVE: u8 = 1;
const FLAG_COMPAT: u8 = 2;
const FLAG_TRANSIT: u8 = 4;
/// Largest possible length of the fields outside the root projection.
const MEMBER_LAYOUT_RESERVE: usize = 194;
const BORDER_LAYOUT_RESERVE: usize = 81;
const MAX_MEMBER_ENDPOINTS: usize = 8;
const MAX_BORDER_ENDPOINTS: usize = 4;
const MAX_ADVERTISE: usize = 12;
const MAX_SUBNETS: usize = 4;
const MAX_BORDERS: usize = 8;

/// A reachability hint. It is not root controlled.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoint {
    /// 1 UDP, 2 TCP, 3 QUIC.
    pub carrier: u8,
    pub family: u8,
    /// IPv4 occupies the first four bytes.
    pub address: [u8; 16],
    pub port: u16,
}

/// One member as listed by the graph, native or compatibility-only.
pub struct MemberRecord {
    pub node_id: u32,
    pub suspended: bool,
    /// `flags.transit` (§13.5).
    pub transit: bool,
    pub vaddr4: [u8; 4],
    pub vaddr6: [u8; 16],
    pub hostname: String,
    pub compat_static_key: Option<[u8; 32]>,
    pub endpoints: Vec<Endpoint>,
    pub advertise: Vec<Prefix>,
    /// Present exactly when `flags.native` is set.
    pub native: Option<Member>,
}

/// A border node listed by the region directory.
pub struct BorderNode {
    pub node_id: u32,
    pub static_pub: [u8; 32],
    pub endpoints: Vec<Endpoint>,
}

pub struct Region {
    pub code: String,
    pub network_id: [u8; 16],
    pub ca_key_hash: [u8; 32],
    pub subnets: Vec<Prefix>,
    pub borders: Vec<BorderNode>,
}

/// Decoded records plus the bytes the offline root vouches for.
pub(crate) struct Projected<T> {
    pub(crate) records: Vec<T>,
    pub(crate) projection: Vec<u8>,
}

struct Crypto {
    static_pub: [u8; 32],
    sign_pub: [u8; 32],
    hashes: CertificateHashes,
}

pub(crate) fn decode_members(
    body: &mut Reader<'_>,
    count: u16,
) -> Result<Projected<MemberRecord>, GraphError> {
    let mut out = Projected {
        records: Vec::new(),
        projection: Vec::new(),
    };
    let mut layout = 0;
    for _ in 0..count {
        let before = out.projection.len();
        let record = decode_member(body, &mut out.projection)?;
        layout += out.projection.len() - before + MEMBER_LAYOUT_RESERVE;
        if out
            .records
            .last()
            .is_some_and(|last: &MemberRecord| last.node_id >= record.node_id)
        {
            return Err(GraphError::Order);
        }
        out.records.push(record);
    }
    check_layout(layout)?;
    Ok(out)
}

fn check_layout(layout: usize) -> Result<(), GraphError> {
    // Page capacity after the five-byte header.
    if layout > crate::MAX_PAGE_LEN - 5 {
        return Err(GraphError::PageContent);
    }
    Ok(())
}

/// Copies the bytes consumed since `start` into the projection.
fn project(start: Reader<'_>, now: &Reader<'_>, out: &mut Vec<u8>) -> Result<(), GraphError> {
    let mut start = start;
    let consumed = start.remaining() - now.remaining();
    out.extend_from_slice(start.take(consumed)?);
    Ok(())
}

fn decode_member(
    body: &mut Reader<'_>,
    projection: &mut Vec<u8>,
) -> Result<MemberRecord, GraphError> {
    let start = *body;
    let node_id = body.u32()?;
    project(start, body, projection)?;
    let status = body.u8()?;
    if node_id == 0 || status > 1 {
        return Err(GraphError::Record);
    }
    let start = *body;
    let flags = body.u8()?;
    let role = body.u8()?;
    let caps = body.u32()?;
    let static_pub = body.array()?;
    let sign_pub = body.array()?;
    project(start, body, projection)?;
    let cert_hash = body.array()?;
    let start = *body;
    let core_hash = body.array()?;
    let auth_hash = body.array()?;
    let vaddr4 = body.array()?;
    let vaddr6 = body.array()?;
    let hostname = body.label()?;
    let compat_static_key = if flags & FLAG_COMPAT != 0 {
        Some(body.array()?)
    } else {
        None
    };
    project(start, body, projection)?;
    let endpoints = decode_endpoints(body, MAX_MEMBER_ENDPOINTS)?;
    let start = *body;
    let advertise = body.prefixes(MAX_ADVERTISE)?;
    project(start, body, projection)?;
    // Without a certificate there is nothing to authorize an advertised prefix.
    if flags & FLAG_NATIVE == 0 && !advertise.is_empty() {
        return Err(GraphError::Record);
    }

    let crypto = Crypto {
        static_pub,
        sign_pub,
        hashes: CertificateHashes {
            cert_hash,
            core_hash,
            auth_hash,
        },
    };
    let native = native_part(flags, role, caps, crypto)?.map(|mut member| {
        member.node_id = node_id;
        member.enabled = status == 0;
        member.vaddr4 = vaddr4;
        member.vaddr6 = vaddr6;
        member.enabled_advertise = advertise.clone();
        member
    });
    Ok(MemberRecord {
        node_id,
        suspended: status == 1,
        transit: flags & FLAG_TRANSIT != 0,
        vaddr4,
        vaddr6,
        hostname,
        compat_static_key,
        endpoints,
        advertise,
        native,
    })
}

/// Applies the member consistency rules. The returned member has only its
/// identity-independent fields filled in.
fn native_part(
    flags: u8,
    role: u8,
    caps: u32,
    crypto: Crypto,
) -> Result<Option<Member>, GraphError> {
    let native = flags & FLAG_NATIVE != 0;
    let compat = flags & FLAG_COMPAT != 0;
    let transit = flags & FLAG_TRANSIT != 0;
    if flags & !(FLAG_NATIVE | FLAG_COMPAT | FLAG_TRANSIT) != 0 {
        return Err(GraphError::Record);
    }
    if !native {
        let hashes = crypto.hashes;
        let zero = [crypto.static_pub, crypto.sign_pub, hashes.cert_hash]
            .iter()
            .chain([hashes.core_hash, hashes.auth_hash].iter())
            .all(|field| *field == [0; 32]);
        if !zero || role != 0 || caps != 0 || !compat || transit {
            return Err(GraphError::Record);
        }
        return Ok(None);
    }
    let role = Role::try_from(role).map_err(|_| GraphError::Record)?;
    let caps = Capabilities::try_from(caps).map_err(|_| GraphError::Record)?;
    if compat && caps.contains(Capabilities::NATIVE_ONLY) {
        return Err(GraphError::Record);
    }
    if transit && (!compat || role.bits() & Role::Full.bits() == 0) {
        return Err(GraphError::Record);
    }
    if !valid_x25519_key(&crypto.static_pub)
        || Ed25519PublicKey::from_bytes(&crypto.sign_pub).is_err()
    {
        return Err(GraphError::Record);
    }
    Ok(Some(Member {
        node_id: 0,
        enabled: false,
        hashes: crypto.hashes,
        static_pub: crypto.static_pub,
        sign_pub: crypto.sign_pub,
        role,
        caps,
        vaddr4: [0; 4],
        vaddr6: [0; 16],
        enabled_advertise: Vec::new(),
    }))
}

fn decode_endpoints(body: &mut Reader<'_>, max: usize) -> Result<Vec<Endpoint>, GraphError> {
    let count = body.count(max)?;
    let mut list = Vec::with_capacity(count);
    for _ in 0..count {
        let endpoint = Endpoint {
            carrier: body.u8()?,
            family: body.u8()?,
            address: body.array()?,
            port: body.u16()?,
        };
        let family_ok = match endpoint.family {
            4 => endpoint.address[4..].iter().all(|&byte| byte == 0),
            6 => true,
            _ => false,
        };
        if !(1..=3).contains(&endpoint.carrier) || !family_ok {
            return Err(GraphError::Record);
        }
        if list.contains(&endpoint) {
            return Err(GraphError::Order);
        }
        list.push(endpoint);
    }
    Ok(list)
}

pub(crate) fn decode_regions(
    body: &mut Reader<'_>,
    count: u16,
) -> Result<Projected<Region>, GraphError> {
    let mut out = Projected {
        records: Vec::new(),
        projection: Vec::new(),
    };
    let mut layout = 0;
    for _ in 0..count {
        let before = out.projection.len();
        let region = decode_region(body, &mut out.projection)?;
        layout += out.projection.len() - before + region.borders.len() * BORDER_LAYOUT_RESERVE;
        out.records.push(region);
    }
    check_layout(layout)?;
    Ok(out)
}

fn decode_region(body: &mut Reader<'_>, projection: &mut Vec<u8>) -> Result<Region, GraphError> {
    let start = *body;
    let code = body.region()?;
    let network_id = body.array()?;
    let ca_key_hash = body.array()?;
    let subnets = body.prefixes(MAX_SUBNETS)?;
    let border_count = body.count(MAX_BORDERS)?;
    project(start, body, projection)?;
    let mut borders: Vec<BorderNode> = Vec::with_capacity(border_count);
    for _ in 0..border_count {
        let start = *body;
        let node_id = body.u32()?;
        let static_pub = body.array()?;
        project(start, body, projection)?;
        let endpoints = decode_endpoints(body, MAX_BORDER_ENDPOINTS)?;
        if node_id == 0 || !valid_x25519_key(&static_pub) {
            return Err(GraphError::Record);
        }
        if borders.last().is_some_and(|last| last.node_id >= node_id) {
            return Err(GraphError::Order);
        }
        borders.push(BorderNode {
            node_id,
            static_pub,
            endpoints,
        });
    }
    Ok(Region {
        code,
        network_id,
        ca_key_hash,
        subnets,
        borders,
    })
}
