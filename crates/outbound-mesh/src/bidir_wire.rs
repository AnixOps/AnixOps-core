//! 双向路径的类型 40 种类 5（去程 Data）、7（回程 Data）、8（双向路径错误）
//! 的线格式、大小上限与超限反馈，见协议 §17.2.9「线格式」「封装与探测」「超限反馈」。
//! 种类 6 Probe、带双向标志的 Echo 与网关取样载荷见 [`probe`]。
//!
//! 只做编码、解码和无状态检查：不持有会话、登记或映射。去程内层密文用
//! [`crate::secure::aad`] 以 [`PLAIN_PURPOSE`] 加密。明文种类 9 的原探测目的地址
//! 前缀不属于 IP 包：[`Plain::decode`] 之后须用 [`decode_sample_body`] 拆开，
//! 长度上限用 [`max_sample_echo`]。双向能力位仍关闭。

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::waypoint::nat::packet::{Flow, Proto};
use crate::waypoint::{MAX_OUTER, MAX_REMAINING, PREFIX_LEN, VERSION};
use crate::wire::header::HEADER_LEN;

pub use crate::secure::aad::BIDIRECTIONAL_PURPOSE as PLAIN_PURPOSE;

/// 种类 5：去程 Data。
pub const KIND_DATA: u8 = 5;
/// 种类 7：回程 Data。
pub const KIND_RETURN: u8 = 7;
/// 种类 8：双向路径错误。
pub const KIND_ERROR: u8 = 8;
/// 明文 `kind` 字段：业务报文。
pub const PLAIN_DATA: u32 = 5;
/// 明文 `kind` 字段：网关取样（N=G）的小型 Echo。
pub const PLAIN_SAMPLE: u32 = 9;
/// 明文固定头：`kind`、A、W、B（各 4 字节）与登记编号（8 字节）。
pub const PLAIN_LEN: usize = 24;
/// 加密尾部（协议 §8.6）。
const TAIL: usize = 28;
/// 登记编号的字节数。
const REGISTRATION_LEN: usize = 8;

/// 完整 IP 包的最小长度：不带选项的 IPv4 首部。
const MIN_IP: usize = 20;

/// 去程第一段允许的最大 IP 包长：1316 − 4n，n 为第一段剩余途经点数。
/// n 超过协议上限 [`MAX_REMAINING`] 时返回 `None`。
pub const fn max_forward_ip(remaining: usize) -> Option<usize> {
    if remaining > MAX_REMAINING {
        return None;
    }
    Some(MAX_OUTER - HEADER_LEN - PREFIX_LEN - 4 * remaining - PLAIN_LEN - TAIL - TAIL)
}

/// 回程允许的最大 IP 包长：1360。
pub const MAX_RETURN_IP: usize = MAX_OUTER - HEADER_LEN - PREFIX_LEN - REGISTRATION_LEN - TAIL;

/// 去程超限时 ICMP 通告的 MTU：1316 − 4n。
pub fn forward_mtu(remaining: usize) -> Option<u16> {
    max_forward_ip(remaining).and_then(|limit| u16::try_from(limit).ok())
}

/// 回程超限时 ICMP 通告的 MTU。
pub const RETURN_MTU: u16 = MAX_RETURN_IP as u16;

/// 双向路径上 TCP SYN / SYN-ACK 的最大 MSS：IPv4 为 1276 − 4n，IPv6 为 1256 − 4n。
pub fn max_mss(remaining: usize, ipv6: bool) -> Option<u16> {
    let headers = if ipv6 { 60 } else { 40 };
    max_forward_ip(remaining)?
        .checked_sub(headers)
        .and_then(|mss| u16::try_from(mss).ok())
}

/// 完整 IP 包长不超过上限（恰好等于上限时可封装）。
/// n 超过上限时一律不可封装。
pub fn forward_fits(ip_len: usize, remaining: usize) -> bool {
    max_forward_ip(remaining).is_some_and(|limit| ip_len <= limit)
}

pub fn return_fits(ip_len: usize) -> bool {
    ip_len <= MAX_RETURN_IP
}

fn prefix(out: &mut Vec<u8>, kind: u8, remaining: usize, code: u8, origin: u32, destination: u32) {
    out.extend_from_slice(&[VERSION, kind, remaining as u8, code]);
    out.extend_from_slice(&origin.to_le_bytes());
    out.extend_from_slice(&destination.to_le_bytes());
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

/// 解出 12 字节公共头：版本、种类须匹配，返回（剩余点数、偏移 3、A、B）。
fn head(payload: &[u8], kind: u8) -> Option<(usize, u8, u32, u32)> {
    if payload.len() < PREFIX_LEN || payload[0] != VERSION || payload[1] != kind {
        return None;
    }
    Some((
        usize::from(payload[2]),
        payload[3],
        u32_at(payload, 4),
        u32_at(payload, 8),
    ))
}

/// 一份解码后的种类 5：列表之后是 A–W 密文。
#[derive(Debug, PartialEq, Eq)]
pub struct Forward<'a> {
    pub origin: u32,
    pub destination: u32,
    pub remaining: Vec<u32>,
    pub sealed: &'a [u8],
}

/// 构造种类 5 载荷；`sealed` 为已加密的明文头加 IP 包。
pub fn encode_forward(origin: u32, destination: u32, remaining: &[u32], sealed: &[u8]) -> Vec<u8> {
    assert!(remaining.len() <= MAX_REMAINING);
    let mut out = Vec::with_capacity(PREFIX_LEN + 4 * remaining.len() + sealed.len());
    prefix(&mut out, KIND_DATA, remaining.len(), 0, origin, destination);
    for id in remaining {
        out.extend_from_slice(&id.to_le_bytes());
    }
    out.extend_from_slice(sealed);
    out
}

/// 解码种类 5。检查与普通 Forward 相同的列表规则（协议 §17.2.5 第 2 条），
/// 密文至少容纳明文头、最短的 IP 包（20 字节）与尾部；不解密。`None` 表示丢弃并计数。
pub fn decode_forward(payload: &[u8]) -> Option<Forward<'_>> {
    let (count, code, origin, destination) = head(payload, KIND_DATA)?;
    if code != 0 || count > MAX_REMAINING {
        return None;
    }
    let list_end = PREFIX_LEN + 4 * count;
    if payload.len() < list_end + PLAIN_LEN + MIN_IP + TAIL {
        return None;
    }
    let remaining: Vec<u32> = (0..count)
        .map(|index| u32_at(payload, PREFIX_LEN + 4 * index))
        .collect();
    let mut seen = BTreeSet::new();
    if remaining
        .iter()
        .any(|id| *id == origin || *id == destination || !seen.insert(*id))
    {
        return None;
    }
    Some(Forward {
        origin,
        destination,
        remaining,
        sealed: &payload[list_end..],
    })
}

/// 种类 5 解密后的明文头。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plain {
    /// [`PLAIN_DATA`] 或 [`PLAIN_SAMPLE`]。
    pub kind: u32,
    pub origin: u32,
    pub waypoint: u32,
    pub destination: u32,
    pub registration: u64,
}

impl Plain {
    /// 明文头加一份完整 IP 包，待 [`crate::secure::aad::seal`] 加密。
    pub fn encode(&self, ip: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(PLAIN_LEN + ip.len());
        out.extend_from_slice(&self.kind.to_le_bytes());
        out.extend_from_slice(&self.origin.to_le_bytes());
        out.extend_from_slice(&self.waypoint.to_le_bytes());
        out.extend_from_slice(&self.destination.to_le_bytes());
        out.extend_from_slice(&self.registration.to_le_bytes());
        out.extend_from_slice(ip);
        out
    }

    /// 解析明文：种类只能是 5 或 9，其后须有 IP 包。
    pub fn decode(bytes: &[u8]) -> Option<(Self, &[u8])> {
        if bytes.len() <= PLAIN_LEN {
            return None;
        }
        let kind = u32_at(bytes, 0);
        if kind != PLAIN_DATA && kind != PLAIN_SAMPLE {
            return None;
        }
        let plain = Self {
            kind,
            origin: u32_at(bytes, 4),
            waypoint: u32_at(bytes, 8),
            destination: u32_at(bytes, 12),
            registration: u64_at(bytes, 16),
        };
        Some((plain, &bytes[PLAIN_LEN..]))
    }
}

/// 一份解码后的种类 7。
#[derive(Debug, PartialEq, Eq)]
pub struct Returned<'a> {
    pub origin: u32,
    pub destination: u32,
    pub registration: u64,
    pub ip: &'a [u8],
}

/// 构造种类 7：A 为发起方，B 为登记的目的节点。登记编号为 0 或 IP 包短于
/// 20 字节时返回 `None`（解码端同样拒绝）。
pub fn encode_return(
    origin: u32,
    destination: u32,
    registration: u64,
    ip: &[u8],
) -> Option<Vec<u8>> {
    if registration == 0 || ip.len() < MIN_IP {
        return None;
    }
    let mut out = Vec::with_capacity(PREFIX_LEN + REGISTRATION_LEN + ip.len());
    prefix(&mut out, KIND_RETURN, 0, 0, origin, destination);
    out.extend_from_slice(&registration.to_le_bytes());
    out.extend_from_slice(ip);
    Some(out)
}

/// 解码种类 7：`count` 与偏移 3 须为 0，登记编号非零且其后至少有 20 字节的 IP 包。
pub fn decode_return(payload: &[u8]) -> Option<Returned<'_>> {
    let (count, code, origin, destination) = head(payload, KIND_RETURN)?;
    let at = PREFIX_LEN + REGISTRATION_LEN;
    if count != 0 || code != 0 || payload.len() < at + MIN_IP {
        return None;
    }
    let registration = u64_at(payload, PREFIX_LEN);
    (registration != 0).then_some(Returned {
        origin,
        destination,
        registration,
        ip: &payload[at..],
    })
}

/// 种类 8 的错误代码（偏移 3）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// 授权拒绝或撤销，对应 `bidirectional_denied`。
    Denied = 1,
    /// 当前不可用，对应 `bidirectional_unavailable`。
    Unavailable = 2,
    /// 容量不足，对应 `bidirectional_capacity`，后接原始流标识。
    Capacity = 3,
}

/// 一份解码后的种类 8。
#[derive(Debug, PartialEq, Eq)]
pub struct PathError {
    pub origin: u32,
    pub destination: u32,
    pub registration: u64,
    pub code: ErrorCode,
    /// 仅容量错误携带：被拒绝的原始流。
    pub flow: Option<Flow>,
}

fn proto_number(flow: &Flow) -> u8 {
    match (flow.proto, flow.src) {
        (Proto::Tcp, _) => 6,
        (Proto::Udp, _) => 17,
        (Proto::Echo, IpAddr::V4(_)) => 1,
        (Proto::Echo, IpAddr::V6(_)) => 58,
    }
}

fn push_address(out: &mut Vec<u8>, address: IpAddr) {
    match address {
        IpAddr::V4(address) => out.extend_from_slice(&address.octets()),
        IpAddr::V6(address) => out.extend_from_slice(&address.octets()),
    }
}

/// 构造种类 8。容量错误须给出原始流，其余代码不得携带。登记编号为 0、
/// 流的地址族不一致或 Echo 流的目的端口非 0 时返回 `None`（解码端同样拒绝）。
pub fn encode_error(
    origin: u32,
    destination: u32,
    registration: u64,
    code: ErrorCode,
    flow: Option<&Flow>,
) -> Option<Vec<u8>> {
    if registration == 0 || flow.is_some() != (code == ErrorCode::Capacity) {
        return None;
    }
    let mut out = Vec::with_capacity(PREFIX_LEN + REGISTRATION_LEN + 40);
    prefix(&mut out, KIND_ERROR, 0, code as u8, origin, destination);
    out.extend_from_slice(&registration.to_le_bytes());
    if let Some(flow) = flow {
        if flow.src.is_ipv4() != flow.dst.is_ipv4()
            || (flow.proto == Proto::Echo && flow.dst_port != 0)
        {
            return None;
        }
        out.push(if flow.src.is_ipv4() { 4 } else { 6 });
        out.push(proto_number(flow));
        push_address(&mut out, flow.src);
        push_address(&mut out, flow.dst);
        out.extend_from_slice(&flow.src_port.to_le_bytes());
        out.extend_from_slice(&flow.dst_port.to_le_bytes());
    }
    Some(out)
}

fn address_at(bytes: &[u8], at: usize, v6: bool) -> IpAddr {
    if v6 {
        let octets: [u8; 16] = bytes[at..at + 16].try_into().expect("16 bytes");
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        let octets: [u8; 4] = bytes[at..at + 4].try_into().expect("4 bytes");
        IpAddr::V4(Ipv4Addr::from(octets))
    }
}

/// 解码种类 8：代码 1、2 之后不得有其他内容，代码 3 后须恰为一份流标识。
pub fn decode_error(payload: &[u8]) -> Option<PathError> {
    let (count, code, origin, destination) = head(payload, KIND_ERROR)?;
    let at = PREFIX_LEN + REGISTRATION_LEN;
    if count != 0 || payload.len() < at {
        return None;
    }
    let registration = u64_at(payload, PREFIX_LEN);
    if registration == 0 {
        return None;
    }
    let (code, flow) = match code {
        1 | 2 if payload.len() == at => (
            if code == 1 {
                ErrorCode::Denied
            } else {
                ErrorCode::Unavailable
            },
            None,
        ),
        3 => (ErrorCode::Capacity, Some(decode_flow(&payload[at..])?)),
        _ => return None,
    };
    Some(PathError {
        origin,
        destination,
        registration,
        code,
        flow,
    })
}

fn decode_flow(bytes: &[u8]) -> Option<Flow> {
    let v6 = match bytes.first()? {
        4 => false,
        6 => true,
        _ => return None,
    };
    let width = if v6 { 16 } else { 4 };
    if bytes.len() != 2 + 2 * width + 4 {
        return None;
    }
    let proto = match (bytes[1], v6) {
        (6, _) => Proto::Tcp,
        (17, _) => Proto::Udp,
        (1, false) | (58, true) => Proto::Echo,
        _ => return None,
    };
    let ports = 2 + 2 * width;
    let src_port = u16::from_le_bytes([bytes[ports], bytes[ports + 1]]);
    let dst_port = u16::from_le_bytes([bytes[ports + 2], bytes[ports + 3]]);
    // Echo 的流标识把标识符放在源端口，目的端口恒为 0。
    if proto == Proto::Echo && dst_port != 0 {
        return None;
    }
    Some(Flow {
        src: address_at(bytes, 2, v6),
        dst: address_at(bytes, 2 + width, v6),
        proto,
        src_port,
        dst_port,
    })
}

const ICMP_V4: u8 = 1;
const ICMP_V6: u8 = 58;
/// IPv4 的 ICMP 错误整包上限（RFC 1812 §4.3.2.3）。
const V4_ERROR_MAX: usize = 576;
/// IPv6 的 ICMP 错误整包上限（RFC 4443 §2.4(c)）。
const V6_ERROR_MAX: usize = 1280;

fn sum(bytes: &[u8], mut total: u32) -> u32 {
    let (pairs, rest) = bytes.as_chunks::<2>();
    for pair in pairs {
        total += u32::from(u16::from_be_bytes(*pair));
    }
    if let [last] = rest {
        total += u32::from(*last) << 8;
    }
    total
}

fn fold(mut total: u32) -> u16 {
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    total as u16
}

/// IPv6 上层协议的位置：沿扩展头（逐跳 0、路由 43、分片 44、认证 51、目的选项 60）
/// 走到上层首部，返回（上层协议号，偏移）。非首片或在缓冲区内走不完时返回 `None`。
fn v6_upper(original: &[u8]) -> Option<(u8, usize)> {
    let mut next = *original.get(6)?;
    let mut at = 40usize;
    loop {
        match next {
            0 | 43 | 60 => {
                let length = usize::from(*original.get(at + 1)?);
                next = *original.get(at)?;
                at += (length + 1) * 8;
            }
            44 => {
                let fragment = original.get(at..at + 8)?;
                if u16::from_be_bytes([fragment[2], fragment[3]]) >> 3 != 0 {
                    return None;
                }
                next = fragment[0];
                at += 8;
            }
            51 => {
                let length = usize::from(*original.get(at + 1)?);
                next = *original.get(at)?;
                at += (length + 2) * 4;
            }
            _ => return (at <= original.len()).then_some((next, at)),
        }
    }
}

/// 原包是否允许回送 ICMP 错误：单播（不含回环）、不是 ICMP 错误、不是非首片。
/// IPv6 沿扩展头判断；走不完的原包一律不报告。
fn may_report(original: &[u8], v6: bool) -> bool {
    if v6 {
        if original.len() < 40 {
            return false;
        }
        let src = &original[8..24];
        let dst = &original[24..40];
        let loopback = Ipv6Addr::LOCALHOST.octets();
        let Some((upper, at)) = v6_upper(original) else {
            return false;
        };
        let icmp_error = upper == ICMP_V6 && original.get(at).is_none_or(|ty| *ty < 128);
        return src[0] != 0xff
            && dst[0] != 0xff
            && src.iter().any(|byte| *byte != 0)
            && src != loopback
            && dst != loopback
            && !icmp_error;
    }
    let header = usize::from(original[0] & 0x0f) * 4;
    let src = &original[12..16];
    let dst = &original[16..20];
    let unicast = |address: &[u8]| {
        address[0] < 224 && address[0] != 0 && address[0] != 127 && address != [255, 255, 255, 255]
    };
    let fragment = u16::from_be_bytes([original[6], original[7]]) & 0x1fff;
    let icmp_error = original[9] == ICMP_V4
        && original
            .get(header)
            .is_some_and(|ty| matches!(ty, 3 | 4 | 5 | 11 | 12));
    unicast(src) && unicast(dst) && fragment == 0 && !icmp_error
}

/// 超限反馈：IPv4 为需要分片（3/4），IPv6 为 Packet Too Big（2/0）。
/// `source` 是错误源（本网络同族虚拟地址），`mtu` 是通告的 MTU，`original` 是被引用的
/// 原包，错误发给它的源地址。引用按 §14.1：IPv4 在整包 576 字节内、IPv6 在 1280
/// 字节内尽量多引，放不下只截去尾部。原包不合格（地址族不符、非单播、是 ICMP 错误、
/// 非首片、首部无效）时返回 `None`。
pub fn too_big(original: &[u8], source: IpAddr, mtu: u16) -> Option<Vec<u8>> {
    match (original.first()? >> 4, source) {
        (4, IpAddr::V4(source)) => too_big_v4(original, source, mtu),
        (6, IpAddr::V6(source)) => too_big_v6(original, source, mtu),
        _ => None,
    }
}

fn too_big_v4(original: &[u8], source: Ipv4Addr, mtu: u16) -> Option<Vec<u8>> {
    let header = usize::from(original[0] & 0x0f) * 4;
    if header < 20 || original.len() < header || !may_report(original, false) {
        return None;
    }
    let destination: [u8; 4] = original[12..16].try_into().ok()?;
    let quote = original.len().min(V4_ERROR_MAX - 20 - 8);
    let total = 20 + 8 + quote;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&[0x45, 0]);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 64, ICMP_V4, 0, 0]);
    out.extend_from_slice(&source.octets());
    out.extend_from_slice(&destination);
    let header_sum = !fold(sum(&out[..20], 0));
    out[10..12].copy_from_slice(&header_sum.to_be_bytes());
    out.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
    out.extend_from_slice(&mtu.to_be_bytes());
    out.extend_from_slice(&original[..quote]);
    let checksum = !fold(sum(&out[20..], 0));
    out[22..24].copy_from_slice(&checksum.to_be_bytes());
    Some(out)
}

fn too_big_v6(original: &[u8], source: Ipv6Addr, mtu: u16) -> Option<Vec<u8>> {
    if !may_report(original, true) {
        return None;
    }
    let destination: [u8; 16] = original[8..24].try_into().ok()?;
    let quote = original.len().min(V6_ERROR_MAX - 40 - 8);
    let icmp_len = 8 + quote;
    let mut out = Vec::with_capacity(40 + icmp_len);
    out.extend_from_slice(&[0x60, 0, 0, 0]);
    out.extend_from_slice(&(icmp_len as u16).to_be_bytes());
    out.extend_from_slice(&[ICMP_V6, 64]);
    out.extend_from_slice(&source.octets());
    out.extend_from_slice(&destination);
    out.extend_from_slice(&[2, 0, 0, 0]);
    out.extend_from_slice(&u32::from(mtu).to_be_bytes());
    out.extend_from_slice(&original[..quote]);
    let mut total = sum(&out[8..40], 0);
    total += icmp_len as u32 + u32::from(ICMP_V6);
    let checksum = !fold(sum(&out[40..], total));
    out[42..44].copy_from_slice(&checksum.to_be_bytes());
    Some(out)
}

mod probe;
pub use probe::*;

#[cfg(test)]
mod tests;
