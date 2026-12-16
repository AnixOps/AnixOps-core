//! 双向探测与网关取样的线格式：种类 6 Probe、带双向标志的 Echo、明文种类 9
//! 的取样载荷及其中的 Echo 请求，见协议 §17.2.9「封装与探测」「网关取样（N=G）」。
//!
//! 与 [`super`] 一样只做编码、解码和无状态检查。

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{fold, head, max_forward_ip, prefix, sum, u32_at, u64_at, MAX_REMAINING, PREFIX_LEN};
use crate::waypoint::{self, Echo, Payload, ECHO_LEN};

/// 种类 6：双向 Probe。
pub const KIND_PROBE: u8 = 6;
/// Echo 偏移 3 的最高位：此 Echo 回答种类 6，低 7 位为回显状态。
pub const ECHO_FLAG: u8 = 0x80;
/// Probe 列表之后的随机 `token` 长度。
const TOKEN_LEN: usize = 8;

/// 一份解码后的种类 6。
#[derive(Debug, PartialEq, Eq)]
pub struct Probe {
    pub origin: u32,
    pub destination: u32,
    pub remaining: Vec<u32>,
    pub token: u64,
}

/// 构造种类 6：公共头、剩余途经点列表和 8 字节 `token`，长度与种类 3 相同。
pub fn encode_probe(origin: u32, destination: u32, remaining: &[u32], token: u64) -> Vec<u8> {
    assert!(remaining.len() <= MAX_REMAINING);
    let mut out = Vec::with_capacity(PREFIX_LEN + 4 * remaining.len() + TOKEN_LEN);
    prefix(
        &mut out,
        KIND_PROBE,
        remaining.len(),
        0,
        origin,
        destination,
    );
    for id in remaining {
        out.extend_from_slice(&id.to_le_bytes());
    }
    out.extend_from_slice(&token.to_le_bytes());
    out
}

/// 解码种类 6：列表规则同种类 5（§17.2.5 第 2 条），列表后恰为 8 字节 `token`。
/// `None` 表示丢弃并计数。
pub fn decode_probe(payload: &[u8]) -> Option<Probe> {
    let (count, code, origin, destination) = head(payload, KIND_PROBE)?;
    if code != 0 || count > MAX_REMAINING {
        return None;
    }
    let list_end = PREFIX_LEN + 4 * count;
    if payload.len() != list_end + TOKEN_LEN {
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
    Some(Probe {
        origin,
        destination,
        remaining,
        token: u64_at(payload, list_end),
    })
}

/// 构造带双向标志的 Echo：种类 4，偏移 3 为 `0x80` 加回显状态（0–3），长度与普通 Echo 相同。
pub fn encode_echo(echo: &Echo) -> Vec<u8> {
    let mut out = waypoint::encode_echo(echo);
    out[3] |= ECHO_FLAG;
    out
}

/// 解码带双向标志的 Echo。没有标志的普通 Echo 返回 `None`；低 7 位未定义的值按状态 2 读取。
pub fn decode_echo(payload: &[u8]) -> Option<Echo> {
    if payload.len() != ECHO_LEN || payload[3] & ECHO_FLAG == 0 {
        return None;
    }
    let mut plain = payload.to_vec();
    plain[3] &= !ECHO_FLAG;
    match waypoint::decode(&plain)? {
        Payload::Echo(echo) => Some(echo),
        _ => None,
    }
}

/// 取样载荷在 IP 包之前的原探测目的地址长度：按登记的地址族取 4 或 16 字节。
pub const fn sample_prefix_len(ipv6: bool) -> usize {
    if ipv6 {
        16
    } else {
        4
    }
}

/// 取样的 Echo 请求允许的最大 IP 包长：首段完整长度计入原探测目的地址，
/// 因此是 1316 − 4n 再减去 4 或 16。`remaining` 超过协议上限时返回 `None`。
pub fn max_sample_echo(remaining: usize, ipv6: bool) -> Option<usize> {
    max_forward_ip(remaining)?.checked_sub(sample_prefix_len(ipv6))
}

/// 明文种类 9 头之后的字节：原探测目的地址（网络序）紧接 Echo 请求。
pub fn encode_sample_body(probe_destination: IpAddr, echo: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + echo.len());
    match probe_destination {
        IpAddr::V4(address) => out.extend_from_slice(&address.octets()),
        IpAddr::V6(address) => out.extend_from_slice(&address.octets()),
    }
    out.extend_from_slice(echo);
    out
}

/// 拆开取样载荷。`ipv6` 来自登记的地址族；其后须还有至少一个字节的 Echo 请求。
pub fn decode_sample_body(body: &[u8], ipv6: bool) -> Option<(IpAddr, &[u8])> {
    let width = sample_prefix_len(ipv6);
    if body.len() <= width {
        return None;
    }
    let (address, echo) = body.split_at(width);
    let address = if ipv6 {
        Ipv6Addr::from(<[u8; 16]>::try_from(address).ok()?).into()
    } else {
        Ipv4Addr::from(<[u8; 4]>::try_from(address).ok()?).into()
    };
    Some((address, echo))
}

/// 取样 Echo 请求的载荷长度：恰为 8 字节随机值。
pub const SAMPLE_PAYLOAD: usize = 8;

/// 取样用的 ICMP Echo 请求：IPv4 的 8/0 或 IPv6 的 128/0。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EchoRequest {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub ident: u16,
    pub seq: u16,
    pub payload: [u8; SAMPLE_PAYLOAD],
}

fn icmp_checksum(icmp: &[u8], pseudo: u32) -> u16 {
    !fold(sum(icmp, pseudo))
}

fn v6_pseudo(source: &[u8], destination: &[u8], length: usize) -> u32 {
    sum(source, sum(destination, 0)) + length as u32 + 58
}

/// 构造取样的 Echo 请求：不带选项、不分片、TTL 或跳数限制 64。源与目的须同族，否则 `None`。
pub fn build_echo_request(request: &EchoRequest) -> Option<Vec<u8>> {
    build_echo(request, false)
}

/// 测试用：B 对 `request` 的 Echo Reply（源与目的互换，类型 0 或 129）。
#[cfg(test)]
pub(crate) fn build_echo_reply(request: &EchoRequest) -> Option<Vec<u8>> {
    build_echo(
        &EchoRequest {
            source: request.destination,
            destination: request.source,
            ..*request
        },
        true,
    )
}

fn build_echo(request: &EchoRequest, reply: bool) -> Option<Vec<u8>> {
    let mut icmp = vec![0u8; 8 + SAMPLE_PAYLOAD];
    icmp[4..6].copy_from_slice(&request.ident.to_be_bytes());
    icmp[6..8].copy_from_slice(&request.seq.to_be_bytes());
    icmp[8..].copy_from_slice(&request.payload);
    match (request.source, request.destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            icmp[0] = if reply { 0 } else { 8 };
            let checksum = icmp_checksum(&icmp, 0);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
            let mut out = Vec::with_capacity(20 + icmp.len());
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0, 64, 1, 0, 0]);
            out.extend_from_slice(&source.octets());
            out.extend_from_slice(&destination.octets());
            let header = !fold(sum(&out, 0));
            out[10..12].copy_from_slice(&header.to_be_bytes());
            out.extend_from_slice(&icmp);
            Some(out)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            icmp[0] = if reply { 129 } else { 128 };
            let pseudo = v6_pseudo(&source.octets(), &destination.octets(), icmp.len());
            let checksum = icmp_checksum(&icmp, pseudo);
            icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
            let mut out = Vec::with_capacity(40 + icmp.len());
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
            out.extend_from_slice(&[58, 64]);
            out.extend_from_slice(&source.octets());
            out.extend_from_slice(&destination.octets());
            out.extend_from_slice(&icmp);
            Some(out)
        }
        _ => None,
    }
}

/// 严格解析取样的 Echo 请求：IPv4 首部恰 20 字节且校验和有效、无分片；IPv6 下一首部直接是
/// ICMPv6；类型与代码为 8/0 或 128/0，ICMP 校验和有效，载荷恰为 8 字节。
/// 任何偏差返回 `None`。目的与源的归属由调用方核对。
pub fn parse_echo_request(ip: &[u8]) -> Option<EchoRequest> {
    let (source, destination, icmp, pseudo, request) = match ip.first()? >> 4 {
        4 => {
            if ip.len() != 20 + 8 + SAMPLE_PAYLOAD
                || ip[0] != 0x45
                || usize::from(u16::from_be_bytes([ip[2], ip[3]])) != ip.len()
                || u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff != 0
                || ip[9] != 1
                || fold(sum(&ip[..20], 0)) != 0xffff
            {
                return None;
            }
            let source = IpAddr::from(<[u8; 4]>::try_from(&ip[12..16]).ok()?);
            let destination = IpAddr::from(<[u8; 4]>::try_from(&ip[16..20]).ok()?);
            (source, destination, &ip[20..], 0, 8)
        }
        6 => {
            if ip.len() != 40 + 8 + SAMPLE_PAYLOAD
                || usize::from(u16::from_be_bytes([ip[4], ip[5]])) != ip.len() - 40
                || ip[6] != 58
            {
                return None;
            }
            let source = IpAddr::from(<[u8; 16]>::try_from(&ip[8..24]).ok()?);
            let destination = IpAddr::from(<[u8; 16]>::try_from(&ip[24..40]).ok()?);
            let pseudo = v6_pseudo(&ip[8..24], &ip[24..40], ip.len() - 40);
            (source, destination, &ip[40..], pseudo, 128)
        }
        _ => return None,
    };
    if icmp[0] != request || icmp[1] != 0 || fold(sum(icmp, pseudo)) != 0xffff {
        return None;
    }
    Some(EchoRequest {
        source,
        destination,
        ident: u16::from_be_bytes([icmp[4], icmp[5]]),
        seq: u16::from_be_bytes([icmp[6], icmp[7]]),
        payload: icmp[8..].try_into().ok()?,
    })
}

#[cfg(test)]
mod tests;
