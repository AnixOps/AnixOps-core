//! Reading the inner IP packet as far as §§4.5 and 12 need it. Anything that
//! cannot be read without doubt is refused.

use std::net::IpAddr;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
/// IPv6 extension headers walked before a packet is given up on.
const MAX_EXTENSIONS: usize = 8;
/// IPv4 options that redirect a packet: loose and strict source route.
const SOURCE_ROUTES: [u8; 2] = [131, 137];

#[derive(Clone, Copy, Debug)]
pub(crate) struct Inner {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub layer4: Layer4,
    /// Set if the packet is one piece of a fragmented datagram.
    pub fragment: Option<Fragment>,
    /// The ICMP or ICMPv6 type, where the packet shows it.
    pub icmp_type: Option<u8>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Fragment {
    /// The datagram identification.
    pub id: u32,
    /// Where this piece starts in the fragmentable part, in bytes.
    pub offset: usize,
    /// How many bytes of the fragmentable part this piece holds.
    pub length: usize,
    /// Further pieces follow.
    pub more: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Layer4 {
    Ports {
        protocol: u8,
        source: u16,
        destination: u16,
        /// A TCP segment with SYN and without ACK.
        opens: bool,
        /// The TCP flags; zero for UDP.
        flags: u8,
    },
    Echo {
        protocol: u8,
        id: u16,
        request: bool,
    },
    /// An ICMP error and the packet it quotes, if that could be read.
    Error {
        protocol: u8,
        quoted: Option<Quoted>,
    },
    /// No connection to track: other protocols and later fragments.
    Other { protocol: Option<u8> },
}

impl Layer4 {
    pub fn protocol(self) -> Option<u8> {
        match self {
            Self::Ports { protocol, .. }
            | Self::Echo { protocol, .. }
            | Self::Error { protocol, .. } => Some(protocol),
            Self::Other { protocol } => protocol,
        }
    }

    /// Whether the packet may start a flow: a TCP SYN without ACK, a UDP
    /// datagram or an echo request.
    pub fn opening(self) -> bool {
        match self {
            Self::Ports {
                protocol, opens, ..
            } => opens || protocol != TCP,
            Self::Echo { request, .. } => request,
            Self::Error { .. } | Self::Other { .. } => false,
        }
    }

    pub fn tcp_flags(self) -> u8 {
        match self {
            Self::Ports { flags, .. } => flags,
            _ => 0,
        }
    }

    pub fn destination_port(self) -> Option<u16> {
        match self {
            Self::Ports { destination, .. } => Some(destination),
            _ => None,
        }
    }
}

/// The packet an ICMP error quotes, as its sender wrote it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Quoted {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: u8,
    pub source_port: u16,
    pub destination_port: u16,
    /// An echo request, its identifier in both ports.
    pub echo: bool,
}

/// Where the transport header of one IP packet starts.
struct Network<'a> {
    source: IpAddr,
    destination: IpAddr,
    /// `None` if a later fragment does not show it.
    protocol: Option<u8>,
    later_fragment: bool,
    fragment: Option<Fragment>,
    payload: &'a [u8],
}

/// Parses one whole packet. Its length must agree with its header (§4.5).
pub(crate) fn parse(packet: &[u8]) -> Option<Inner> {
    let network = network(packet, true)?;
    let layer4 = match network.protocol {
        Some(protocol) if !network.later_fragment => {
            layer4(protocol, network.source.is_ipv4(), network.payload)?
        }
        protocol => Layer4::Other { protocol },
    };
    let icmp_type = match network.protocol {
        Some(ICMP | ICMPV6) if !network.later_fragment => network.payload.first().copied(),
        _ => None,
    };
    Some(Inner {
        source: network.source,
        destination: network.destination,
        layer4,
        fragment: network.fragment,
        icmp_type,
    })
}

/// `whole` asks for the full packet; a quoted one is usually cut short.
fn network(packet: &[u8], whole: bool) -> Option<Network<'_>> {
    match packet.first()? >> 4 {
        4 => ipv4(packet, whole),
        6 => ipv6(packet, whole),
        _ => None,
    }
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let field = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(field.try_into().ok()?))
}

fn address<const N: usize>(packet: &[u8], at: usize) -> Option<IpAddr>
where
    IpAddr: From<[u8; N]>,
{
    let field: [u8; N] = packet.get(at..at.checked_add(N)?)?.try_into().ok()?;
    Some(IpAddr::from(field))
}

fn ipv4(packet: &[u8], whole: bool) -> Option<Network<'_>> {
    let header = usize::from(packet.first()? & 0x0f) * 4;
    if header < 20 || (whole && usize::from(be16(packet, 2)?) != packet.len()) {
        return None;
    }
    plain_options(packet.get(20..header)?)?;
    let field = be16(packet, 6)?;
    let payload = packet.get(header..)?;
    let fragment = Fragment {
        id: u32::from(be16(packet, 4)?),
        offset: usize::from(field & 0x1fff) * 8,
        length: payload.len(),
        more: field & 0x2000 != 0,
    };
    Some(Network {
        source: address::<4>(packet, 12)?,
        destination: address::<4>(packet, 16)?,
        protocol: Some(*packet.get(9)?),
        later_fragment: fragment.offset != 0,
        fragment: (fragment.offset != 0 || fragment.more).then_some(fragment),
        payload,
    })
}

/// Well-formed options without a source route.
fn plain_options(mut options: &[u8]) -> Option<()> {
    while let Some(&kind) = options.first() {
        let length = match kind {
            0 => return Some(()),
            1 => 1,
            _ if SOURCE_ROUTES.contains(&kind) => return None,
            _ => match usize::from(*options.get(1)?) {
                0 | 1 => return None,
                length => length,
            },
        };
        options = options.get(length..)?;
    }
    Some(())
}

fn extension(protocol: u8) -> bool {
    matches!(protocol, 0 | 43 | 44 | 51 | 60 | 135 | 139 | 140)
}

fn ipv6(packet: &[u8], whole: bool) -> Option<Network<'_>> {
    if whole && usize::from(be16(packet, 4)?) + 40 != packet.len() {
        return None;
    }
    let source = address::<16>(packet, 8)?;
    let destination = address::<16>(packet, 24)?;
    let mut next = *packet.get(6)?;
    let mut rest = packet.get(40..)?;
    let mut later_fragment = false;
    let mut fragment = None;
    let mut fragment_headers = 0;
    for _ in 0..=MAX_EXTENSIONS {
        let length = match next {
            0 | 60 => (usize::from(*rest.get(1)?) + 1) * 8,
            // A routing header with segments left changes the destination.
            43 if *rest.get(3)? == 0 => (usize::from(*rest.get(1)?) + 1) * 8,
            43 => return None,
            51 => (usize::from(*rest.get(1)?) + 2) * 4,
            44 => {
                let field = be16(rest, 2)?;
                let piece = Fragment {
                    id: u32::from_be_bytes(rest.get(4..8)?.try_into().ok()?),
                    offset: usize::from(field & !7),
                    length: rest.len() - 8,
                    more: field & 1 != 0,
                };
                later_fragment = piece.offset != 0;
                fragment_headers += 1;
                // Only a single fragment header describes a datagram for sure.
                fragment =
                    (fragment_headers == 1 && (later_fragment || piece.more)).then_some(piece);
                8
            }
            _ => {
                return Some(Network {
                    source,
                    destination,
                    protocol: Some(next),
                    later_fragment,
                    fragment,
                    payload: rest,
                })
            }
        };
        next = *rest.first()?;
        rest = rest.get(length..)?;
        if later_fragment {
            return Some(Network {
                source,
                destination,
                protocol: (!extension(next)).then_some(next),
                later_fragment,
                fragment,
                payload: rest,
            });
        }
    }
    None
}

/// The transport header of an unfragmented packet or a first fragment. One too
/// short to show what the rules ask about is refused.
fn layer4(protocol: u8, v4: bool, data: &[u8]) -> Option<Layer4> {
    let shortest = match protocol {
        TCP => 20,
        UDP => 8,
        ICMP if v4 => 8,
        ICMPV6 if !v4 => 8,
        _ => {
            return Some(Layer4::Other {
                protocol: Some(protocol),
            })
        }
    };
    if data.len() < shortest {
        return None;
    }
    match protocol {
        TCP | UDP => {
            let flags = if protocol == TCP { *data.get(13)? } else { 0 };
            Some(Layer4::Ports {
                protocol,
                source: be16(data, 0)?,
                destination: be16(data, 2)?,
                opens: flags & 0x12 == 0x02,
                flags,
            })
        }
        _ => icmp(protocol, data),
    }
}

fn icmp(protocol: u8, data: &[u8]) -> Option<Layer4> {
    let v4 = protocol == ICMP;
    let (request, reply) = if v4 { (8, 0) } else { (128, 129) };
    let kind = *data.first()?;
    let error = if v4 {
        matches!(kind, 3 | 11 | 12)
    } else {
        matches!(kind, 1..=4)
    };
    Some(if kind == request || kind == reply {
        Layer4::Echo {
            protocol,
            id: be16(data, 4)?,
            request: kind == request,
        }
    } else if error {
        Layer4::Error {
            protocol,
            quoted: data.get(8..).and_then(|quoted| quote(quoted, v4)),
        }
    } else {
        Layer4::Other {
            protocol: Some(protocol),
        }
    })
}

/// The five-tuple of a quoted packet of the same IP version.
fn quote(packet: &[u8], v4: bool) -> Option<Quoted> {
    let network = network(packet, false)?;
    if network.later_fragment || network.source.is_ipv4() != v4 {
        return None;
    }
    let protocol = network.protocol?;
    let data = network.payload;
    let (source_port, destination_port, echo) = match protocol {
        TCP | UDP => (be16(data, 0)?, be16(data, 2)?, false),
        ICMP | ICMPV6 => {
            let request = if v4 { 8 } else { 128 };
            if (protocol == ICMP) != v4 || *data.first()? != request {
                return None;
            }
            let id = be16(data, 4)?;
            (id, id, true)
        }
        _ => return None,
    };
    Some(Quoted {
        source: network.source,
        destination: network.destination,
        protocol,
        source_port,
        destination_port,
        echo,
    })
}
