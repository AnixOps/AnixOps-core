//! 双向途经点登记与撤销的消息格式，见协议 §17.2.9。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::wire::pb::{PbError, Reader, Writer};

pub const RPC_REGISTER: u32 = 2;
/// 双向撤销的方法编号，成功响应为空消息。
pub const RPC_REVOKE: u32 = 3;
pub(super) const MAX_REMAINING_MS: u32 = 60_000;

/// 双向路径的实际目标地址。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Target {
    Peer(IpAddr),
    Subnet(IpAddr),
}

/// 请求登记或续期的目的节点和实际目标。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Registration {
    /// 目的节点编号，线上必须显式给出。
    pub final_peer_id: u32,
    pub target: Target,
    /// 新登记为零，续期为原登记编号。
    pub registration_id: u64,
}

impl Registration {
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        let (kind, address) = match self.target {
            Target::Peer(address) => (1, address),
            Target::Subnet(address) => (2, address),
        };
        writer.opt_u32(1, self.final_peer_id).u32(2, kind);
        match address {
            IpAddr::V4(address) => writer.bytes(3, &address.octets()).u32(4, 32),
            IpAddr::V6(address) => writer.bytes(3, &address.octets()).u32(4, 128),
        };
        writer.u64(5, self.registration_id);
        writer.finish()
    }

    /// 线格式错误返回 `Err`，可解码但缺少目的节点或目标无效时返回 `Ok(None)`。
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>, PbError> {
        let mut reader = Reader::new(bytes);
        let mut final_peer_id = None;
        let mut kind = 0;
        let mut address: &[u8] = &[];
        let mut prefix_length = 0;
        let mut registration_id = 0;
        while let Some((field, value)) = reader.next()? {
            match field {
                1 => final_peer_id = Some(value.u32(field)?),
                2 => kind = value.u32(field)?,
                3 => address = value.bytes(field)?,
                4 => prefix_length = value.u32(field)?,
                5 => registration_id = value.u64(field)?,
                _ => {}
            }
        }
        let Some(final_peer_id) = final_peer_id else {
            return Ok(None);
        };
        let address = match (address, prefix_length) {
            ([a, b, c, d], 32) => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
            (bytes, 128) => {
                let Ok(bytes) = <[u8; 16]>::try_from(bytes) else {
                    return Ok(None);
                };
                IpAddr::V6(Ipv6Addr::from(bytes))
            }
            _ => return Ok(None),
        };
        let target = match kind {
            1 => Target::Peer(address),
            2 => Target::Subnet(address),
            _ => return Ok(None),
        };
        Ok(Some(Self {
            final_peer_id,
            target,
            registration_id,
        }))
    }
}

/// 双向登记或续期的结果。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Reply {
    Granted(u64),
    /// 原登记仍有效，发起端须续期成功后才可使用。
    Duplicate {
        id: u64,
        remaining_ms: u32,
    },
    Denied,
    Unavailable,
    Capacity,
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        let (result, registration_id, remaining_ms) = match *self {
            Self::Granted(id) => (0, id, None),
            Self::Duplicate { id, remaining_ms } => (0, id, Some(remaining_ms)),
            Self::Denied => (1, 0, None),
            Self::Unavailable => (2, 0, None),
            Self::Capacity => (3, 0, None),
        };
        let mut writer = Writer::new();
        writer.opt_u32(1, result).u64(2, registration_id);
        if let Some(remaining_ms) = remaining_ms {
            writer.opt_u32(3, remaining_ms);
        }
        writer.finish()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        let mut result = None;
        let mut registration_id = 0;
        let mut remaining_ms = None;
        while let Some((field, value)) = reader.next().ok()? {
            match field {
                1 => result = Some(value.u32(field).ok()?),
                2 => registration_id = value.u64(field).ok()?,
                3 => remaining_ms = Some(value.u32(field).ok()?),
                _ => {}
            }
        }
        match (result?, registration_id, remaining_ms) {
            (0, id, None) if id != 0 => Some(Self::Granted(id)),
            (0, id, Some(remaining_ms @ 1..=MAX_REMAINING_MS)) if id != 0 => {
                Some(Self::Duplicate { id, remaining_ms })
            }
            (1, 0, None) => Some(Self::Denied),
            (2, 0, None) => Some(Self::Unavailable),
            (3, 0, None) => Some(Self::Capacity),
            _ => None,
        }
    }
}

/// 请求撤销的非零登记编号。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Revoke(pub u64);

impl Revoke {
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.u64(1, self.0);
        writer.finish()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes);
        let mut registration_id = 0;
        while let Some((field, value)) = reader.next().ok()? {
            if field == 1 {
                registration_id = value.u64(field).ok()?;
            }
        }
        (registration_id != 0).then_some(Self(registration_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: [u8; 12] = [0x08, 0, 0x10, 1, 0x1a, 4, 192, 0, 2, 30, 0x20, 32];

    #[test]
    fn registration_contract() {
        let peer = Registration::decode(&PEER).unwrap().unwrap();
        assert_eq!(peer.final_peer_id, 0);
        assert_eq!(
            peer.target,
            Target::Peer(Ipv4Addr::new(192, 0, 2, 30).into())
        );
        assert_eq!(peer.registration_id, 0);
        assert_eq!(peer.encode(), PEER);
        let bytes = [
            0x08, 7, 0x10, 2, 0x1a, 16, // 节点编号、目标种类及地址长度
            0x20, 1, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, // 2001:db8:2::8
            0x20, 0x80, 1, 0x28, 0x96, 1, // /128 与续期编号 150
        ];
        let subnet = Registration::decode(&bytes).unwrap().unwrap();
        assert_eq!(subnet.final_peer_id, 7);
        assert_eq!(
            subnet.target,
            Target::Subnet("2001:db8:2::8".parse().unwrap())
        );
        assert_eq!(subnet.registration_id, 150);
        assert_eq!(subnet.encode(), bytes);
        for (kind, prefix) in [(0, 32), (3, 32), (1, 0), (1, 24), (1, 33), (2, 24)] {
            let mut bytes = PEER;
            bytes[3] = kind;
            bytes[11] = prefix;
            assert_eq!(Registration::decode(&bytes), Ok(None));
        }
        for bytes in [
            &PEER[2..],
            &[0x08, 0, 0x10, 2, 0x1a, 0, 0x20, 32],
            &[0x08, 0, 0x10, 2, 0x1a, 1, 198, 0x20, 32],
        ] {
            assert_eq!(Registration::decode(bytes), Ok(None));
        }
        assert_eq!(Registration::decode(&PEER[..11]), Err(PbError::Truncated));
        let mut wrong_type = PEER;
        wrong_type[0] = 0x0a;
        assert_eq!(
            Registration::decode(&wrong_type),
            Err(PbError::WrongType(1))
        );
    }

    #[test]
    fn reply_and_revoke_contract() {
        for (reply, bytes) in [
            (Reply::Granted(150), &[0x08, 0, 0x10, 0x96, 1][..]),
            (
                Reply::Duplicate {
                    id: 150,
                    remaining_ms: 1,
                },
                &[0x08, 0, 0x10, 0x96, 1, 0x18, 1],
            ),
            (Reply::Denied, &[0x08, 1]),
            (Reply::Unavailable, &[0x08, 2]),
            (Reply::Capacity, &[0x08, 3]),
        ] {
            assert_eq!(reply.encode(), bytes);
            assert_eq!(Reply::decode(bytes), Some(reply));
        }
        assert_eq!(Reply::decode(&[0x08, 1, 0x10, 0]), Some(Reply::Denied));
        let invalid: &[&[u8]] = &[
            &[0x10, 0x96, 1],
            &[0x08, 0],
            &[0x08, 4],
            &[0x08, 1, 0x10, 1],
            &[0x08, 0, 0x18, 1],
            &[0x08, 1, 0x18, 1],
            &[0x08, 0, 0x10, 1, 0x18, 0],
            &[0x08, 0, 0x10, 1, 0x18, 0xe1, 0xd4, 0x03], // 60001 ms
        ];
        for bytes in invalid {
            assert_eq!(Reply::decode(bytes), None);
        }
        let bytes = [0x08, 0x96, 1];
        assert_eq!(Revoke(150).encode(), bytes);
        assert_eq!(Revoke::decode(&bytes), Some(Revoke(150)));
        for bytes in [&[][..], &[0x08, 0], &[0x0a, 1, 1], &[0x08, 0x80]] {
            assert_eq!(Revoke::decode(bytes), None);
        }
    }
}
