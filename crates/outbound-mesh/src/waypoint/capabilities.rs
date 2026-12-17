//! `MeshPathRpc.Capabilities` 应答的编码与解码（协议 §17.2.4）。

use super::{read_varint, varint, Capability, MAX_REMAINING, VERSION};

/// The answer of `MeshPathRpc.Capabilities` (spec §17.2.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub version: u32,
    pub max_waypoints: u32,
    pub relay: bool,
    pub bidirectional: bool,
    /// 字段 5：本节点当前任一网络装有 `external_bridge` 配置（§17.2.4）。
    pub external_bridge: bool,
}

impl Capabilities {
    /// What this node answers.
    pub fn local(relays: bool) -> Self {
        Self {
            version: u32::from(VERSION),
            max_waypoints: MAX_REMAINING as u32,
            relay: relays,
            bidirectional: false,
            external_bridge: false,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.version != 0 {
            out.push(0x08);
            varint(&mut out, u64::from(self.version));
        }
        if self.max_waypoints != 0 {
            out.push(0x10);
            varint(&mut out, u64::from(self.max_waypoints));
        }
        if self.relay {
            out.extend_from_slice(&[0x18, 1]);
        }
        if self.bidirectional {
            out.extend_from_slice(&[0x20, 1]);
        }
        if self.external_bridge {
            out.extend_from_slice(&[0x28, 1]);
        }
        out
    }

    /// 解码能力响应，跳过未知字段，无效消息返回 `None`。
    pub fn decode(mut bytes: &[u8]) -> Option<Self> {
        let mut caps = Self::default();
        while !bytes.is_empty() {
            let key = read_varint(&mut bytes)?;
            let (field, wire) = (key >> 3, key & 7);
            match wire {
                0 => {
                    let value = read_varint(&mut bytes)?;
                    match field {
                        1 => caps.version = u32::try_from(value).ok()?,
                        2 => caps.max_waypoints = u32::try_from(value).ok()?,
                        3 => caps.relay = value != 0,
                        4 => caps.bidirectional = value != 0,
                        5 => caps.external_bridge = value != 0,
                        _ => {}
                    }
                }
                1 => bytes = bytes.get(8..)?,
                2 => {
                    let len = usize::try_from(read_varint(&mut bytes)?).ok()?;
                    bytes = bytes.get(len..)?;
                }
                5 => bytes = bytes.get(4..)?,
                _ => return None,
            }
        }
        Some(caps)
    }

    /// 中转关闭时判为不中转并排除首跳策略。中转开启而版本为 0 时判为不支持（§17.2.4）。
    pub fn capability(&self) -> Capability {
        match (self.version >= 1, self.relay) {
            (true, true) => Capability::Supported,
            (_, false) => Capability::NotRelay,
            (false, true) => Capability::Unsupported,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_bridge_is_field_five_and_absent_when_false() {
        let bridge = Capabilities {
            external_bridge: true,
            ..Capabilities::local(true)
        };
        // 字段 5 只在为 true 时编码，其余字段编码不变。
        assert_eq!(bridge.encode(), vec![0x08, 1, 0x10, 6, 0x18, 1, 0x28, 1]);
        assert_eq!(Capabilities::decode(&bridge.encode()), Some(bridge));
        let plain = Capabilities::local(true);
        assert_eq!(plain.encode(), vec![0x08, 1, 0x10, 6, 0x18, 1]);
        // 没有字段 5 的应答（原版或旧版本节点）解为 false。
        assert!(
            !Capabilities::decode(&plain.encode())
                .unwrap()
                .external_bridge
        );
        assert!(!Capabilities::decode(&[]).unwrap().external_bridge);
        // 字段 5 与字段 4 相互独立。
        let both = Capabilities {
            bidirectional: true,
            external_bridge: true,
            ..Capabilities::local(true)
        };
        assert_eq!(
            both.encode(),
            vec![0x08, 1, 0x10, 6, 0x18, 1, 0x20, 1, 0x28, 1]
        );
        assert_eq!(Capabilities::decode(&both.encode()), Some(both));
        // 版本 0 的应答仍携带字段 5。
        let old = Capabilities::decode(&[0x28, 1]).unwrap();
        assert!(old.external_bridge);
        assert_eq!(old.capability(), Capability::NotRelay);
    }
}
