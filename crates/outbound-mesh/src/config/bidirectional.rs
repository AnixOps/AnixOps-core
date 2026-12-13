use std::marker::PhantomData;
use std::net::IpAddr;
use std::sync::Arc;

use serde::de::{self, value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::{decode_key, is_intranet_network, IpNet, MeshSettings, PathTarget, Role};

#[derive(Clone, Default, PartialEq, Eq)]
pub struct BidirectionalWaypoint {
    pub enabled: bool,
    grants: Arc<[WaypointGrant]>,
}

impl BidirectionalWaypoint {
    pub fn grants(&self) -> &[WaypointGrant] {
        &self.grants
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct WaypointGrant {
    pub member_key: [u8; 32],
    pub target: PathTarget,
}

#[derive(Default)]
pub struct WaypointConfig(WaypointFields);

impl<'de> Deserialize<'de> for WaypointConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        object(d).map(Self)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WaypointFields {
    enabled: bool,
    grants: Vec<GrantConfig>,
}

struct GrantConfig(GrantFields);

impl<'de> Deserialize<'de> for GrantConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        object(d).map(Self)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFields {
    member_key: String,
    #[serde(default, deserialize_with = "present")]
    to_peer: Option<IpAddr>,
    #[serde(default, deserialize_with = "present")]
    to_subnet: Option<String>,
}

impl WaypointConfig {
    pub fn validate(self, settings: &MeshSettings) -> Result<BidirectionalWaypoint, &'static str> {
        let WaypointFields { enabled, grants } = self.0;
        if enabled
            && !(settings.security.has_forward_secrecy()
                && settings.role == Role::Full
                && settings.relay
                && settings.waypoint_relay)
        {
            return Err("双向途经点要求安全模式、完整节点及两个中转开关");
        }
        let subnets = settings.virtual_subnets();
        let local = settings.local_addresses();
        let grants = grants
            .into_iter()
            .map(|grant| grant.0.validate(&subnets, &local))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(BidirectionalWaypoint {
            enabled,
            grants: grants.into(),
        })
    }
}

impl GrantFields {
    fn validate(self, subnets: &[IpNet], local: &[IpAddr]) -> Result<WaypointGrant, &'static str> {
        let member_key = decode_key(&self.member_key).ok_or("成员公钥编码无效")?;
        let target = match (self.to_peer, self.to_subnet) {
            (Some(peer), None) if subnets.iter().any(|subnet| subnet.is_host(peer)) => {
                if local.contains(&peer) {
                    return Err("双向途经点不能授权本机虚拟地址");
                }
                PathTarget::Peer(peer)
            }
            (Some(_), None) => return Err("双向途经点授权的成员地址无效"),
            (None, Some(text)) => {
                let subnet = IpNet::parse(&text)
                    .filter(|net| net.address() == net.network() && is_intranet_network(net))
                    .ok_or("双向途经点授权的子网前缀无效")?;
                if subnets.iter().any(|net| net.overlaps(&subnet)) {
                    return Err("双向途经点授权的子网与虚拟网段重叠");
                }
                PathTarget::Subnet(subnet)
            }
            _ => return Err("双向途经点授权须指定一种目标"),
        };
        Ok(WaypointGrant {
            member_key: *member_key,
            target,
        })
    }
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("双向途经点配置对象")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    d.deserialize_map(Object(PhantomData))
        .map_err(|_| de::Error::custom("双向途经点配置格式无效"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::{encode_key, tests::base, MeshConfig, NodeConfig, SecurityMode};
    use super::*;

    fn settings() -> MeshSettings {
        serde_json::from_value::<MeshConfig>(base())
            .unwrap()
            .validate()
            .unwrap()
    }

    #[test]
    fn legacy_node_sequence_preserves_instance_id_and_defaults_waypoint() {
        let node: NodeConfig = serde_json::from_value(json!([
            "192.0.2.10/24",
            null,
            "access",
            [],
            [],
            null,
            "orchard",
            null,
            null,
            null,
            null,
            "fixture-device-a"
        ]))
        .unwrap();

        assert_eq!(node.hostname.as_deref(), Some("orchard"));
        assert!(node.private_key.is_none());
        assert_eq!(node.instance_id.as_deref(), Some("fixture-device-a"));
        assert!(!node.bidirectional_waypoint.0.enabled);
        assert!(node.bidirectional_waypoint.0.grants.is_empty());
    }

    #[test]
    fn defaults_and_enabled_requirements() {
        let mut settings = settings();
        assert!(!settings.bidirectional_waypoint.enabled);
        assert!(settings.bidirectional_waypoint.grants().is_empty());
        settings.security = SecurityMode::ForwardSecrecy;
        settings.role = Role::Full;
        settings.relay = true;
        settings.waypoint_relay = true;
        let enable = |settings: &MeshSettings| {
            serde_json::from_value::<WaypointConfig>(json!({"enabled": true}))
                .unwrap()
                .validate(settings)
        };
        let enabled = enable(&settings).unwrap();
        assert!(enabled.enabled);
        assert!(enabled.grants().is_empty());

        use Role::{Access, Full};
        use SecurityMode::{Default, ForwardSecrecy};
        for (security, role, relay, waypoint_relay) in [
            (Default, Full, true, true),
            (ForwardSecrecy, Access, true, true),
            (ForwardSecrecy, Full, false, true),
            (ForwardSecrecy, Full, true, false),
        ] {
            settings.security = security;
            settings.role = role;
            settings.relay = relay;
            settings.waypoint_relay = waypoint_relay;
            assert!(enable(&settings).is_err());
        }
    }

    #[test]
    fn grants_validate_identity_and_target() {
        let member_key = [1; 32];
        let key = encode_key(&member_key);
        let mut settings = settings();
        let canonical = settings.address.trunc().to_string();
        let address = settings.address;
        let host_bits = format!("{}/{}", address.address(), address.prefix());
        settings.address = IpNet::parse("192.0.2.10/24").unwrap();
        let check = |grant| {
            serde_json::from_value::<WaypointConfig>(json!({"grants": [grant]}))
                .unwrap()
                .validate(&settings)
        };
        let waypoint = check(json!({"member_key": key, "to_peer": "192.0.2.20"})).unwrap();
        assert!(!waypoint.enabled);
        assert_eq!(waypoint.grants()[0].member_key, member_key);
        assert_eq!(
            waypoint.grants()[0].target,
            PathTarget::Peer("192.0.2.20".parse().unwrap())
        );
        assert!(check(json!({"member_key": key, "to_subnet": canonical})).is_ok());
        for grant in [
            json!({"member_key": "invalid", "to_peer": "192.0.2.20"}),
            json!({"member_key": key}),
            json!({"member_key": key, "to_peer": "192.0.2.20", "to_subnet": canonical}),
            json!({"member_key": key, "to_peer": "192.0.2.10"}),
            json!({"member_key": key, "to_peer": "198.51.100.8"}),
            json!({"member_key": key, "to_peer": "192.0.2.255"}),
            json!({"member_key": key, "to_subnet": "198.51.100.0/24"}),
            json!({"member_key": key, "to_subnet": host_bits}),
        ] {
            assert!(check(grant).is_err());
        }
    }

    #[test]
    fn subnet_grants_can_be_narrowed_without_disabling_the_waypoint() {
        let mut settings = settings();
        let subnet = settings.address.trunc().to_string();
        let host = IpNet::host(settings.address.address()).to_string();
        settings.address = IpNet::parse("192.0.2.10/24").unwrap();
        settings.security = SecurityMode::ForwardSecrecy;
        settings.role = Role::Full;
        settings.relay = true;
        settings.waypoint_relay = true;
        let first = json!({"member_key": encode_key(&[1; 32]), "to_subnet": subnet});
        let second = json!({"member_key": encode_key(&[2; 32]), "to_subnet": host});
        for grants in [json!([]), json!([first, second]), json!([second])] {
            let input = json!({"enabled": true, "grants": grants});
            let config = serde_json::from_value::<WaypointConfig>(input).unwrap();
            settings.bidirectional_waypoint = config.validate(&settings).unwrap();
            let current = &settings.bidirectional_waypoint;
            assert!(current.enabled);
            assert_eq!(current.grants().len(), grants.as_array().unwrap().len());
        }
        let remaining = settings.bidirectional_waypoint.grants();
        assert_eq!(remaining[0].member_key, [2; 32]);
    }

    #[test]
    fn waypoint_and_grants_only_accept_strict_objects() {
        let key = encode_key(&[1; 32]);
        for input in [
            json!(null),
            json!([false, []]),
            json!({"unknown": key}),
            json!({"enabled": "invalid"}),
            json!({"grants": [[key, "192.0.2.20"]]}),
            json!({"grants": [{"member_key": key, "to_peer": null}]}),
            json!({"grants": [{"member_key": key, "to_subnet": null}]}),
            json!({"grants": [{"member_key": key, "unexpected": key}]}),
        ] {
            let result = serde_json::from_value::<WaypointConfig>(input);
            let error = result.err().unwrap();
            assert_eq!(error.to_string(), "双向途经点配置格式无效");
        }
        for input in [
            r#"{"enabled":false,"enabled":true}"#.to_owned(),
            format!(r#"{{"grants":[{{"member_key":"{key}","member_key":"{key}"}}]}}"#),
        ] {
            assert!(serde_json::from_str::<WaypointConfig>(&input).is_err());
        }
    }
}
