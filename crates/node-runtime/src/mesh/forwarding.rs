use std::collections::BTreeSet;
use std::fmt;

use outbound_mesh::legacy_forwarding::wire::DeclaredKind;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};

pub(super) fn declared_kind(item: &Map<String, Value>) -> Option<DeclaredKind> {
    let network = item.get("network")?.as_object()?;
    match network.get("kind")?.as_str()? {
        "managed" if network.get("secure_mode").and_then(Value::as_bool) == Some(true) => {
            Some(DeclaredKind::ManagedSecure)
        }
        "legacy" => Some(DeclaredKind::Legacy),
        _ => None,
    }
}

/// The existing PUT uses a map for each network to remove the management
/// tag before settings validation. Reject repeated keys in a replacement
/// containing grants, before treating that parsed map as a bound endpoint.
pub(super) fn require_unique_network_keys(body: &[u8]) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Networks {
        #[serde(rename = "networks")]
        _networks: Vec<UniqueKeys>,
    }

    serde_json::from_slice::<Networks>(body)
        .map(|_| ())
        .map_err(|_| "legacy_forwarding: network settings must have unique keys".into())
}

struct UniqueKeys;

impl<'de> Deserialize<'de> for UniqueKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Self)
    }
}

impl<'de> Visitor<'de> for UniqueKeys {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("JSON with unique object keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(de::Error::custom("repeated key"));
            }
            map.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use outbound_mesh::legacy_forwarding::{wire::MAX_BYTES, RouteClass};
    use serde_json::{json, Value};

    use crate::mesh::{parse, MeshRequest};

    fn fixture() -> Value {
        serde_json::from_str(include_str!("../../tests/fixtures/r30-forwarding-v1.json")).unwrap()
    }

    fn decode(value: &Value) -> Result<MeshRequest, String> {
        parse(value.to_string().as_bytes())
    }

    fn refusal(value: &Value) -> String {
        decode(value).err().expect("request must be refused")
    }

    #[test]
    fn validates_shared_v4_and_dual_stack_digests_independently_of_row_order() {
        let mut body = fixture();
        let first = decode(&body).unwrap();
        let parsed = &first.legacy_forwarding[0];
        assert_eq!(parsed.bridge_id.0.get(), 9);
        assert_eq!(parsed.managed_id.0.get(), 4);
        assert_eq!(parsed.legacy_id.0.get(), 7);
        assert_eq!(parsed.grant.to_legacy[1].class, RouteClass::HomeVirtual);
        assert_eq!(parsed.grant.to_legacy[2].class, RouteClass::RemoteRegion);

        body["networks"][0]["node"]["address_v6"] = json!("fd00:150::5/48");
        body["networks"][1]["node"]["address_v6"] = json!("fd00:80::5/48");
        let pair = &mut body["legacy_forwarding"]["pairs"][0];
        pair["to_managed"].as_array_mut().unwrap().extend([
            json!({"class":"legacy_subnet","cidr":"fd00:8020::/48"}),
            json!({"class":"legacy_virtual","cidr":"fd00:80::/48"}),
        ]);
        pair["to_legacy"].as_array_mut().unwrap().extend([
            json!({"class":"host_group_supernet","cidr":"fd00:127::/48"}),
            json!({"class":"region","cidr":"fd00:150::/48"}),
            json!({"class":"region","cidr":"fd00:151::/48"}),
        ]);
        pair["digest"] = json!("922a2aba1a5146e18995d2d8ed6cbb5a4958d2da1e12227a9ea05f414497ac40");
        let dual = decode(&body).unwrap();
        let grants = &dual.legacy_forwarding[0].grant;
        assert!(grants
            .to_legacy
            .iter()
            .any(|item| { !item.prefix.is_ipv4() && item.class == RouteClass::HomeVirtual }));
        assert!(grants
            .to_managed
            .iter()
            .any(|item| { !item.prefix.is_ipv4() && item.class == RouteClass::LegacyVirtual }));
        let pair = &mut body["legacy_forwarding"]["pairs"][0];
        pair["to_managed"].as_array_mut().unwrap().reverse();
        pair["to_legacy"].as_array_mut().unwrap().reverse();
        assert_eq!(
            dual.legacy_forwarding[0].digest,
            decode(&body).unwrap().legacy_forwarding[0].digest,
        );
    }

    #[test]
    fn rejects_ambiguous_keys_and_malformed_wire_values_without_echoing_them() {
        let body = fixture();
        for (from, to) in [
            (
                r#""bridge_id":"bridge-9""#,
                r#""bridge_id":"bridge-9","bridge_id":"bridge-9""#,
            ),
            (r#""role":"full""#, r#""role":"access","role":"full""#),
            (r#""bridge-9""#, r#""bridge-09""#),
            (r#""bridge-9""#, r#""bridge-18446744073709551616""#),
            (r#""bridge-9""#, r#""private-invalid-bridge-value""#),
            (r#""172.20.40.0/24""#, r#""172.20.40.7/24""#),
            (r#""172.20.40.0/24""#, r#""0.0.0.0/0""#),
            (r#""172.20.40.0/24""#, r#""FD00::/64""#),
            (r#""legacy_subnet""#, r#""region""#),
            (r#""172.20.40.0/24""#, r#""172.20.41.0/24""#),
        ] {
            let malformed = body.to_string();
            assert!(malformed.contains(from), "fixture missing {from}");
            let error = parse(malformed.replace(from, to).as_bytes()).err().unwrap();
            assert!(error.starts_with("legacy_forwarding:"), "{error}");
            assert!(!error.contains("private-invalid-bridge-value"));
        }
        let mut implicit = body.clone();
        implicit["networks"][0]["network"]
            .as_object_mut()
            .unwrap()
            .remove("kind");
        assert!(refusal(&implicit).contains("explicit secure managed"));
        implicit
            .as_object_mut()
            .unwrap()
            .remove("legacy_forwarding");
        assert!(
            decode(&implicit).is_ok(),
            "normal managed settings may omit kind"
        );
        let mut wrong_version = body.clone();
        wrong_version["legacy_forwarding"]["version"] = json!(2);
        assert!(refusal(&wrong_version).contains("unsupported version"));
        let mut unknown = body;
        unknown["legacy_forwarding"]["pairs"][0]["expires_at"] = json!(42);
        assert!(refusal(&unknown).contains("invalid object"));
    }

    #[test]
    fn bounds_size_pair_count_and_grant_count_before_binding() {
        let oversized = format!(
            r#"{{"networks":[],"legacy_forwarding":{{"version":1,{}"pairs":[]}}}}"#,
            " ".repeat(MAX_BYTES),
        );
        let error = parse(oversized.as_bytes()).err().unwrap();
        assert!(error.contains("64 KiB"));
        let mut body = fixture();
        let pair = body["legacy_forwarding"]["pairs"][0].clone();
        body["legacy_forwarding"]["pairs"] = json!(vec![pair.clone(); 33]);
        assert!(refusal(&body).contains("32 pairs"));
        body["legacy_forwarding"]["pairs"] = json!([pair.clone(), pair]);
        assert!(refusal(&body).contains("repeated bridge or legacy identity"));
        let mut body = fixture();
        let row = body["legacy_forwarding"]["pairs"][0]["to_managed"][0].clone();
        body["legacy_forwarding"]["pairs"][0]["to_managed"] = json!(vec![row; 254]);
        assert!(refusal(&body).contains("256 grants"));
    }
}
