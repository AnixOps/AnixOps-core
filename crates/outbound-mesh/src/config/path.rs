use super::{validate_paths, CustomPath, MeshSettings, PathConfig, PathTarget};

/// 用新网络设置重新校验本地路径，保留目标、途经点顺序及方向。
pub fn paths_fit(paths: &[CustomPath], settings: &MeshSettings) -> bool {
    let list = paths
        .iter()
        .map(|path| {
            let (to_peer, to_subnet) = match path.target {
                PathTarget::Peer(peer) => (Some(peer), None),
                PathTarget::Subnet(subnet) => (None, Some(subnet.to_string())),
            };
            PathConfig {
                to_peer,
                to_subnet,
                via: path.via.clone(),
                bidirectional: path.bidirectional,
            }
        })
        .collect();
    validate_paths(list, settings).is_ok_and(|checked| checked == paths)
}

#[cfg(test)]
mod tests {
    use super::PathConfig;
    use serde_json::json;

    #[test]
    fn bidirectional_path_config_requires_a_boolean() {
        let without_flag = json!({
            "to_peer": "192.0.2.10",
            "via": ["192.0.2.20"],
        });
        let path = serde_json::from_value::<PathConfig>(without_flag.clone()).unwrap();
        assert!(!path.bidirectional);

        for flag in [false, true] {
            let mut input = without_flag.clone();
            input["bidirectional"] = json!(flag);
            let path = serde_json::from_value::<PathConfig>(input).unwrap();
            assert_eq!(path.bidirectional, flag);
        }

        for invalid in [json!(null), json!("true"), json!(1), json!([]), json!({})] {
            let mut input = without_flag.clone();
            input["bidirectional"] = invalid;
            assert!(serde_json::from_value::<PathConfig>(input).is_err());
        }
    }
}
