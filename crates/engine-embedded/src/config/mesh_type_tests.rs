//! The mesh outbound type and the staging of a local proxy's mesh candidate.

use super::{validate_local_proxy_mesh_sections, RuntimeConfig};
use serde_json::json;

#[test]
fn the_mesh_type_is_the_mesh_factorys() {
    assert_eq!(super::MESH_TYPE, outbound_mesh::TYPE_NAME);
}

#[test]
fn a_local_proxy_candidate_is_selected_by_network_name() {
    let config = RuntimeConfig::from_json(
        br#"{"schema_version":1,"profile_id":"proxy","allow_mesh":true,
        "routing":{"outbounds":{"mesh-profile-a":{"type":"mesh","network":{"name":"orchard"}}},
        "rules":["FINAL,DIRECT"]}}"#,
    )
    .unwrap();
    let candidate = config.local_proxy_mesh_outbound("orchard").unwrap();
    assert_eq!(candidate.settings["network"]["name"], "orchard");
    assert!(config.local_proxy_mesh_outbound("mesh-profile-a").is_err());
}

#[test]
fn only_present_config_sections_need_a_staging_capability() {
    for settings in [
        json!({"network":{}}),
        json!({
            "network":{"native_keys":null}, "region_info":null, "address_allocations":null
        }),
    ] {
        assert!(validate_local_proxy_mesh_sections(settings.as_object().unwrap(), &[]).is_ok());
    }
    let settings = json!({
        "region_info":{"code":"east","directory":[],"border_addresses":[]}
    });
    let settings = settings.as_object().unwrap();
    assert!(validate_local_proxy_mesh_sections(settings, &["mesh_region_info"]).is_ok());
    assert!(validate_local_proxy_mesh_sections(settings, &["future"]).is_err());
}
