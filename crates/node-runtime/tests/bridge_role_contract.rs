//! Candidate contract, not production support: enrollment is a trusted local
//! deployment input, never a network request or an advertised capability.
//! A positive result means "attempt startup", not "ready" or "installed".

use node_runtime::NodeConfig;
use serde::{Deserialize, Deserializer};

#[derive(Deserialize)]
struct BridgeIntent {
    // Unlike bare Option<bool>, reject a present null, as NodeConfig does.
    #[serde(default, deserialize_with = "explicit_bool")]
    mesh_external_bridge: Option<bool>,
}

fn explicit_bool<'de, D: Deserializer<'de>>(input: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(input).map(Some)
}

impl BridgeIntent {
    fn attempt_startup(&self, release_default: bool, locally_enrolled: bool) -> bool {
        // Legacy explicit true both authorizes and selects this host.
        // Legacy explicit false vetoes enrollment; omission selects no host.
        self.mesh_external_bridge
            .unwrap_or(release_default && locally_enrolled)
    }
}

#[test]
fn local_bridge_intent_decision_table() {
    // Columns: (default off, unenrolled), (off, enrolled),
    //          (default on, unenrolled),  (on, enrolled).
    let policies = [(false, false), (false, true), (true, false), (true, true)];
    for (input, expected_intent, attempts) in [
        ("{}", None, [false, false, false, true]),
        (r#"{"mesh_external_bridge":false}"#, Some(false), [false; 4]),
        (r#"{"mesh_external_bridge":true}"#, Some(true), [true; 4]),
    ] {
        let intent: BridgeIntent = serde_json::from_str(input).unwrap();
        assert_eq!(intent.mesh_external_bridge, expected_intent, "{input}");
        let current: NodeConfig = serde_json::from_str(input).unwrap();
        assert_eq!(current.mesh_external_bridge, attempts[0], "{input}");
        for ((default, enrolled), expected) in policies.into_iter().zip(attempts) {
            assert_eq!(
                intent.attempt_startup(default, enrolled),
                expected,
                "{input}: release_default={default}, locally_enrolled={enrolled}"
            );
        }
    }
}

#[test]
fn present_invalid_or_ambiguous_input_is_not_omission() {
    // Deserialize text, not a JSON Value: duplicate keys must reach Serde.
    for input in [
        r#"{"mesh_external_bridge":null}"#,
        r#"{"mesh_external_bridge":"true"}"#,
        r#"{"mesh_external_bridge":1}"#,
        r#"{"mesh_external_bridge":true,"mesh_external_bridge":false}"#,
        r#"{"mesh_external_bridge":false,"mesh_external_bridge":true}"#,
    ] {
        assert!(
            serde_json::from_str::<NodeConfig>(input).is_err(),
            "{input}"
        );
        assert!(
            serde_json::from_str::<BridgeIntent>(input).is_err(),
            "{input}"
        );
    }
}
