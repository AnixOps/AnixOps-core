//! The node side of the enrollment request, against the samples of the agent
//! contract (`outbound-mesh/tests/fixtures/mesh-native.json`).

use mesh_native_graph::Ed25519PublicKey;
use mesh_native_host::{enroll_request, EnrollParameters, EnrollRequest};

const SAMPLES: &str = include_str!("../../outbound-mesh/tests/fixtures/mesh-native.json");

/// The string after `"key": "` in the first enrollment sample named `name`.
fn field<'a>(sample: &'a str, key: &str) -> &'a str {
    let start = sample.find(&format!("\"{key}\": ")).unwrap() + key.len() + 4;
    let rest = sample[start..].trim_start_matches('"');
    rest.split(['"', ',', '\n']).next().unwrap()
}

fn sample(name: &str) -> &'static str {
    let enrollment = &SAMPLES[SAMPLES.find("\"enrollment\": [").unwrap()..];
    let start = enrollment.find(&format!("\"name\": \"{name}\"")).unwrap();
    let rest = &enrollment[start..];
    let end = rest.find("\"request_hex\"").unwrap();
    let line = rest[end..].find('\n').unwrap();
    &rest[..end + line]
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().unwrap()
}

/// The public key of a named sample key.
fn key(name: &str) -> [u8; 32] {
    let keys = &SAMPLES[SAMPLES.find("\"keys\": {").unwrap()..];
    let named = &keys[keys.find(&format!("\"{name}\": {{")).unwrap()..];
    array(field(named, "public"))
}

/// Builds the request of a sample and checks it byte for byte. The signatures
/// are the sample's; they verify only if the signed message is the right one.
fn check(name: &str) {
    let sample = sample(name);
    let expected = bytes(field(sample, "request_hex"));
    let old = sample
        .contains("\"old_sign_key\"")
        .then(|| key(field(sample, "old_sign_key")));
    let signatures = if old.is_some() { 128 } else { 64 };
    let (_, tail) = expected.split_at(expected.len() - signatures);
    let sign_pub = key(field(sample, "sign_key"));
    let signer = |public: [u8; 32], signature: &[u8]| {
        let signature: [u8; 64] = signature.try_into().unwrap();
        move |message: &[u8]| {
            let public = Ed25519PublicKey::from_bytes(&public).unwrap();
            public.verify(message, &signature).unwrap();
            signature
        }
    };
    let current = signer(sign_pub, &tail[..64]);
    let previous = old.map(|public| signer(public, &tail[64..]));
    let parameters = EnrollParameters {
        network_id: array(field(sample, "network_id")),
        credential_id: array(field(sample, "credential_id")),
        panel_nonce: array(field(sample, "panel_nonce")),
    };
    let request = EnrollRequest {
        instance_id: "phone-1-instance",
        static_pub: key(field(sample, "static_key")),
        sign_pub,
        requested_generation: field(sample, "requested_generation").parse().unwrap(),
        ts: field(sample, "ts").parse().unwrap(),
    };
    let previous = previous.as_ref().map(|p| p as &dyn Fn(&[u8]) -> [u8; 64]);
    let built = enroll_request(&parameters, &request, &current, previous).unwrap();
    assert_eq!(built, expected);
}

#[test]
fn requests_match_the_contract_samples() {
    for name in [
        "first",
        "renewal",
        "static key rotation",
        "signing key rotation",
    ] {
        check(name);
    }
}

#[test]
fn an_instance_id_outside_the_format_is_refused() {
    let parameters = EnrollParameters {
        network_id: [1; 16],
        credential_id: [0; 16],
        panel_nonce: [2; 16],
    };
    let request = EnrollRequest {
        instance_id: "-phone",
        static_pub: [3; 32],
        sign_pub: [4; 32],
        requested_generation: 1,
        ts: 5,
    };
    assert!(enroll_request(&parameters, &request, &|_| [0; 64], None).is_none());
}
