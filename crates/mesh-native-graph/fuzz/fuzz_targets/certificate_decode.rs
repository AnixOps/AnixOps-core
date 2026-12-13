//! Exercise canonical certificate decoding with attacker-controlled bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mesh_native_graph::Certificate;

// The corpus contains synthetic certificate encodings without a CA signature.
fuzz_target!(|data: &[u8]| {
    if let Ok(cert) = Certificate::decode(data) {
        let signature = data[data.len() - 64..].try_into().unwrap();
        let rebuilt = Certificate::from_fields(cert.fields(), signature).unwrap();
        assert_eq!(rebuilt.as_bytes(), data);
    }
});
