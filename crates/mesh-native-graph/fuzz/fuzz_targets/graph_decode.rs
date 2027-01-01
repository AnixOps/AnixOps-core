//! Exercise manifest and page record decoding with attacker-controlled bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mesh_native_graph::{decode_page_records, Manifest};

// The corpus contains the synthetic manifests and pages of the graph vectors.
fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = Manifest::decode(data) {
        let _ = manifest.root_content_digest();
        let _ = manifest.hash();
    }
    let _ = decode_page_records(data);
});
