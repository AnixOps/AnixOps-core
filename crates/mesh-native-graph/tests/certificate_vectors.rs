//! Rust consumers of the independent V1 and V2 certificate vectors in §17.

use std::collections::BTreeMap;

use mesh_native_graph::{
    Certificate, CertificateError, CertificateHashes, Ed25519PublicKey, SignatureError,
};

const V1: &str = include_str!("vectors/v1.tsv");
const V2: &str = include_str!("vectors/v2.tsv");

#[test]
fn v1_canonical_encoding_and_hashes() {
    let [name, expected, common_keys, _] = rows::<4>(V2).next().expect("V2 fixtures");
    assert_eq!(expected, "accept", "first V2 row {name}");
    let keys = ca_keys(common_keys).expect("common CA key admission");
    let mut positive_hashes = BTreeMap::new();

    for [name, outcome, wire, cert_hash, core_hash, auth_hash] in rows::<6>(V1) {
        let bytes = decode_hex(wire);
        let decoded = Certificate::decode(&bytes);
        match outcome {
            "accept" => {
                let cert = decoded.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                let signature = bytes[bytes.len() - 64..]
                    .try_into()
                    .expect("signature length");
                let rebuilt = Certificate::from_fields(cert.fields(), signature)
                    .unwrap_or_else(|error| panic!("{name}: {error:?}"));
                assert_eq!(rebuilt.as_bytes(), bytes.as_slice(), "fixture {name}");
                assert_eq!(cert.encode(), bytes, "fixture {name}");
                cert.verify_signature(|id| keys.get(&id))
                    .unwrap_or_else(|error| panic!("{name}: {error:?}"));

                let hashes = cert.hashes();
                assert_eq!(
                    hashes.cert_hash,
                    hex_array::<32>(cert_hash),
                    "fixture {name}"
                );
                assert_eq!(
                    hashes.core_hash,
                    hex_array::<32>(core_hash),
                    "fixture {name}"
                );
                assert_eq!(
                    hashes.auth_hash,
                    hex_array::<32>(auth_hash),
                    "fixture {name}"
                );
                assert!(positive_hashes
                    .insert(name, (bytes.len(), hashes))
                    .is_none());
            }
            "reject" => {
                assert_eq!(
                    [cert_hash, core_hash, auth_hash],
                    ["-"; 3],
                    "fixture {name}"
                );
                assert!(decoded.is_err(), "fixture {name} was accepted");
                if name == "structural_minimum_missing_source" {
                    assert_eq!(bytes.len(), 204, "fixture {name}");
                    assert!(matches!(decoded, Err(CertificateError::VirtualAddress)));
                }
            }
            _ => panic!("unexpected V1 outcome for {name}"),
        }
    }

    assert_eq!(positive_hashes["minimum_valid"].0, 222);
    assert_eq!(positive_hashes["maximum"].0, 746);
    assert_hash_relationships(&positive_hashes);
}

#[test]
fn v2_strict_single_signatures_and_ca_selection() {
    let mut count = 0;
    for [name, outcome, key_map, wire] in rows::<4>(V2) {
        let bytes = decode_hex(wire);
        let cert = Certificate::decode(&bytes)
            .unwrap_or_else(|error| panic!("V2 fixture {name} must decode: {error:?}"));
        let result = ca_keys(key_map).and_then(|keys| cert.verify_signature(|id| keys.get(&id)));
        match outcome {
            "accept" => assert!(result.is_ok(), "fixture {name}: {result:?}"),
            "reject" => assert!(result.is_err(), "fixture {name} was accepted"),
            _ => panic!("unexpected V2 outcome for {name}"),
        }
        count += 1;
    }
    assert!(
        count > 1,
        "V2 fixtures must include positive and negative cases"
    );
}

fn assert_hash_relationships(positive_hashes: &BTreeMap<&str, (usize, CertificateHashes)>) {
    let (_, typical) = positive_hashes["typical"];
    let (_, renewed) = positive_hashes["typical_renewed"];
    let (_, rotated) = positive_hashes["typical_rotated"];
    let (_, changed) = positive_hashes["typical_authorization_changed"];
    assert_ne!(typical.cert_hash, renewed.cert_hash);
    assert_eq!(typical.core_hash, renewed.core_hash);
    assert_eq!(typical.auth_hash, renewed.auth_hash);
    assert_ne!(typical.cert_hash, rotated.cert_hash);
    assert_ne!(typical.core_hash, rotated.core_hash);
    assert_eq!(typical.auth_hash, rotated.auth_hash);
    assert_ne!(typical.auth_hash, changed.auth_hash);
}

fn rows<const N: usize>(fixtures: &str) -> impl Iterator<Item = [&str; N]> {
    fixtures
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            line.split('\t')
                .collect::<Vec<_>>()
                .try_into()
                .unwrap_or_else(|_| panic!("expected {N} columns in fixture row"))
        })
}

fn ca_keys(encoded: &str) -> Result<BTreeMap<u8, Ed25519PublicKey>, SignatureError> {
    if encoded == "-" {
        return Ok(BTreeMap::new());
    }
    let mut keys = BTreeMap::new();
    for entry in encoded.split(',') {
        let (id, key) = entry.split_once('=').expect("CA key map entry");
        let id = id.parse().expect("CA key id");
        let key = Ed25519PublicKey::from_bytes(&hex_array(key))?;
        assert!(keys.insert(id, key).is_none(), "duplicate CA key id");
    }
    Ok(keys)
}

fn hex_array<const N: usize>(encoded: &str) -> [u8; N] {
    decode_hex(encoded).try_into().expect("hex field length")
}

fn decode_hex(encoded: &str) -> Vec<u8> {
    let (pairs, rest) = encoded.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty(), "hex field length");
    pairs
        .iter()
        .map(|&[high, low]| (hex_digit(high) << 4) | hex_digit(low))
        .collect()
}

fn hex_digit(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => panic!("fixture contains an invalid hex digit"),
    }
}
