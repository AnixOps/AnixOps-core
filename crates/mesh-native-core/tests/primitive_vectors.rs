use mesh_native_core::asymmetric::{
    AsymmetricError, MlKemDecapsulationKey, MlKemEncapsulationKey, X25519Secret,
};
use mesh_native_core::symmetric::{
    blake2s_hash, chachapoly_open, chachapoly_seal, hmac_blake2s, noise_hkdf, noise_nonce,
};
use mesh_native_core::SecretBytes;

const V4: &str = include_str!("vectors/v4.hex");
const V9: &str = include_str!("vectors/v9.hex");
const KEM_D: &str = include_str!("vectors/ml_kem_keygen_d.hex");
const KEM_Z: &str = include_str!("vectors/ml_kem_keygen_z.hex");
const KEM_M: &str = include_str!("vectors/ml_kem_encap_m.hex");

fn decode<const N: usize>(input: &str) -> [u8; N] {
    let mut output = [0; N];
    let mut offset = 0;
    for line in input.lines() {
        for pair in line.as_bytes().chunks(2) {
            let hex = std::str::from_utf8(pair).unwrap();
            output[offset] = u8::from_str_radix(hex, 16).unwrap();
            offset += 1;
        }
    }
    assert_eq!(offset, N);
    output
}

fn field<const N: usize>(input: &str, name: &str) -> [u8; N] {
    let value = input
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
        .unwrap();
    decode(value)
}

fn x25519_secret(start: u8) -> X25519Secret {
    let bytes = SecretBytes::from_ref(&std::array::from_fn(|i| start + i as u8));
    X25519Secret::from_bytes(&bytes)
}

fn generate(d: &SecretBytes, z: &SecretBytes) -> (MlKemDecapsulationKey, MlKemEncapsulationKey) {
    let mut inputs = [d.as_ref(), z.as_ref()].into_iter();
    MlKemDecapsulationKey::generate(&mut |out| out.copy_from_slice(inputs.next().unwrap()))
}

#[test]
fn public_secret_types_redact_debug_output() {
    let d = SecretBytes::from_ref(&[0xab; 32]);
    let z = SecretBytes::from_ref(&[0xcd; 32]);
    let x25519 = X25519Secret::from_bytes(&d);
    let (kem, _) = generate(&d, &z);
    assert_eq!(format!("{d:?}"), "SecretBytes(..)");
    assert_eq!(format!("{x25519:?}"), "X25519Secret(..)");
    assert_eq!(format!("{kem:?}"), "MlKemDecapsulationKey(..)");
}

#[test]
fn v4_blake2s_hash_hmac_and_noise_hkdf() {
    assert_eq!(
        *blake2s_hash(&[b"a", b"bc"]).as_array(),
        decode("508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"),
    );
    let protocol_hash = blake2s_hash(&[b"Noise_IKhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s"]);
    assert_eq!(*protocol_hash.as_array(), field(V4, "protocol_hash"));
    let long_key: [u8; 80] = std::array::from_fn(|i| i as u8);
    assert_eq!(
        *hmac_blake2s(&long_key, &[b"mesh-", b"native"]).as_array(),
        field(V4, "hmac_long_key")
    );

    let es: [u8; 32] = field(V4, "es");
    let mix_key = field::<96>(V4, "mix_key");
    let prk = &mix_key[..32];
    let expected_first = &mix_key[32..64];
    let expected_second = &mix_key[64..];
    assert_eq!(hmac_blake2s(protocol_hash.as_ref(), &[&es]).as_ref(), prk);
    let (first, second) = noise_hkdf(protocol_hash.as_array(), &es);
    assert_eq!(first.as_ref(), expected_first);
    assert_eq!(second.as_ref(), expected_second);

    let split = field::<64>(V4, "split");
    let (first, second) = noise_hkdf(protocol_hash.as_array(), b"");
    assert_eq!(*first.as_array(), split[..32]);
    assert_eq!(*second.as_array(), split[32..]);
}

#[test]
fn v4_x25519_role_pairs() {
    let ei = x25519_secret(0);
    let er = x25519_secret(32);
    let si = x25519_secret(64);
    let sr = x25519_secret(96);
    for (label, key) in [("ei", &ei), ("er", &er), ("si", &si), ("sr", &sr)] {
        assert_eq!(key.public_key(), field(V4, label), "{label}");
    }
    for (label, initiator, responder) in [
        ("es", &ei, &sr),
        ("ss", &si, &sr),
        ("ee", &ei, &er),
        ("se", &si, &er),
    ] {
        let expected = field(V4, label);
        let i_shared = initiator.diffie_hellman(&responder.public_key()).unwrap();
        let r_shared = responder.diffie_hellman(&initiator.public_key()).unwrap();
        assert_eq!(*i_shared.as_array(), expected, "initiator {label}");
        assert_eq!(*r_shared.as_array(), expected, "responder {label}");
    }
    let wrong_se = sr.diffie_hellman(&ei.public_key()).unwrap();
    assert_eq!(*wrong_se.as_array(), field(V4, "es"));
    assert_ne!(*wrong_se.as_array(), field(V4, "se"));
}

#[test]
fn x25519_rejects_all_zero_shared_secret_and_truncated_key() {
    let secret = x25519_secret(0);
    for coordinate in [0, 1] {
        let mut point = [0; 32];
        point[0] = coordinate;
        assert!(matches!(
            secret.diffie_hellman(&point),
            Err(AsymmetricError::AllZeroDh)
        ));
        point[31] = 0x80;
        assert!(matches!(
            secret.diffie_hellman(&point),
            Err(AsymmetricError::AllZeroDh)
        ));
    }
    assert!(matches!(
        secret.diffie_hellman(&[1; 31]),
        Err(AsymmetricError::InvalidLength)
    ));
}

#[test]
fn v5_ml_kem_nist_keygen_and_encapsulation() {
    let d = SecretBytes::from_ref(&decode(KEM_D));
    let z = SecretBytes::from_ref(&decode(KEM_Z));
    let (_, public) = generate(&d, &z);
    assert_eq!(
        public.to_bytes(),
        decode(include_str!("vectors/ml_kem_keygen_ek.hex"))
    );

    let public_bytes: [u8; 1184] = decode(include_str!("vectors/ml_kem_encap_ek.hex"));
    let public = MlKemEncapsulationKey::from_bytes(&public_bytes).unwrap();
    assert_eq!(public.to_bytes(), public_bytes);
    let m = SecretBytes::from_ref(&decode(KEM_M));
    let (ciphertext, shared) = public
        .encapsulate(&mut |out| out.copy_from_slice(m.as_ref()))
        .unwrap();
    assert_eq!(
        ciphertext,
        decode(include_str!("vectors/ml_kem_encap_c.hex"))
    );
    assert_eq!(
        *shared.as_array(),
        decode(include_str!("vectors/ml_kem_encap_k.hex"))
    );
}

#[test]
fn v5_ml_kem_decapsulation_and_implicit_rejection() {
    let d = SecretBytes::from_ref(&decode(KEM_D));
    let z = SecretBytes::from_ref(&decode(KEM_Z));
    let m = SecretBytes::from_ref(&decode(KEM_M));
    let (private, public) = generate(&d, &z);
    let (ciphertext, shared) = public
        .encapsulate(&mut |out| out.copy_from_slice(m.as_ref()))
        .unwrap();
    let mut expected_ciphertext = decode(include_str!("vectors/ml_kem_roundtrip_c.hex"));
    let expected_shared = decode(include_str!("vectors/ml_kem_roundtrip_k.hex"));
    assert_eq!(ciphertext, expected_ciphertext);
    assert_eq!(*shared.as_array(), expected_shared);
    assert_eq!(
        *private
            .decapsulate(&expected_ciphertext)
            .unwrap()
            .as_array(),
        expected_shared
    );

    expected_ciphertext[0] ^= 1;
    let expected_rejected = decode(include_str!("vectors/ml_kem_roundtrip_rejected_k.hex"));
    assert_ne!(expected_shared, expected_rejected);
    assert_eq!(
        *private
            .decapsulate(&expected_ciphertext)
            .unwrap()
            .as_array(),
        expected_rejected
    );
    assert!(matches!(
        private.decapsulate(&expected_ciphertext[..1087]),
        Err(AsymmetricError::InvalidLength)
    ));
}

#[test]
fn ml_kem_rejects_noncanonical_and_wrong_length_public_keys() {
    let mut public: [u8; 1184] = decode(include_str!("vectors/ml_kem_encap_ek.hex"));
    assert!(matches!(
        MlKemEncapsulationKey::from_bytes(&public[..1183]),
        Err(AsymmetricError::InvalidLength)
    ));
    // A coefficient at q (3329, or 0xd01) fails the modulus check.
    public[0] = 0x01;
    public[1] = (public[1] & 0xf0) | 0x0d;
    assert!(matches!(
        MlKemEncapsulationKey::from_bytes(&public),
        Err(AsymmetricError::NonCanonicalKemKey)
    ));
}

#[test]
fn v9_nonce_aad_and_aead() {
    let nonce = noise_nonce(0x0102_0304_0506_0708);
    let key = std::array::from_fn(|i| i as u8);
    let aad: [u8; 16] = field(V9, "aad");
    let expected: [u8; 21] = field(V9, "ciphertext");
    // §5.4 SessionClose with reason 1 (normal closure).
    let plain = [0x02, 0x02, 0x00, 0x70, 0x01];
    let mut payload = plain;
    assert_eq!(noise_nonce(0), [0; 12]);
    assert_eq!(nonce, field(V9, "nonce"));
    let tag = chachapoly_seal(&key, &nonce, &aad, &mut payload).unwrap();
    assert_eq!(payload, expected[..5]);
    assert_eq!(tag, expected[5..]);
    chachapoly_open(&key, &nonce, &aad, &mut payload, &tag).unwrap();
    assert_eq!(payload, plain);
}

#[test]
fn v9_aead_rejects_modified_inputs_without_decrypting() {
    let key = std::array::from_fn(|i| i as u8);
    let nonce = field(V9, "nonce");
    let aad: [u8; 16] = field(V9, "aad");
    let expected: [u8; 21] = field(V9, "ciphertext");
    let ciphertext: [u8; 5] = expected[..5].try_into().unwrap();
    let tag = expected[5..].try_into().unwrap();
    let mut bad_nonce = nonce;
    let mut bad_aad = aad;
    let mut bad_ciphertext = ciphertext;
    let mut bad_tag: [u8; 16] = tag;
    bad_nonce[4] ^= 1;
    bad_aad[4] ^= 1;
    bad_ciphertext[0] ^= 1;
    bad_tag[0] ^= 1;
    for (nonce, aad, input, tag) in [
        (bad_nonce, aad, ciphertext, tag),
        (nonce, bad_aad, ciphertext, tag),
        (nonce, aad, bad_ciphertext, tag),
        (nonce, aad, ciphertext, bad_tag),
    ] {
        let mut payload = input;
        assert!(chachapoly_open(&key, &nonce, &aad, &mut payload, &tag).is_err());
        assert_eq!(payload, input);
    }
}

const PROTOCOL: &str = include_str!("vectors/protocol.hex");

#[test]
fn v4_wrong_responder_se_fails_payload_authentication() {
    let ck = field(PROTOCOL, "pre_se_ck");
    let se: [u8; 32] = field(V4, "se");
    let es: [u8; 32] = field(V4, "es");
    let (_, correct) = noise_hkdf(&ck, &se);
    let (_, wrong) = noise_hkdf(&ck, &es);
    let aad: [u8; 32] = std::array::from_fn(|i| i as u8);
    let tag = field(PROTOCOL, "se_tag");
    chachapoly_open(correct.as_array(), &noise_nonce(0), &aad, &mut [], &tag).unwrap();
    assert!(chachapoly_open(wrong.as_array(), &noise_nonce(0), &aad, &mut [], &tag).is_err());
}

#[test]
fn v6_prologue_binds_aead_to_the_network() {
    let protocol_hash: [u8; 32] = field(V4, "protocol_hash");
    let network_id: [u8; 16] = std::array::from_fn(|i| i as u8);
    let mut prologue = [0; 30];
    prologue[..11].copy_from_slice(b"mesh-native");
    prologue[11] = 1;
    prologue[12..14].copy_from_slice(&1u16.to_le_bytes());
    prologue[14..].copy_from_slice(&network_id);
    assert_eq!(prologue, field(PROTOCOL, "prologue"));
    let hash = blake2s_hash(&[&protocol_hash, &prologue]);
    assert_eq!(*hash.as_array(), field(PROTOCOL, "prologue_hash"));
    let tag = field(PROTOCOL, "prologue_tag");
    let nonce = noise_nonce(0);
    chachapoly_open(&[0xa5; 32], &nonce, hash.as_ref(), &mut [], &tag).unwrap();
    prologue[29] ^= 1;
    let wrong = blake2s_hash(&[&protocol_hash, &prologue]);
    assert!(chachapoly_open(&[0xa5; 32], &nonce, wrong.as_ref(), &mut [], &tag).is_err());
}

#[test]
fn v7_cookie_key_and_reply_aead() {
    let network: [u8; 16] = std::array::from_fn(|i| i as u8);
    let salt: [u8; 16] = std::array::from_fn(|i| 16 + i as u8);
    let responder: [u8; 32] = field(V4, "sr");
    let mac1_key = blake2s_hash(&[b"mesh-native/1 mac1", &network, &responder]);
    assert_eq!(*mac1_key.as_array(), field(PROTOCOL, "mac1_key"));
    let key = blake2s_hash(&[b"mesh-native/1 cookie", &network, &responder]);
    assert_eq!(*key.as_array(), field(PROTOCOL, "cookie_key"));
    let subkey = blake2s_hash(&[key.as_ref(), &salt]);
    let cookie: [u8; 16] = std::array::from_fn(|i| 32 + i as u8);
    // The trigger's MAC1 is supplied as an opaque 16-byte fixture.
    let mac1 = salt;
    let mut payload = cookie;
    let nonce = noise_nonce(0);
    let tag = chachapoly_seal(subkey.as_array(), &nonce, &mac1, &mut payload).unwrap();
    let expected: [u8; 32] = field(PROTOCOL, "enc_cookie");
    assert_eq!(payload, expected[..16]);
    assert_eq!(tag, expected[16..]);
    chachapoly_open(subkey.as_array(), &nonce, &mac1, &mut payload, &tag).unwrap();
    assert_eq!(payload, cookie);
}

#[test]
fn v9_keepalive_and_maximum_inner_packet() {
    let key = std::array::from_fn(|i| i as u8);
    let mut aad: [u8; 16] = field(V9, "aad");
    aad[8..].copy_from_slice(&1u64.to_le_bytes());
    let tag = chachapoly_seal(&key, &noise_nonce(1), &aad, &mut []).unwrap();
    assert_eq!(tag, field(PROTOCOL, "keepalive"));

    // Direct IPv6, path MTU 1363, session overhead 35 and outer headers 48.
    let mut payload = [0; 1283];
    payload[1..3].copy_from_slice(&1280u16.to_le_bytes());
    payload[3..11].copy_from_slice(&[0x60, 0, 0, 0, 0x04, 0xd8, 59, 64]);
    payload[11] = 0xfd;
    payload[26] = 1;
    payload[27] = 0xfd;
    payload[42] = 2;
    let plaintext = payload;
    aad[8..].copy_from_slice(&2u64.to_le_bytes());
    let nonce = noise_nonce(2);
    let expected = decode::<1299>(include_str!("vectors/v9_max.hex"));
    let tag = chachapoly_seal(&key, &nonce, &aad, &mut payload).unwrap();
    assert_eq!(payload, expected[..1283]);
    assert_eq!(tag, expected[1283..]);
    chachapoly_open(&key, &nonce, &aad, &mut payload, &tag).unwrap();
    assert_eq!(payload, plaintext);
}

const PROBES: &str = include_str!("vectors/probes.hex");

// Exercise the primitives with the networking layer's RFC 5869 info values.
// The Noise handshake uses its own two-output HKDF.
fn probe_vector<const INFO: usize, const AAD: usize, const PLAIN: usize, const SEALED: usize>(
    name: &str,
    dh: &[u8; 32],
) {
    let network: [u8; 16] = std::array::from_fn(|i| i as u8);
    let prk = hmac_blake2s(&network, &[dh]);
    let info = field::<INFO>(PROBES, &format!("{name}_info"));
    let key = hmac_blake2s(prk.as_ref(), &[&info, &[1]]);
    assert_eq!(*key.as_array(), field(PROBES, &format!("{name}_key")));
    let nonce = field(PROBES, &format!("{name}_nonce"));
    let aad = field::<AAD>(PROBES, &format!("{name}_aad"));
    let plain = field::<PLAIN>(PROBES, &format!("{name}_plain"));
    let sealed = field::<SEALED>(PROBES, &format!("{name}_sealed"));
    let mut payload = plain;
    let tag = chachapoly_seal(key.as_array(), &nonce, &aad, &mut payload).unwrap();
    assert_eq!(payload, sealed[..PLAIN]);
    assert_eq!(tag, sealed[PLAIN..]);
    chachapoly_open(key.as_array(), &nonce, &aad, &mut payload, &tag).unwrap();
    assert_eq!(payload, plain);
}

#[test]
fn v12_directional_probe_keys_and_aead() {
    let ss = field(V4, "ss");
    probe_vector::<36, 20, 38, 54>("ping", &ss);
    probe_vector::<36, 20, 38, 54>("pong", &ss);
}

#[test]
fn v21_region_probe_keys_and_aead() {
    let es = field(V4, "es");
    const REQ_INFO: usize = b"mesh-native/1 regionprobe req\0".len() + 64;
    const RESP_INFO: usize = b"mesh-native/1 regionprobe resp\0".len() + 64;
    probe_vector::<REQ_INFO, 52, 32, 48>("req", &es);
    probe_vector::<RESP_INFO, 16, 40, 56>("resp", &es);
}
