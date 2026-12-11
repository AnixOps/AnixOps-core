"""Generate or cross-check the mesh-native V4 transcript independently of Rust."""

import argparse
from hashlib import blake2s
from hmac import digest
from pathlib import Path
from struct import pack

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

VECTORS = Path(__file__).with_name("vectors")
FIXTURE = VECTORS / "v4_handshake.hex"
PROTOCOL_NAME = b"Noise_IKhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s"


def hash_bytes(data):
    return blake2s(data).digest()


def hkdf(ck, ikm):
    temp = digest(ck, ikm, "blake2s")
    first = digest(temp, b"\x01", "blake2s")
    return first, digest(temp, first + b"\x02", "blake2s")


def kem_vector(name):
    return bytes.fromhex((VECTORS / f"ml_kem_{name}.hex").read_text())


class Transcript:
    def __init__(self, prologue, responder_static):
        self.ck = self.h = hash_bytes(PROTOCOL_NAME)
        self.mix_hash(prologue)
        self.mix_hash(responder_static)

    def mix_hash(self, data):
        self.h = hash_bytes(self.h + data)

    def mix_key(self, ikm):
        self.ck, key = hkdf(self.ck, ikm)
        self.cipher = ChaCha20Poly1305(key)
        self.counter = 0

    def encrypt_and_hash(self, plaintext):
        nonce = pack("<IQ", 0, self.counter)
        ciphertext = self.cipher.encrypt(nonce, plaintext, self.h)
        self.mix_hash(ciphertext)
        self.counter += 1
        return ciphertext


def key_inputs():
    return {
        f"{role}_private": bytes(range(offset, offset + 32))
        for role, offset in (("ei", 0), ("er", 32), ("si", 64), ("sr", 96))
    }


def exchange_values(secrets, role_pairs):
    private = {
        role: X25519PrivateKey.from_private_bytes(secrets[f"{role}_private"])
        for role in ("ei", "er", "si", "sr")
    }
    public = {role: key.public_key() for role, key in private.items()}
    dh = {token: private[left].exchange(public[right]) for token, left, right in role_pairs}
    public_bytes = {role: key.public_bytes_raw() for role, key in public.items()}
    return dh, public_bytes


def payloads():
    # The core treats these 204-byte synthetic certificate fields as opaque.
    cert_i = bytes(range(204))
    cert_r = cert_i[::-1]
    sender_i = 0x11223344
    sender_r = 0x55667788
    timestamp = pack(">QI", 1700000000, 123456789)
    payload1 = pack("<HI", 1, sender_i) + timestamp + pack("<QHH", 21, 0, len(cert_i)) + cert_i
    payload2 = pack("<HIIQHH", 1, sender_r, sender_i, 22, 0, len(cert_r)) + cert_r
    return payload1, payload2


def message1_tokens(transcript, expected, public):
    transcript.mix_hash(public["ei"])
    transcript.mix_key(expected["es"])
    expected["ck_es"] = transcript.ck
    enc_ek = transcript.encrypt_and_hash(kem_vector("keygen_ek"))
    enc_si = transcript.encrypt_and_hash(public["si"])
    transcript.mix_key(expected["ss"])
    expected["ck_ss"] = transcript.ck
    enc_payload1 = transcript.encrypt_and_hash(expected["payload1"])
    return public["ei"] + enc_ek + enc_si + enc_payload1


def message2_tokens(transcript, expected, public):
    transcript.mix_hash(public["er"])
    transcript.mix_key(expected["ee"])
    expected["ck_ee"] = transcript.ck
    enc_ct = transcript.encrypt_and_hash(kem_vector("roundtrip_c"))
    transcript.mix_key(kem_vector("roundtrip_k"))
    expected["ck_ekem1"] = transcript.ck

    # Both variants share the same serialized prefix and associated data.
    prefix = public["er"] + enc_ct
    _, wrong_key = hkdf(transcript.ck, expected["es"])
    wrong_payload = ChaCha20Poly1305(wrong_key).encrypt(bytes(12), expected["payload2"], transcript.h)
    expected["message2_wrong_se"] = prefix + wrong_payload
    transcript.mix_key(expected["se"])
    expected["ck_se"] = transcript.ck
    aad, cipher = transcript.h, transcript.cipher
    expected["message2"] = prefix + transcript.encrypt_and_hash(expected["payload2"])
    return aad, cipher


def reference():
    expected = key_inputs()
    initiator_pairs = (("es", "ei", "sr"), ("ss", "si", "sr"), ("ee", "ei", "er"), ("se", "si", "er"))
    dh, public = exchange_values(expected, initiator_pairs)
    expected.update(dh)
    expected["network_id"] = bytes(range(16))
    expected["prologue"] = b"mesh-native" + pack("<BH", 1, 1) + expected["network_id"]
    expected["payload1"], expected["payload2"] = payloads()

    transcript = Transcript(expected["prologue"], public["sr"])
    expected["ck_initial"] = transcript.ck
    expected["message1"] = message1_tokens(transcript, expected, public)
    aad, cipher = message2_tokens(transcript, expected, public)
    expected["handshake_hash"] = transcript.h
    expected["split_i_to_r"], expected["split_r_to_i"] = hkdf(transcript.ck, b"")
    return expected, aad, cipher


def check_vectors(expected, aad, cipher):
    entries = (line.split("=") for line in FIXTURE.read_text().splitlines())
    checked_in = {key: bytes.fromhex(value) for key, value in entries}
    for field in sorted(expected.keys() | checked_in.keys()):
        if checked_in.get(field) != expected.get(field):
            raise ValueError(f"V4 fixture mismatch: {field}")

    responder_pairs = (("es", "sr", "ei"), ("ss", "sr", "si"), ("ee", "er", "ei"), ("se", "er", "si"))
    responder_dh, _ = exchange_values(expected, responder_pairs)
    for token, shared in responder_dh.items():
        if expected[token] != shared:
            raise ValueError(f"V4 initiator and responder DH disagree: {token}")

    wrong_payload = expected["message2_wrong_se"][1136:]
    try:
        cipher.decrypt(bytes(12), wrong_payload, aad)
    except InvalidTag:
        return
    raise ValueError("V4 incorrect responder se passed message 2 authentication")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the V4 fixture")
    options = parser.parse_args()
    expected, aad, cipher = reference()
    if options.write:
        FIXTURE.write_text("".join(f"{field}={value.hex()}\n" for field, value in expected.items()))
    else:
        check_vectors(expected, aad, cipher)


if __name__ == "__main__":
    main()
