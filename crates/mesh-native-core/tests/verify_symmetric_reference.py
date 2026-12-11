"""Reproduce T1 symmetric and DH fixtures using OpenSSL and libsodium in CI."""

import ctypes
from ctypes.util import find_library
from pathlib import Path
from subprocess import run

VECTORS = Path(__file__).with_name("vectors")
SODIUM = ctypes.CDLL(find_library("sodium") or "libsodium.so.23")


def fields(name):
    lines = (VECTORS / name).read_text().splitlines()
    return {key: bytes.fromhex(value) for key, value in (line.split("=") for line in lines)}


def equal(label, actual, expected):
    if actual != expected:
        raise ValueError(f"reference mismatch for {label}")


def digest(data, key=None):
    args = ["openssl", "dgst", "-blake2s256", "-binary"]
    if key is not None:
        args += ["-mac", "HMAC", "-macopt", f"hexkey:{key.hex()}"]
    return run(args, input=data, capture_output=True, check=True).stdout


def hkdf(ck, ikm):
    prk = digest(ikm, ck)
    first = digest(b"\x01", prk)
    return prk, first, digest(first + b"\x02", prk)


def scalar_mult(secret, point):
    result = ctypes.create_string_buffer(32)
    if SODIUM.crypto_scalarmult_curve25519(result, secret, point):
        raise ValueError("unexpected all-zero DH in reference")
    return result.raw


def seal(key, counter, aad, plain):
    return aead(key, bytes(4) + counter.to_bytes(8, "little"), aad, plain)


def aead(key, nonce, aad, plain):
    result = ctypes.create_string_buffer(len(plain) + 16)
    length = ctypes.c_ulonglong
    status = SODIUM.crypto_aead_chacha20poly1305_ietf_encrypt(
        result, None, plain, length(len(plain)), aad, length(len(aad)), None, nonce, key,
    )
    if status:
        raise ValueError("reference AEAD failed")
    return result.raw


def check_vectors():
    if SODIUM.sodium_init() < 0:
        raise RuntimeError("libsodium initialization failed")
    v4 = fields("v4.hex")
    protocol = fields("protocol.hex")
    ck = digest(b"Noise_IKhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s")
    equal("protocol hash", ck, v4["protocol_hash"])
    equal("long HMAC key", digest(b"mesh-native", bytes(range(80))), v4["hmac_long_key"])
    roles = ("ei", "er", "si", "sr")
    secrets = {key: bytes(range(i * 32, (i + 1) * 32)) for i, key in enumerate(roles)}
    for key, secret in secrets.items():
        equal(key, scalar_mult(secret, b"\x09" + bytes(31)), v4[key])
    for role, left, right in (("es", "ei", "sr"), ("ss", "si", "sr"),
                              ("ee", "ei", "er"), ("se", "si", "er")):
        equal(role, scalar_mult(secrets[left], v4[right]), v4[role])
    equal("MixKey", b"".join(hkdf(ck, v4["es"])), v4["mix_key"])
    equal("Split", b"".join(hkdf(ck, b"")[1:]), v4["split"])

    net = bytes(range(16))
    prologue = b"mesh-native" + bytes.fromhex("010100") + net
    equal("prologue", prologue, protocol["prologue"])
    h = digest(ck + prologue)
    equal("prologue hash", h, protocol["prologue_hash"])
    equal("prologue tag", seal(bytes([165]) * 32, 0, h, b""), protocol["prologue_tag"])
    kem = bytes.fromhex((VECTORS / "ml_kem_roundtrip_k.hex").read_text())
    for ikm in (v4["es"], v4["ss"], v4["ee"], kem):
        _, ck, _ = hkdf(ck, ikm)
    equal("pre-se chaining key", ck, protocol["pre_se_ck"])
    _, _, key = hkdf(ck, v4["se"])
    equal("se tag", seal(key, 0, bytes(range(32)), b""), protocol["se_tag"])

    salt = bytes(range(16, 32))
    binding = net + v4["sr"]
    key = digest(b"mesh-native/1 cookie" + binding)
    equal("cookie key", key, protocol["cookie_key"])
    equal("mac1 key", digest(b"mesh-native/1 mac1" + binding), protocol["mac1_key"])
    equal("cookie reply", seal(digest(key + salt), 0, salt, bytes(range(32, 48))), protocol["enc_cookie"])

    check_admission_vectors()
    check_data_vectors(protocol)
    check_probe_vectors(v4, net)


def check_admission_vectors():
    from ipaddress import ip_address
    from struct import pack

    def mac(key, message):
        args = ["openssl", "mac", "-binary", "-macopt", "size:16",
                "-macopt", f"hexkey:{key.hex()}", "BLAKE2SMAC"]
        return run(args, input=message, capture_output=True, check=True).stdout

    expected = fields("v7_admission.hex")
    binding = bytes(range(16)) + bytes(range(32, 64))
    salt = bytes(range(96, 112))
    mac1_key = digest(b"mesh-native/1 mac1" + binding)
    subkey = digest(digest(b"mesh-native/1 cookie" + binding) + salt)
    sender = 0x12345678
    body = bytes((i * 17 + 3) % 256 for i in range(1530))
    fragments = []
    for i, (offset, part) in enumerate(((0, body[:960]), (960, body[960:]))):
        header = pack("<BBBBIIHH", 1, i, 2, 0, sender, 0, len(body), offset)
        data = header + part
        tag = mac(mac1_key, data)
        name = ("first", "tail")[i]
        equal(name, tag, expected[f"{name}_mac1"])
        fragments.append((name, data + tag))
    for name, origin in (
        ("ipv4", ip_address("192.0.2.15").packed + pack("<H", 5353)),
        ("ipv6", ip_address("2001:db8::9").packed + pack("<H", 5353)),
        ("fwd", b"fwd" + pack("<II", 0x11223344, 0x55667788)),
    ):
        cookie = mac(bytes(range(64, 96)), origin)
        for part, transcript in fragments:
            equal(f"{name} {part} MAC2", mac(cookie, transcript), expected[f"{name}_{part}_mac2"])
        reply = pack("<II", 3, sender) + salt + aead(subkey, bytes(12), fragments[0][1][-16:], cookie)
        equal(f"{name} cookie reply", reply, expected[f"{name}_reply"])


def check_data_vectors(protocol):
    v9 = fields("v9.hex")
    key = bytes(range(32))
    counter = 0x0102030405060708
    header = bytes.fromhex("0400000044332211")
    aad = header + counter.to_bytes(8, "little")
    equal("nonce", bytes(4) + aad[8:], v9["nonce"])
    equal("data AAD", aad, v9["aad"])
    session_close = bytes.fromhex("0202007001")
    equal("SessionClose ciphertext", seal(key, counter, aad, session_close), v9["ciphertext"])
    equal("keepalive", seal(key, 1, header + (1).to_bytes(8, "little"), b""), protocol["keepalive"])
    endpoint = bytes.fromhex("fd00") + bytes(13)
    packet = bytes.fromhex("6000000004d83b40") + endpoint + b"\x01" + endpoint + b"\x02" + bytes(1240)
    expected = bytes.fromhex((VECTORS / "v9_max.hex").read_text())
    equal("MTU 1363 data", seal(key, 2, header + (2).to_bytes(8, "little"), b"\0\0\x05" + packet), expected)


def check_probe_vectors(v4, net):
    probes = fields("probes.hex")
    for name, role in (("ping", "ss"), ("pong", "ss"), ("req", "es"), ("resp", "es")):
        prk = digest(v4[role], net)
        probe_key = digest(probes[name + "_info"] + b"\x01", prk)
        equal(name + " HKDF", probe_key, probes[name + "_key"])
        encrypted = aead(
            probe_key, probes[name + "_nonce"], probes[name + "_aad"], probes[name + "_plain"]
        )
        equal(name + " AEAD", encrypted, probes[name + "_sealed"])


if __name__ == "__main__":
    check_vectors()
