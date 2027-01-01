#!/usr/bin/env python3
"""Author and check the probing vectors (V12, V13, V21 and reflection).

Every message is built here from the tables of mesh-native §8, independently of
the code under test.
"""

import argparse
import hashlib
import hmac
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

DIRECTORY = Path(__file__).resolve().parent
NETWORK = bytes(range(16))
IDA, IDB = 7, 9
TIME_MS = 1_700_000_123_456
NONCE = bytes(range(40, 52))
TX_ID = 0x1122334455667788


def blake(data):
    return hashlib.blake2s(data).digest()


def hkdf(salt, ikm, info):
    prk = hmac.new(salt, ikm, hashlib.blake2s).digest()
    return hmac.new(prk, info + b"\x01", hashlib.blake2s).digest()


def address(ip, port):
    family = 4 if len(ip) == 4 else 6
    return bytes([family]) + ip.ljust(16, b"\0") + struct.pack("<H", port)


def public(private):
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def probe(dh, sender, receiver, kind, observed):
    epoch = TIME_MS // 1000 // 3600
    info = b"mesh-native/1 probe\0" + struct.pack("<IIQ", sender, receiver, epoch)
    key = hkdf(NETWORK, dh, info)
    header = struct.pack("<BBHI", 5, 0, 0, sender) + NONCE
    body = struct.pack("<BQQ", kind, TX_ID, TIME_MS) + observed + struct.pack("<H", 0)
    return header + ChaCha20Poly1305(key).encrypt(NONCE, body, header)


def candidate_set(seed):
    seq, ttl = TIME_MS, 120
    items = [
        (1, address(bytes.fromhex("2a000000000000000000000000000001"), 41000)),
        (3, address(bytes([192, 168, 1, 10]), 41000)),
        (4, address(bytes([11, 0, 0, 1]), 52000)),
    ]
    body = struct.pack("<BIQIB", 0x30, IDA, seq, ttl, len(items))
    body += b"".join(bytes([kind]) + item for kind, item in items)
    signer = Ed25519PrivateKey.from_private_bytes(seed)
    signature = signer.sign(b"mesh-native/1 cand\0" + NETWORK + body)
    return public(signer), body + signature


def region(e_seed, border_seed, tx_id, reply_nonce):
    e_private = X25519PrivateKey.from_private_bytes(e_seed)
    border_private = X25519PrivateKey.from_private_bytes(border_seed)
    e, border = public(e_private), public(border_private)
    dh = e_private.exchange(X25519PublicKey.from_public_bytes(border))
    header = bytes([6, 0, 0, 0]) + e
    mac_key = blake(b"mesh-native/1 rpmac1" + NETWORK + border)
    header += hashlib.blake2s(header, key=mac_key, digest_size=16).digest()
    request_key = hkdf(NETWORK, dh, b"mesh-native/1 regionprobe req\0" + e + border)
    body = tx_id + struct.pack("<Q", TIME_MS) + bytes(16)
    request = header + ChaCha20Poly1305(request_key).encrypt(bytes(12), body, header)
    reply_key = hkdf(NETWORK, dh, b"mesh-native/1 regionprobe resp\0" + e + border)
    reply_header = bytes([7, 0, 0, 0]) + reply_nonce
    reply_body = body[:16] + address(bytes([11, 0, 0, 5]), 33000) + bytes(5)
    reply = reply_header + ChaCha20Poly1305(reply_key).encrypt(
        reply_nonce, reply_body, reply_header
    )
    return request, reply


def rows():
    dh = bytes(range(100, 132))
    yield "dh", dh
    yield "ping", probe(dh, IDA, IDB, 1, bytes(19))
    yield "pong", probe(dh, IDB, IDA, 2, address(bytes([11, 0, 0, 1]), 52000))
    yield "supplement", probe(dh, IDB, IDA, 3, bytes(19))
    seed = bytes([5]) * 32
    sign_public, message = candidate_set(seed)
    yield "sign_seed", seed
    yield "sign_public", sign_public
    yield "candidate_set", message
    border_seed = bytes([9]) * 32
    request, reply = region(bytes([8]) * 32, border_seed, bytes(range(8)), NONCE)
    yield "border_seed", border_seed
    yield "region_request", request
    yield "region_reply", reply
    nonce = bytes(range(8))
    yield "reflect_request", bytes([0x50]) + nonce
    yield "reflect_response", bytes([0x51]) + nonce + address(bytes([11, 0, 0, 1]), 52000)


def render():
    return "".join(f"{name}\t{value.hex()}\n" for name, value in rows())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    path = DIRECTORY / "nat.tsv"
    if parser.parse_args().check:
        if path.read_text() != render():
            sys.exit("nat.tsv differs from the reference")
        return
    path.write_text(render())


if __name__ == "__main__":
    main()
