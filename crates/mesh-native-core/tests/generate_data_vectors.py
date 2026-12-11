"""Generate the independent mesh-native V9 datagrams and V10 replay fixtures."""

from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


VECTORS = Path(__file__).with_name("vectors")
RECEIVER_INDEX = 0x11223344
REJECT_AFTER_MESSAGES = 2**64 - 2**13 - 1


def le(value, width):
    return value.to_bytes(width, "little")


def datagram(key, counter, plaintext):
    counter_bytes = le(counter, 8)
    nonce = bytes(4) + counter_bytes
    aad = b"\x04\x00\x00\x00" + le(RECEIVER_INDEX, 4) + counter_bytes
    return aad + ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)


def body(kind, content, padding=b""):
    return bytes([kind]) + le(len(content), 2) + content + padding


def v9_datagrams():
    key = bytes(range(32))
    path_mtu = 1500
    mtu = path_mtu - 48  # IPv6 and UDP
    payload_len = mtu - 35 - 40  # Session overhead and inner IPv6 header
    ipv6 = (
        bytes.fromhex("60000000")
        + payload_len.to_bytes(2, "big")
        + bytes([59, 64])  # No Next Header, hop limit 64
        + bytes.fromhex("fd000000000000000000000000000001")
        + bytes.fromhex("fd000000000000000000000000000002")
        + bytes(i % 256 for i in range(payload_len))
    )
    session_close = bytes.fromhex("7001")
    fields = {
        "key": key,
        "mtu": le(mtu, 2),
        "path_mtu": le(path_mtu, 2),
        "ip_version": bytes([6]),
        "short": datagram(key, 0, body(2, session_close)),
        "maximum": datagram(key, 1, body(0, ipv6)),
        "keepalive": datagram(key, 2, b""),
        "padded": datagram(key, 3, body(2, session_close, bytes(11))),
        "nonzero_padding": datagram(key, 4, body(2, session_close, bytes(10) + b"\x01")),
    }
    return "".join(f"{name}={value.hex()}\n" for name, value in fields.items())


def v10_replay():
    key = bytes(range(32, 64))
    # Expected dispositions are taken from §3.10 and §4.4, in delivery order.
    cases = [
        (0, "accept"),
        (4097, "accept"),
        (1, "too_old"),  # max_ctr - 4096
        (2, "accept"),  # max_ctr - 4095
        (2, "duplicate"),
        (4096, "accept"),
        (4096, "duplicate"),
        (8193, "bad_tag"),
        (3, "accept"),  # Still in the original window after the invalid tag.
        (REJECT_AFTER_MESSAGES, "exhausted"),
        (REJECT_AFTER_MESSAGES - 1, "accept"),
        (REJECT_AFTER_MESSAGES - 1, "duplicate"),
        (2**64 - 1, "exhausted"),
    ]
    rows = []
    for counter, expected in cases:
        wire = datagram(key, counter, b"")
        if expected == "bad_tag":
            wire = wire[:-1] + bytes([wire[-1] ^ 1])
        rows.append(f"{counter}\t{expected}\t{wire.hex()}\n")
    return "".join(rows)


if __name__ == "__main__":
    (VECTORS / "v9_datagrams.hex").write_text(v9_datagrams(), encoding="ascii")
    (VECTORS / "v10_replay.tsv").write_text(v10_replay(), encoding="ascii")
