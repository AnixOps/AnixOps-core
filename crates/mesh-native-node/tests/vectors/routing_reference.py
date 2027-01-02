#!/usr/bin/env python3
"""Author and check the routing cases (the V14 and V20 families).

Every message is encoded here from the tables of mesh-native §10, every
signature is made by the certificate reference's Ed25519, and every expected
reading is written down from the rules, independently of the code under test.
"""

import argparse
import struct
import sys
from fractions import Fraction
from hashlib import blake2s
from pathlib import Path

sys.dont_write_bytecode = True
DIRECTORY = Path(__file__).resolve().parent
# CI mounts this directory alone and names the other one in PYTHONPATH.
CRATES = DIRECTORY.parent.parent.parent
sys.path.append(str(CRATES / "mesh-native-graph" / "tests" / "vectors"))

import ed25519_reference as ed  # noqa: E402

NETWORK = b"mesh-vector-net1"
OTHER_NETWORK = b"mesh-vector-net2"
ORIGIN = 0x01020304
SIGNER = b"route origin"
TS = 1_700_000_000
SEQNO = 0xBEEF
PREFIX = bytes([4, 16, 10, 30]) + bytes(14)
PREFIX_V6 = bytes([6, 48, 0xFD, 0x12]) + bytes(14)


def u16(value):
    return struct.pack("<H", value)


def u32(value):
    return struct.pack("<I", value)


def u64(value):
    return struct.pack("<Q", value)


def advdigest(prefixes):
    data = b"mesh-native/1 advdigest\x00" + bytes([len(prefixes)]) + b"".join(prefixes)
    return blake2s(data).digest()[:16]


def node_announcement(origin=ORIGIN, seqno=SEQNO, ts=TS, digest=None, network=NETWORK, signer=SIGNER):
    digest = advdigest([]) if digest is None else digest
    signed = b"mesh-native/1 route-node\x00" + network + u32(origin) + u16(seqno) + u32(ts) + digest
    return bytes([3]) + u32(origin) + u16(seqno) + u32(ts) + digest + ed.sign(signer, signed)


def summary_announcement(origin=ORIGIN, prefix=PREFIX, seqno=SEQNO, ts=TS):
    signed = b"mesh-native/1 route-sum\x00" + NETWORK + u32(origin) + prefix + u16(seqno) + u32(ts)
    return bytes([4]) + u32(origin) + prefix + u16(seqno) + u32(ts) + ed.sign(SIGNER, signed)


def node_item(metric=40, hops=2, node=ORIGIN, seqno=SEQNO):
    return bytes([1]) + u16(seqno) + u16(metric) + bytes([hops]) + u32(node)


def summary_item(metric=77, hops=3, origin=ORIGIN, prefix=PREFIX):
    return bytes([2]) + u16(SEQNO) + u16(metric) + bytes([hops]) + u32(origin) + prefix


def update(items, flags=0, interval=16, count=None):
    count = len(items) if count is None else count
    return bytes([0x10, flags]) + u16(interval) + u16(count) + b"".join(items)


def flip(data, position):
    changed = bytearray(data)
    changed[position] ^= 1
    return bytes(changed)


def node_reading(verdict, seqno=SEQNO, ts=TS, origin=ORIGIN):
    return f"A3:{origin}:{seqno}:{ts}:{verdict}"


def updates():
    """(name, message, reading)."""
    node = node_announcement()
    summary = summary_announcement()
    yield "node", update([node, node_item()]), f"U:0:0:16|{node_reading('ok')}|N:{SEQNO}:40:2:{ORIGIN}"
    yield ("summary", update([summary, summary_item()], flags=3, interval=120),
           f"U:1:1:120|A4:{ORIGIN}:{SEQNO}:{TS}:16:ok|S:{SEQNO}:77:3:{ORIGIN}:16")
    yield ("summary-v6", update([summary_announcement(prefix=PREFIX_V6)], flags=1),
           f"U:1:0:16|A4:{ORIGIN}:{SEQNO}:{TS}:48:ok")
    yield ("retraction", update([node_item(metric=0xFFFF, hops=0)]),
           f"U:0:0:16|N:{SEQNO}:65535:0:{ORIGIN}")
    yield ("advertises", update([node_announcement(digest=advdigest([PREFIX]))]),
           f"U:0:0:16|{node_reading('ok')}")
    yield "empty", update([], flags=3), "U:1:1:16"
    # Signature negative cases: every covered field, the key and the network.
    for name, position in (("origin", 1), ("seqno", 5), ("ts", 7), ("digest", 11), ("signature", 27),
                           ("signature-s", 90)):
        changed = flip(node, position)
        origin = struct.unpack("<I", changed[1:5])[0]
        seqno = struct.unpack("<H", changed[5:7])[0]
        ts = struct.unpack("<I", changed[7:11])[0]
        yield f"bad-{name}", update([changed]), f"U:0:0:16|{node_reading('bad', seqno, ts, origin)}"
    yield ("other-network", update([node_announcement(network=OTHER_NETWORK)]),
           f"U:0:0:16|{node_reading('bad')}")
    yield ("other-key", update([node_announcement(signer=b"somebody else")]),
           f"U:0:0:16|{node_reading('bad')}")
    yield ("summary-other-prefix", update([flip(summary, 8)]),
           f"U:0:0:16|A4:{ORIGIN}:{SEQNO}:{TS}:16:bad")
    # A node signature does not carry over to a summary.
    crossed = bytes([4]) + u32(ORIGIN) + PREFIX + u16(SEQNO) + u32(TS) + node[27:]
    yield "cross-domain", update([crossed]), f"U:0:0:16|A4:{ORIGIN}:{SEQNO}:{TS}:16:bad"
    # Forms that are not one well formed message.
    yield "count-short", update([node_item()], count=2), "drop"
    yield "trailing", update([node_item()]) + b"\x00", "drop"
    yield "unknown-kind", update([bytes([5]) + bytes(9)]), "drop"
    yield "truncated", update([node])[:-1], "drop"
    yield "too-many", update([node_item()] * 101), "drop"
    yield "too-long", update([node] * 13), "drop"
    public_prefix = bytes([4, 16, 8, 8]) + bytes(14)
    yield "public-prefix", update([summary_item(prefix=public_prefix)]), "drop"


def messages():
    """(name, message, reading) for the other control messages."""
    probe = bytes([1]) + u32(7) + u64(123_456)
    ack = bytes([2]) + u32(7) + u64(123_456)
    nodes = lambda values: bytes([len(values)]) + b"".join(map(u32, values))
    yield "probe", probe, "P:7:123456"
    yield "ack", ack + bytes([100, 1]), "K:7:123456:100:1"
    yield "ack-reserved-flags", ack + bytes([0, 2]), "K:7:123456:0:0"
    yield "ack-load", ack + bytes([101, 0]), "drop"
    yield "probe-trailing", probe + b"\x00", "drop"
    yield "request", bytes([0x11, 3]) + nodes([5, 9]), "R:1:1:5,9"
    yield "request-all", bytes([0x11, 1]) + nodes([]), "R:1:0:"
    yield "request-65", bytes([0x11, 0]) + nodes(range(65)), "drop"
    yield "seqno-request", bytes([0x12]) + u32(9) + u16(SEQNO) + bytes([64]), f"Q:9:{SEQNO}:64"
    trace = bytes([0x25]) + u32(1) + u32(2) + u32(3) + bytes([32])
    yield "trace", trace + nodes([4]), "T:1:2:3:32:4"
    yield "trace-17", trace + nodes(range(17)), "drop"
    yield "answer", bytes([0x26]) + u32(1) + u32(2) + nodes([4, 5]), "V:1:2:4,5"
    yield "reserved-type", bytes([0x20]), "drop"


def cost(rtt_us, lost, samples, penalty, load):
    one_way = max(Fraction(rtt_us, 2000), Fraction(1))
    value = one_way * (1 + 8 * Fraction(lost, samples))
    delay = max(1, int(value + Fraction(1, 2)))
    return min(delay + 2 + penalty + load, 0xFFFE)


PENALTIES = {"udp": 0, "quic": 3, "tcp": 25, "relay": 40}


def costs():
    yield 20_000, 0, 32, "udp", 0
    yield 100, 0, 32, "udp", 0
    # An eighth lost doubles the delay.
    yield 40_000, 4, 32, "udp", 0
    yield 3_000, 1, 32, "udp", 0
    yield 5_000, 1, 3, "quic", 7
    yield 80_000, 16, 32, "tcp", 100
    yield 30_000, 0, 1, "relay", 12
    yield 200_000_000, 32, 32, "udp", 0


def feasibility():
    """(distance, seqno, metric)."""
    yield None, 5, 100
    yield (5, 100), 5, 99
    yield (5, 100), 5, 100
    yield (5, 100), 6, 500
    yield (5, 100), 4, 1
    yield (5, 100), 4, 0xFFFF
    yield (0xFFFF, 10), 0, 500
    yield (0, 10), 0xFFFF, 1
    yield (100, 10), 100 + 0x7FFF, 500
    yield (100, 10), 100 + 0x8000, 500
    # Demotion leaves only the retraction value as the metric distance.
    yield (7, 0xFFFF), 7, 0xFFFE


def feasible(distance, seqno, metric):
    if metric == 0xFFFF or distance is None:
        return True
    ahead = (seqno - distance[0]) % 0x10000
    return 0 < ahead < 0x8000 or (ahead == 0 and metric < distance[1])


def render():
    public = ed.key(SIGNER)[2]
    rows = ["# kind\tfields", f"key\t{NETWORK.hex()}\t{public.hex()}"]
    rows += [f"message\t{name}\t{data.hex()}\t{reading}" for name, data, reading in (*updates(), *messages())]
    rows += [f"digest\t{','.join(p.hex() for p in prefixes)}\t{advdigest(prefixes).hex()}"
             for prefixes in ([], [PREFIX], [PREFIX, PREFIX_V6])]
    rows += [f"cost\t{rtt}\t{lost}\t{samples}\t{carrier}\t{load}\t{cost(rtt, lost, samples, PENALTIES[carrier], load)}"
             for rtt, lost, samples, carrier, load in costs()]
    rows += [f"feasible\t{'-' if d is None else f'{d[0]}:{d[1]}'}\t{s % 0x10000}\t{m}\t{int(feasible(d, s % 0x10000, m))}"
             for d, s, m in feasibility()]
    rows += [f"start\t{unix}\t{unix // 120 % 0x10000}" for unix in (0, 119, 120, TS, 65_536 * 120, 2**32 - 1)]
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="author fixture files")
    mode.add_argument("--check", action="store_true", help="cross-check committed fixtures in CI")
    args = parser.parse_args()
    encoded = render().encode("ascii")
    path = DIRECTORY / "routing.tsv"
    if args.write:
        path.write_bytes(encoded)
    elif path.read_bytes() != encoded:
        raise SystemExit("routing.tsv: reference bytes differ from fixtures")
    else:
        print("Checked the routing cases")


if __name__ == "__main__":
    main()
