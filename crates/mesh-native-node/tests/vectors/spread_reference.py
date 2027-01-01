#!/usr/bin/env python3
"""Author and check the control plane propagation cases (mesh-native §§11.6, 11.7).

Messages are encoded here from the table of §11.7, the pending set digest from
its definition, and the manifests with the network graph reference. Every
expected outcome is written down from the rules, independently of the code
under test. Run with the graph crate's vector directory on PYTHONPATH.
"""

import argparse
import struct
import sys
from dataclasses import replace
from pathlib import Path

sys.dont_write_bytecode = True
DIRECTORY = Path(__file__).resolve().parent
# CI mounts this directory alone and names the other one in PYTHONPATH.
sys.path.append(str(DIRECTORY.parent.parent.parent / "mesh-native-graph" / "tests" / "vectors"))
import graph_reference as graph  # noqa: E402

HASH = bytes(range(32))
SHORT = bytes(range(16))
BASE = 10


def message(kind, body):
    return bytes([kind]) + body


def messages():
    """(name, expected, bytes)."""
    version = struct.pack("<Q", 0x0102030405060708)
    offset = struct.pack("<I", 960)
    graph_version = message(0x60, version + SHORT)
    notice = message(0x61, version + HASH)
    request = message(0x62, HASH + offset)
    response = message(0x63, HASH + offset + struct.pack("<I", 1930) + bytes(960))
    last = message(0x63, HASH + struct.pack("<II", 1920, 1930) + bytes(10))
    sync = message(0x64, version + HASH + SHORT)
    busy = message(0x65, HASH + offset + struct.pack("<H", 500))
    for name, body in (("graph-version", graph_version), ("rev-notice", notice), ("page-req", request),
                       ("page-resp", response), ("page-resp-last", last), ("rev-sync", sync),
                       ("page-busy", busy)):
        yield name, "accept", body
    assert len(sync) == 57 and len(busy) == 39
    for name, body in (("graph-version", graph_version), ("rev-notice", notice), ("page-req", request),
                       ("rev-sync", sync), ("page-busy", busy)):
        yield f"{name}-short", "reject", body[:-1]
        yield f"{name}-long", "reject", body + b"\x00"
    yield "page-resp-empty", "reject", message(0x63, HASH + offset + struct.pack("<I", 1930))
    yield "page-resp-oversize-data", "reject", message(0x63, HASH + offset + struct.pack("<I", 4000) + bytes(961))
    yield "page-resp-oversize-total", "reject", message(0x63, HASH + offset + struct.pack("<I", 40961) + bytes(8))
    yield "page-resp-past-total", "reject", message(0x63, HASH + offset + struct.pack("<I", 961) + bytes(2))
    yield "other-type", "reject", message(0x70, b"\x01")
    yield "empty", "reject", b""


def item(entry):
    """The comparison key and the text form of one pending item."""
    kind, value, version = entry
    if kind == 0:
        key = b"\x00" + struct.pack("<II", *value)
        text = f"N:{value[0]}:{value[1]}:{version}"
    elif kind == 1:
        key = b"\x01" + value
        text = f"K:{value.hex()}:{version}"
    else:
        key = b"\x02" + struct.pack("<I", value)
        text = f"S:{value}:{version}"
    return key + struct.pack("<Q", version), text


def digests():
    """(name, digest, items). Items are listed out of order on purpose."""
    suspension = (2, 5, 12)
    key = (1, SHORT, 11)
    low = (0, (5, 4), 13)
    high = (0, (256, 1), 14)
    for name, entries, ordered in (
        ("empty", (), ()),
        ("one", (low,), (low,)),
        ("mixed", (suspension, high, key, low), (low, high, key, suspension)),
    ):
        body = b"".join(item(entry)[0] for entry in ordered)
        digest = graph.digest(b"pending-set", body)[:16]
        yield name, digest.hex(), ",".join(item(entry)[1] for entry in entries) or "-"


def graphs():
    """(name, expected, rooted, manifest, pages). All follow version 10."""
    base = graph.Graph()
    target = graph.typical().node_id
    revoked = replace(base, version=BASE + 1, revocations=(((0, target, 4), BASE + 1),))
    yield "base", "accept", False, graph.build(base)
    yield "revoked", "accept", False, graph.build(revoked)
    yield "newer", "accept", False, graph.build(replace(base, version=BASE + 2))
    manifest, pages = graph.build(revoked)
    yield "bad-signature", "CaSignature", False, (graph.flip(manifest, len(manifest) - 1), pages)
    yield "unknown-signer", "CaKey", False, graph.build(replace(revoked, ca_ids=(7, 19, 23), signer=23))
    yield "expired", "Expired", False, graph.build(replace(revoked, valid=graph.NOW - 1))
    yield "at-adopted", "Rollback", False, graph.build(replace(base, version=BASE, flags=1))
    yield "past-window", "VersionGap", False, graph.build(replace(base, version=BASE + 2**20 + 1))
    yield "other-network", "Network", False, graph.build(replace(revoked, network=graph.OTHER_NETWORK))
    yield "since-in-future", "Record", False, graph.build(replace(revoked, revocations=(((0, target, 4), BASE + 2),)))
    yield "page-missing", "MissingPage", False, (manifest, [p for p in pages if p[0] != graph.REVOCATIONS])

    rooted = replace(base, version=20, revocations=(((0, 77, 2), 15),)).rooted()
    appended = replace(rooted, version=22, revocations=rooted.revocations + (((0, target, 4), 22),))
    yield "rooted-base", "accept", True, graph.build(rooted)
    yield "rooted-appended", "accept", True, graph.build(appended)
    yield "rooted-baseline-removed", "RootConflict", True, graph.build(replace(rooted, version=23, revocations=()).rooted(20))
    yield "rooted-forged-baseline", "RootSetDigest", True, graph.build(
        replace(appended, revocations=(((0, 77, 3), 15),) + appended.revocations[1:]),
        override={"rs_digest": graph.rs_digest(rooted)})


def render():
    rows = [
        "# M\tname\texpect\tbody",
        "# D\tname\tpend_digest\titems (N:node:min_generation:source, K:hash:source, S:node:source)",
        "# K\tname\thex",
        "# G\tname\texpect\trooted\tmanifest\tpages (comma separated)",
    ]
    rows += [f"M\t{name}\t{expect}\t{body.hex()}" for name, expect, body in messages()]
    rows += [f"D\t{name}\t{value}\t{items}" for name, value, items in digests()]
    keys = (("network", graph.NETWORK), ("ca_hash", graph.digest_ca()), ("root", graph.public(graph.ROOT)),
            ("ref_time", graph.u64(graph.START)), ("now", graph.u64(graph.NOW)),
            ("target", graph.u32(graph.typical().node_id)))
    rows += [f"K\t{name}\t{value.hex()}" for name, value in keys]
    for name, expect, rooted, (manifest, pages) in graphs():
        listed = ",".join(page.hex() for page in pages)
        rows.append(f"G\t{name}\t{expect}\t{int(rooted)}\t{manifest.hex()}\t{listed}")
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="author fixture files")
    mode.add_argument("--check", action="store_true", help="cross-check committed fixtures in CI")
    args = parser.parse_args()
    encoded = render().encode("ascii")
    path = DIRECTORY / "spread.tsv"
    if args.write:
        path.write_bytes(encoded)
    elif path.read_bytes() != encoded:
        raise SystemExit("spread.tsv: reference bytes differ from fixtures")
    else:
        print("Checked the propagation cases")


if __name__ == "__main__":
    main()
