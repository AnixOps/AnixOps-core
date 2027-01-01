#!/usr/bin/env python3
"""Generate and check the graph that two session manager nodes handshake over.

The graph encoder is the network graph reference (§11.2). This file adds the
private halves of two X25519 static keys (RFC 7748) so that the nodes named by
the graph can run real handshakes. Every key is derived from a public fictional
label.
"""

import argparse
import sys
from dataclasses import replace
from hashlib import blake2s
from pathlib import Path

sys.dont_write_bytecode = True
DIRECTORY = Path(__file__).resolve().parent
# CI mounts this directory alone and names the other one in PYTHONPATH.
CRATES = DIRECTORY.parent.parent.parent
sys.path.append(str(CRATES / "mesh-native-graph" / "tests" / "vectors"))

import graph_reference as graphs  # noqa: E402
import reference as certs  # noqa: E402

P = 2**255 - 19


def x25519(scalar, u):
    """The Montgomery ladder of RFC 7748 §5."""
    k = int.from_bytes(scalar, "little")
    k &= ~7
    k &= (1 << 254) - 1
    k |= 1 << 254
    x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for position in reversed(range(255)):
        bit = (k >> position) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = u * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def secret(name):
    return blake2s(b"session manager test key " + name).digest()


def members():
    """Node 5 and node 0x01020304, each with a certificate for a known key."""
    base = certs.Certificate()
    first = replace(base, node_id=5, instance=b"peer", static=x25519(secret(b"a"), 9),
                    signing=graphs.public(b"peer member"), address4="10.20.4.6")
    second = replace(base, static=x25519(secret(b"b"), 9))
    return first, second


def render():
    first, second = members()
    records = (graphs.certified(first, host=b"peer"), graphs.certified(second))
    base = graphs.Graph(member_pages=((records[0],), (records[1],)))
    revoked = replace(base, version=11, revocations=(((0, second.node_id, second.generation + 1), 11),))
    rows = [
        "# K\tname\thex",
        "# G\tname\tmanifest\tpages",
        f"K\tnetwork\t{graphs.NETWORK.hex()}",
        f"K\tca_hash\t{graphs.digest_ca().hex()}",
        f"K\tref_time\t{graphs.u64(graphs.START).hex()}",
        f"K\tnow\t{graphs.u64(graphs.NOW).hex()}",
        f"K\tsecret_a\t{secret(b'a').hex()}",
        f"K\tsecret_b\t{secret(b'b').hex()}",
        f"K\tcert_a\t{certs.signed(first)[0].hex()}",
        f"K\tcert_b\t{certs.signed(second)[0].hex()}",
    ]
    for name, graph in (("both", base), ("b_revoked", revoked)):
        manifest, pages = graphs.build(graph)
        rows.append(f"G\t{name}\t{manifest.hex()}\t{','.join(page.hex() for page in pages)}")
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="author fixture files")
    mode.add_argument("--check", action="store_true", help="cross-check committed fixtures in CI")
    args = parser.parse_args()
    # RFC 7748 §6.1, Alice's key pair.
    alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    public = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    if x25519(alice, 9).hex() != public:
        raise SystemExit("X25519 self-test failed")
    encoded = render().encode("ascii")
    path = DIRECTORY / "session.tsv"
    if args.write:
        path.write_bytes(encoded)
    elif path.read_bytes() != encoded:
        raise SystemExit("session.tsv: reference bytes differ from fixtures")
    else:
        print("Checked the session manager graph")


if __name__ == "__main__":
    main()
