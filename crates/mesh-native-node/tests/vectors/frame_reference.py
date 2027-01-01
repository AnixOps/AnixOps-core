#!/usr/bin/env python3
"""Author and check the forwarding frame cases (V11).

Every frame is encoded here from the table of mesh-native §5.2, and every
expected reading is written down from its rules, independently of the code
under test.
"""

import argparse
import struct
import sys
from pathlib import Path

DIRECTORY = Path(__file__).resolve().parent
SRC, DST = 0x01020304, 0x0A0B0C0D
DATA = bytes([4, 0, 0, 0]) + bytes(range(28))


def frame(ttl=8, route=(), position=0, src=SRC, dst=DST, payload=DATA, version=1, length=None):
    length = len(route) if length is None else length
    head = struct.pack("<BBBBII", version, ttl, length, position, src, dst)
    return head + b"".join(struct.pack("<I", node) for node in route) + payload


def accepted(ttl=8, position=0, length=0, src=SRC, dst=DST, target=DST):
    return f"{ttl}:{position}:{length}:{src}:{dst}:{target}"


def cases():
    """(name, frame bytes, reading)."""
    six = (1, 2, 3, 4, 5, 6)
    yield "plain", frame(), accepted()
    yield "last-hop", frame(ttl=1), accepted(ttl=1)
    yield "six-first", frame(ttl=21, route=six), accepted(ttl=21, length=6, target=1)
    yield "six-third", frame(ttl=17, route=six, position=2), accepted(17, 2, 6, target=3)
    yield "six-done", frame(ttl=13, route=six, position=6), accepted(13, 6, 6)
    for kind in (1, 2, 3, 8):
        yield f"type-{kind}", frame(payload=bytes([kind, 9])), accepted()
    yield "version", frame(version=2), "drop"
    yield "ttl-zero", frame(ttl=0), "drop"
    yield "route-seven", frame(route=six + (7,)), "drop"
    yield "route-past-end", frame(route=(1,), position=2), "drop"
    yield "position-without-route", frame(position=1), "drop"
    yield "route-truncated", frame(route=(1,), length=2, payload=b"\x04"), "drop"
    yield "route-repeats", frame(route=(1, 2, 1)), "drop"
    yield "route-names-source", frame(route=(1, SRC)), "drop"
    yield "route-names-destination", frame(route=(DST, 1)), "drop"
    yield "no-payload", frame(payload=b""), "drop"
    for kind in (0, 5, 6, 7, 9):
        yield f"type-{kind}", frame(payload=bytes([kind, 9])), "drop"
    yield "short-header", frame(payload=b"")[:11], "drop"


def render():
    rows = ["# name\tframe\treading (ttl:pos:len:src:dst:target, or drop)"]
    rows += [f"{name}\t{data.hex()}\t{reading}" for name, data, reading in cases()]
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="author fixture files")
    mode.add_argument("--check", action="store_true", help="cross-check committed fixtures in CI")
    args = parser.parse_args()
    encoded = render().encode("ascii")
    path = DIRECTORY / "frame.tsv"
    if args.write:
        path.write_bytes(encoded)
    elif path.read_bytes() != encoded:
        raise SystemExit("frame.tsv: reference bytes differ from fixtures")
    else:
        print("Checked the forwarding frame cases")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
