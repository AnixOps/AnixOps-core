#!/usr/bin/env python3
"""Author and check the access control cases (V16, V17 and V24).

Packets are encoded here, and every expected decision is written down from
mesh-native §4.5 and §12, independently of the code under test. The network the
cases run in is described in `../access_vectors.rs`.
"""

import argparse
import ipaddress
import struct
import sys
from pathlib import Path

DIRECTORY = Path(__file__).resolve().parent
ICMP, TCP, UDP, ICMPV6 = 1, 6, 17, 58
SYN, ACK = 0x02, 0x10

ME, PLAIN, GATEWAY, BORDER, UNGROUPED = "10.1.0.1", "10.1.0.2", "10.1.0.3", "10.1.0.4", "10.1.0.5"


def ip(source, destination, protocol, payload, options=b"", fragment=0):
    src, dst = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    if src.version == 4:
        header = 20 + len(options)
        head = struct.pack("!BBHHHBBH", 0x40 | header // 4, 0, header + len(payload), 1,
                           fragment, 64, protocol, 0)
        return head + src.packed + dst.packed + options + payload
    head = struct.pack("!IHBB", 6 << 28, len(payload), protocol, 64)
    return head + src.packed + dst.packed + payload


def tcp(source, destination, sport, dport, flags=SYN):
    return ip(source, destination, TCP,
              struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 0, 0, 0))


def udp(source, destination, sport, dport, **changes):
    return ip(source, destination, UDP, struct.pack("!HHHH", sport, dport, 8, 0), **changes)


def icmp(source, destination, kind, ident, quoted=b""):
    protocol = ICMP if ipaddress.ip_address(source).version == 4 else ICMPV6
    return ip(source, destination, protocol, struct.pack("!BBHHH", kind, 0, 0, ident, 0) + quoted)


OUT, BACK = "out", "in"


def cases():
    """(scenario, milliseconds, direction, peer, packet, decision)."""
    yield from connections()
    yield from forwarders()
    yield from addresses()
    yield from limits()


def connections():
    out, back = OUT, BACK

    # Answers to what this node opened need no rule (§12.1).
    yield "return", 0, out, 2, tcp(ME, PLAIN, 40000, 9000), "ok"
    yield "return", 1, back, 2, tcp(PLAIN, ME, 9000, 40000, SYN | ACK), "ok"
    yield "return", 2, back, 2, tcp(PLAIN, ME, 9000, 40000), "Denied"
    yield "return", 3, back, 2, tcp(PLAIN, ME, 9001, 40000, ACK), "Denied"
    yield "return", 4, out, 2, udp(ME, PLAIN, 50000, 9999), "ok"
    yield "return", 60_003, back, 2, udp(PLAIN, ME, 9999, 50000), "ok"
    yield "return", 120_002, back, 2, udp(PLAIN, ME, 9999, 50000), "ok"
    yield "return", 180_002, back, 2, udp(PLAIN, ME, 9999, 50000), "Denied"
    yield "return", 300_000, back, 2, tcp(PLAIN, ME, 9000, 40000, ACK), "ok"
    yield "return", 600_000, back, 2, tcp(PLAIN, ME, 9000, 40000, ACK), "Denied"

    # The middle of a connection opens nothing.
    yield "midway", 0, out, 2, tcp(ME, PLAIN, 2200, 41000, ACK), "ok"
    yield "midway", 1, back, 2, tcp(PLAIN, ME, 41000, 2200, ACK), "Denied"
    yield "midway", 2, back, 2, tcp(PLAIN, ME, 41000, 22), "ok"
    yield "midway", 3, out, 2, tcp(ME, PLAIN, 22, 41000, SYN | ACK), "ok"

    # Echo and the errors of a connection (§12.1). ICMP rules cover IPv4 only.
    yield "icmp", 0, out, 5, icmp(ME, UNGROUPED, 8, 7), "ok"
    yield "icmp", 1, back, 5, icmp(UNGROUPED, ME, 0, 7), "ok"
    yield "icmp", 2, back, 5, icmp(UNGROUPED, ME, 0, 8), "Denied"
    yield "icmp", 3, back, 5, icmp(UNGROUPED, ME, 8, 7), "Denied"
    yield "icmp", 4, back, 2, icmp(PLAIN, ME, 8, 9), "ok"
    yield "icmp", 5, back, 2, icmp("fd00::2", "fd00::1", 128, 9), "Denied"
    sent = udp(ME, UNGROUPED, 50000, 9999)
    yield "icmp", 6, out, 5, sent, "ok"
    yield "icmp", 7, back, 5, icmp(UNGROUPED, ME, 3, 0, sent), "ok"
    yield "icmp", 8, back, 5, icmp(UNGROUPED, ME, 3, 0, udp(ME, UNGROUPED, 50001, 9999)), "Denied"
    yield "icmp", 9, back, 3, icmp(GATEWAY, ME, 3, 0, sent), "Denied"


def forwarders():
    out, back = OUT, BACK

    # Forwarded packets match only forwarded_ok rules (§12.2).
    yield "gateway", 0, back, 3, tcp("192.168.7.9", ME, 1000, 443), "ok"
    yield "gateway", 1, back, 3, tcp("192.168.7.9", ME, 1000, 22), "Denied"
    yield "gateway", 2, back, 3, tcp(GATEWAY, ME, 1000, 443), "Denied"
    yield "gateway", 3, back, 3, tcp("192.168.8.9", ME, 1000, 443), "Source"
    yield "gateway", 4, back, 2, tcp("192.168.7.9", ME, 1000, 443), "Source"
    yield "gateway", 5, out, 3, udp(ME, "192.168.7.5", 1, 2), "ok"
    yield "gateway", 6, back, 3, udp("192.168.7.5", ME, 2, 1), "ok"
    yield "gateway", 7, out, 2, udp(ME, "192.168.7.5", 1, 2), "Route"

    # An error about a host behind the forwarder may come from the forwarder.
    sent = udp(ME, "192.168.7.5", 1, 2)
    yield "gateway", 8, back, 3, icmp(GATEWAY, ME, 3, 0, sent), "ok"

    # Across regions, through the border node.
    yield "region", 0, back, 4, udp("10.2.5.5", ME, 1, 2), "ok"
    yield "region", 1, back, 4, udp("10.2.5.5", "10.8.0.20", 1, 2), "ok"
    yield "region", 2, back, 4, udp("10.2.5.5", "10.9.0.1", 1, 2), "Destination"
    yield "region", 3, back, 4, udp("10.3.0.1", ME, 1, 2), "Source"
    yield "region", 4, back, 2, udp("10.2.5.5", ME, 1, 2), "Source"
    yield "region", 5, out, 4, udp(ME, "10.2.9.9", 1, 2), "ok"
    yield "region", 6, out, 3, udp(ME, "10.2.9.9", 1, 2), "Route"


def addresses():
    out, back = OUT, BACK

    # Source and destination addresses (§4.5).
    yield "address", 0, back, 2, udp("8.8.8.8", ME, 1, 53), "Source"
    yield "address", 1, back, 2, udp(ME, ME, 1, 53), "Source"
    yield "address", 2, back, 2, udp(GATEWAY, ME, 1, 53), "Source"
    yield "address", 3, back, 2, udp(PLAIN, "8.8.8.8", 1, 53), "NotPrivate"
    yield "address", 4, back, 2, udp(PLAIN, "224.0.0.251", 1, 53), "NotPrivate"
    yield "address", 5, back, 2, udp(PLAIN, "10.1.0.9", 1, 53), "Destination"
    yield "address", 6, out, 2, udp(ME, "8.8.8.8", 1, 53), "NotPrivate"
    yield "address", 7, back, 2, udp("fd00::2", "fd00::1", 1, 53), "ok"

    good = udp(PLAIN, ME, 1, 53)
    yield "malformed", 0, back, 2, good[:-1], "Malformed"
    yield "malformed", 1, back, 2, good + b"\x00", "Malformed"
    yield "malformed", 2, back, 2, b"\x55" + good[1:], "Malformed"
    yield "malformed", 3, back, 2, udp(PLAIN, ME, 1, 53, options=b"\x83\x03\x04\x00"), "Malformed"
    routing = bytes([UDP, 0, 0, 1, 0, 0, 0, 0]) + struct.pack("!HHHH", 1, 53, 8, 0)
    yield "malformed", 4, back, 2, ip("fd00::2", "fd00::1", 43, routing), "Malformed"
    yield "malformed", 5, back, 2, ip(PLAIN, ME, TCP, bytes(8)), "Malformed"
    yield "malformed", 6, back, 2, udp(PLAIN, ME, 1, 53, options=b"\x07\x00\x00\x00"), "Malformed"

    # A later fragment shows no port: port rules deny it and never allow it.
    yield "fragment", 0, back, 2, udp(PLAIN, ME, 1, 53, fragment=0x2000), "ok"
    yield "fragment", 1, back, 2, ip(PLAIN, ME, UDP, bytes(8), fragment=1), "Denied"
    yield "fragment", 2, back, 2, ip(PLAIN, ME, TCP, bytes(8), fragment=1), "Denied"
    yield "fragment", 3, back, 4, ip("10.2.5.5", ME, UDP, bytes(8), fragment=1), "ok"

    # A first fragment must show its ports, whatever headers stand before them.
    hidden = bytes([60, 0, 0, 1, 0, 0, 0, 1]) + bytes([UDP, 0, 1, 4, 0, 0, 0, 0])
    first = hidden + struct.pack("!HHHH", 1, 53, 8, 0)
    yield "fragment", 4, back, 2, ip("fd00::2", "fd00::1", 44, first), "ok"
    yield "fragment", 5, back, 2, ip("fd00::2", "fd00::1", 44, hidden), "Malformed"

    # No groups means group 0; default deny.
    yield "groups", 0, back, 5, udp(UNGROUPED, ME, 1, 5000), "ok"
    yield "groups", 1, back, 5, udp(UNGROUPED, ME, 1, 53), "Denied"
    yield "groups", 2, back, 2, udp(PLAIN, ME, 1, 5000), "Denied"
    yield "groups", 3, back, 2, tcp(PLAIN, ME, 1, 23), "Denied"

    # Without a local policy nothing is delivered.
    yield "nopolicy", 0, back, 2, udp(PLAIN, ME, 1, 53), "NoPolicy"


def limits():
    out, back = OUT, BACK

    # Four entries, three per peer, two new ones a second (§12.3).
    def flow(peer, address, port):
        return out, peer, udp(ME, address, port, 9)

    full = "limits"
    yield (full, 0, *flow(2, PLAIN, 1), "ok")
    yield (full, 0, *flow(2, PLAIN, 2), "ok")
    yield (full, 999, *flow(2, PLAIN, 3), "FlowRate")
    yield (full, 1000, *flow(2, PLAIN, 3), "ok")
    yield (full, 2000, *flow(2, PLAIN, 4), "FlowFull")
    yield (full, 2000, *flow(5, UNGROUPED, 1), "ok")
    yield (full, 2000, *flow(3, GATEWAY, 1), "FlowFull")
    yield full, 2000, back, 2, tcp(PLAIN, ME, 5, 22), "FlowFull"
    yield (full, 2000, *flow(2, PLAIN, 1), "ok")
    yield full, 2001, back, 2, udp(PLAIN, ME, 9, 2), "ok"
    yield (full, 62_001, *flow(2, PLAIN, 4), "ok")


def render():
    rows = ["# scenario\tmilliseconds\tdirection\tpeer\tpacket\tdecision"]
    for scenario, millis, direction, peer, packet, decision in cases():
        rows.append(f"{scenario}\t{millis}\t{direction}\t{peer}\t{packet.hex()}\t{decision}")
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="author fixture files")
    mode.add_argument("--check", action="store_true", help="cross-check committed fixtures in CI")
    args = parser.parse_args()
    encoded = render().encode("ascii")
    path = DIRECTORY / "access.tsv"
    if args.write:
        path.write_bytes(encoded)
    elif path.read_bytes() != encoded:
        raise SystemExit("access.tsv: reference bytes differ from fixtures")
    else:
        print("Checked the access control cases")


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
