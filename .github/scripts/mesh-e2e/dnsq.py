#!/usr/bin/env python3
"""A minimal DNS client for the end-to-end scenarios (standard library only).

Usage: dnsq.py SERVER NAME TYPE [--tcp]   (TYPE: A, AAAA or PTR)

Prints one JSON object: {"rcode": int, "answers": [...]}, where answers
are addresses for A/AAAA and names (without the final dot) for PTR.
Exit code 0 when an answer message arrived, 1 on timeout or a bad reply.
"""

import ipaddress
import json
import random
import socket
import struct
import sys

TYPES = {"A": 1, "AAAA": 28, "PTR": 12}


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def read_name(message, offset):
    labels, jumped, end = [], False, offset
    for _ in range(128):
        length = message[offset]
        if length & 0xC0 == 0xC0:
            pointer = ((length & 0x3F) << 8) | message[offset + 1]
            if not jumped:
                end = offset + 2
            jumped, offset = True, pointer
            continue
        if length == 0:
            if not jumped:
                end = offset + 1
            return ".".join(labels), end
        labels.append(message[offset + 1:offset + 1 + length].decode("ascii"))
        offset += 1 + length
    raise ValueError("name loop")


def query(server, name, qtype, tcp=False, timeout=3.0):
    ident = random.randrange(65536)
    packet = struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    packet += encode_name(name) + struct.pack(">HH", TYPES[qtype], 1)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    if tcp:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, 53))
            sock.sendall(struct.pack(">H", len(packet)) + packet)
            head = b""
            while len(head) < 2:
                chunk = sock.recv(2 - len(head))
                if not chunk:
                    raise ValueError("closed")
                head += chunk
            (length,) = struct.unpack(">H", head)
            reply = b""
            while len(reply) < length:
                chunk = sock.recv(length - len(reply))
                if not chunk:
                    raise ValueError("closed")
                reply += chunk
    else:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, 53))
            reply, _ = sock.recvfrom(65535)
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", reply[:12])
    if rid != ident or not flags & 0x8000:
        raise ValueError("not a reply to this query")
    offset = 12
    for _ in range(qd):
        _, offset = read_name(reply, offset)
        offset += 4
    answers = []
    for _ in range(an):
        _, offset = read_name(reply, offset)
        rtype, _, _, rdlength = struct.unpack(">HHIH", reply[offset:offset + 10])
        offset += 10
        data = reply[offset:offset + rdlength]
        if rtype == 1 and qtype == "A":
            answers.append(str(ipaddress.IPv4Address(data)))
        elif rtype == 28 and qtype == "AAAA":
            answers.append(str(ipaddress.IPv6Address(data)))
        elif rtype == 12 and qtype == "PTR":
            answers.append(read_name(reply, offset)[0])
        offset += rdlength
    return {"rcode": flags & 0x000F, "answers": answers}


def main():
    args = [arg for arg in sys.argv[1:] if arg != "--tcp"]
    if len(args) != 3 or args[2] not in TYPES:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        result = query(args[0], args[1], args[2], tcp="--tcp" in sys.argv)
    except (OSError, ValueError, IndexError, struct.error) as error:
        print(json.dumps({"error": str(error)}))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
