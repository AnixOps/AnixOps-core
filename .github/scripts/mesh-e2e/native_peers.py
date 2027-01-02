#!/usr/bin/env python3
"""Small servers and probes of the embedded native scenario.

  native_peers.py udp-echo PORT ADDRESS...   echo on each address
  native_peers.py udp-check ADDRESS PORT     send 20 datagrams, print the echoes
  native_peers.py tcp-check ADDRESS PORT     print whether one record came back
  native_peers.py dns LOG                    an upstream resolver over TCP that
                                             logs every name and answers
                                             A 192.0.2.7

The probes print one JSON object. Standard library only.
"""

import json
import select
import socket
import socketserver
import struct
import sys
import time


def udp_echo(port, addresses):
    sockets = []
    for address in addresses:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((address, port))
        sockets.append(sock)
    while True:
        for sock in select.select(sockets, [], [])[0]:
            data, peer = sock.recvfrom(65536)
            sock.sendto(data, peer)


def udp_check(address, port):
    echoes = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.connect((address, port))
        for number in range(20):
            body = struct.pack(">I", number) + bytes(500)
            try:
                sock.send(body)
                deadline = time.monotonic() + 1
                while time.monotonic() < deadline:
                    if sock.recv(65536) == body:
                        echoes += 1
                        break
            except OSError:
                time.sleep(0.05)
    print(json.dumps({"echoes": echoes}))


def tcp_check(address, port):
    # The tunnel accepts the app's connection before it dials, so only an echo
    # shows that the other end was reached.
    echoed = False
    try:
        with socket.create_connection((address, port), timeout=3) as sock:
            sock.settimeout(3)
            sock.sendall(b"probe\n")
            echoed = sock.recv(6) == b"probe\n"
    except OSError:
        pass
    print(json.dumps({"echoed": echoed}))


class Resolver(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            head = self.rfile.read(2)
            if len(head) < 2:
                return
            query = self.rfile.read(struct.unpack(">H", head)[0])
            labels, offset = [], 12
            while query[offset]:
                labels.append(query[offset + 1:offset + 1 + query[offset]].decode("ascii"))
                offset += 1 + query[offset]
            end = offset + 5
            qtype = struct.unpack(">H", query[offset + 1:offset + 3])[0]
            with open(self.server.log, "a", encoding="utf-8") as handle:
                handle.write(".".join(labels).lower() + "\n")
            record = b""
            if qtype == 1:
                record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 7])
            reply = query[:2] + struct.pack(">HHHHH", 0x8180, 1, 1 if record else 0, 0, 0)
            reply += query[12:end] + record
            self.wfile.write(struct.pack(">H", len(reply)) + reply)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    command, *args = sys.argv[1:]
    if command == "udp-echo":
        udp_echo(int(args[0]), args[1:])
    elif command == "udp-check":
        udp_check(args[0], int(args[1]))
    elif command == "tcp-check":
        tcp_check(args[0], int(args[1]))
    elif command == "dns":
        with Server(("0.0.0.0", 53), Resolver) as server:
            server.log = args[0]
            server.serve_forever()
    else:
        raise SystemExit(f"unknown command {command}")


if __name__ == "__main__":
    main()
