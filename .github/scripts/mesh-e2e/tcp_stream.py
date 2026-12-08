#!/usr/bin/env python3
"""A long-lived TCP echo stream for the namespace testbed (scenario P13).

  tcp_stream.py serve PORT [READY_FILE]
  tcp_stream.py client ADDRESS PORT STOP_FILE RESULT_FILE

`serve` echoes every byte it gets. `client` opens ONE connection, sends a
numbered 1000-byte record every 50 ms and checks that each comes back intact,
until STOP_FILE exists (or 150 s pass). It then writes RESULT_FILE as JSON:
{"records", "max_gap_s", "error"}. `error` is null when the connection never
broke: any reset, close, timeout or corrupt echo ends the run with a message.
Only the connect is retried (for 10 s); the established connection never is.
`serve` creates READY_FILE (atomically) once its socket is listening. A caller
that starts the client must wait for it: a gateway that terminates TCP itself
makes an early connect look established, so the client cannot rely on a
refusal to retry.
"""

import json
import os
import socket
import socketserver
import struct
import sys
import time

RECORD = 1000


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(port, ready_file=None):
    with Server(("0.0.0.0", port), Echo) as server:
        if ready_file:
            temp = ready_file + ".tmp"
            with open(temp, "w", encoding="utf-8") as handle:
                handle.write("ready\n")
            os.replace(temp, ready_file)
        server.serve_forever()


def read_exact(sock, size):
    out = b""
    while len(out) < size:
        chunk = sock.recv(size - len(out))
        if not chunk:
            raise ConnectionError("closed by the peer")
        out += chunk
    return out


def client(address, port, stop_file, result_file):
    records, max_gap, error = 0, 0.0, None
    sock = None
    deadline = time.monotonic() + 10
    while sock is None:
        try:
            sock = socket.create_connection((address, port), timeout=3)
        except OSError as failure:
            if time.monotonic() > deadline:
                error = f"connect: {failure}"
                break
            time.sleep(0.5)
    if sock is not None:
        # A silent hole longer than this counts as a break.
        sock.settimeout(30)
        end = time.monotonic() + 150
        try:
            while not os.path.exists(stop_file) and time.monotonic() < end:
                body = struct.pack(">Q", records) + bytes(RECORD - 8)
                sent = time.monotonic()
                sock.sendall(body)
                echo = read_exact(sock, RECORD)
                if echo != body:
                    raise ValueError(f"record {records} came back altered")
                max_gap = max(max_gap, time.monotonic() - sent)
                records += 1
                time.sleep(0.05)
        except (OSError, ValueError) as failure:
            error = f"record {records}: {type(failure).__name__}: {failure}"
        sock.close()
    with open(result_file, "w", encoding="utf-8") as handle:
        json.dump({"records": records, "max_gap_s": round(max_gap, 3), "error": error}, handle)


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(int(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
    else:
        client(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5])
