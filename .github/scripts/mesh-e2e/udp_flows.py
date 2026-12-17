#!/usr/bin/env python3
"""UDP echo flows for the namespace testbed (scenarios E30, E31).

  udp_flows.py serve PORT READY_FILE LOG_FILE
  udp_flows.py client ADDRESS PORT COUNT RESULT_FILE
  udp_flows.py loop ADDRESS PORT LOG_FILE STOP_FILE PAYLOAD_BYTES

`serve` echoes every datagram and appends its text to LOG_FILE, one line each,
so the caller can tell which flows reached the host at all. It creates
READY_FILE (atomically) once its socket is bound.

`client` opens COUNT flows, each from its own socket (its own source port),
one after the other, at most one new flow every PACE seconds: W allocates
new mappings from a token bucket of 16 a second, burst 32 (§17.2.9), and a
rate-limited flow is reported as `bidirectional_capacity`, which would make
A refuse new flows long before the table is full. A flow sends `flow-NNNN`
and waits 0.2 s for the echo, then tries once more. Every socket stays open. When all are done it sends a
second datagram on flow 0 (flow 0 is also refreshed every 10 s while the others are
opened, so that its 60 s idle time never runs out) and one more flow `flow-late`, and writes RESULT_FILE
as JSON: {"answered": [flow numbers echoed], "first_alive": bool,
"late_answered": bool}.

`loop` sends `loop-NNNNNN` (padded to PAYLOAD_BYTES) from one socket five times
a second until STOP_FILE exists, and appends `<unix time> <seq> <1 if echoed>`
per datagram to LOG_FILE.
"""

import json
import os
import socket
import sys
import time

WAIT = 0.2
KEEPALIVE = 10
INTERVAL = 0.2
# 12.5 new flows a second, below the 16 a second of W's allocation bucket.
PACE = 0.08


def serve(port, ready_file, log_file):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    temp = ready_file + ".tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        handle.write("ready\n")
    os.replace(temp, ready_file)
    with open(log_file, "a", encoding="utf-8", buffering=1) as log:
        while True:
            data, peer = sock.recvfrom(2048)
            log.write(data[:16].decode("ascii", "replace") + "\n")
            sock.sendto(data, peer)


def exchange(sock, target, tag):
    """True when `tag` came back within two tries."""
    sock.settimeout(WAIT)
    for _ in range(2):
        sock.sendto(tag, target)
        try:
            if sock.recv(2048) == tag:
                return True
        except socket.timeout:
            continue
    return False


def client(address, port, count, result_file):
    target = (address, port)
    socks, answered = [], []
    refreshed, flow0_alive = time.monotonic(), True
    for index in range(count):
        started = time.monotonic()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        socks.append(sock)
        if exchange(sock, target, f"flow-{index:04d}".encode()):
            answered.append(index)
        if index and time.monotonic() - refreshed >= KEEPALIVE:
            flow0_alive = exchange(socks[0], target, b"flow-0000") and flow0_alive
            refreshed = time.monotonic()
        time.sleep(max(0.0, started + PACE - time.monotonic()))
    first_alive = flow0_alive and (exchange(socks[0], target, b"flow-0000") if socks else False)
    late = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    late_answered = exchange(late, target, b"flow-late")
    with open(result_file, "w", encoding="utf-8") as handle:
        json.dump({"answered": answered, "first_alive": first_alive,
                   "late_answered": late_answered}, handle)


def loop(address, port, log_file, stop_file, payload):
    target = (address, port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(INTERVAL)
    seq = 0
    with open(log_file, "a", encoding="utf-8", buffering=1) as log:
        while not os.path.exists(stop_file):
            tag = f"loop-{seq:06d}".encode()
            sent = time.time()
            sock.sendto(tag.ljust(payload, b"x"), target)
            ok = False
            try:
                ok = sock.recv(2048).startswith(tag)
            except socket.timeout:
                pass
            log.write(f"{sent:.3f} {seq} {int(ok)}\n")
            seq += 1
            time.sleep(max(0.0, sent + INTERVAL - time.time()))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "serve" and len(sys.argv) == 5:
        serve(int(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif mode == "client" and len(sys.argv) == 6:
        client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
    elif mode == "loop" and len(sys.argv) == 7:
        loop(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], int(sys.argv[6]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
