#!/usr/bin/env python3
"""UDP echo flows for the namespace testbed (scenario E30).

  udp_flows.py serve PORT READY_FILE LOG_FILE
  udp_flows.py client ADDRESS PORT COUNT RESULT_FILE

`serve` echoes every datagram and appends its text to LOG_FILE, one line each,
so the caller can tell which flows reached the host at all. It creates
READY_FILE (atomically) once its socket is bound.

`client` opens COUNT flows, each from its own socket (its own source port),
one after the other. A flow sends `flow-NNNN` and waits 0.4 s for the echo,
then tries once more. Every socket stays open. When all are done it sends a
second datagram on flow 0 and one more flow `flow-late`, and writes RESULT_FILE
as JSON: {"answered": [flow numbers echoed], "first_alive": bool,
"late_answered": bool}.
"""

import json
import os
import socket
import sys

WAIT = 0.4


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
            log.write(data.decode("ascii", "replace") + "\n")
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
    for index in range(count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        socks.append(sock)
        if exchange(sock, target, f"flow-{index:04d}".encode()):
            answered.append(index)
    first_alive = exchange(socks[0], target, b"flow-0000") if socks else False
    late = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    late_answered = exchange(late, target, b"flow-late")
    with open(result_file, "w", encoding="utf-8") as handle:
        json.dump({"answered": answered, "first_alive": first_alive,
                   "late_answered": late_answered}, handle)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "serve" and len(sys.argv) == 5:
        serve(int(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif mode == "client" and len(sys.argv) == 6:
        client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
