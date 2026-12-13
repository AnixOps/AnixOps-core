"""Exercise the existing packet tunnel and protocol peers in a disposable netns."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import re
import socket
import subprocess
import threading
import time

BENCH = "target/release/examples/tunnel_bench"
APP = ("198.18.0.2", 5201)
RTT = 0.170
KIB = 1024
BLOCK = b"x" * (64 * KIB)
MIN_KIB = 192


@contextmanager
def child(*args):
    process = subprocess.Popen([BENCH, *args], stdout=subprocess.PIPE, text=True)
    try:
        words = process.stdout.readline().split()
        if not words or words[0] != "READY":
            raise RuntimeError(f"{args[0]} did not start")
        yield words[1:]
    finally:
        process.kill()
        process.wait()
        process.stdout.close()


def tc(*args):
    subprocess.run(["sudo", "-n", "tc", *args], check=True)


@contextmanager
def tunnel(outbound, key, port):
    # Other traffic (including the protocol peer's connection to its sink)
    # goes to band 1. Only the selected TCP connection sees the delay.
    tc("qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio",
       "bands", "3", "priomap", *(["0"] * 16))
    try:
        tc("qdisc", "add", "dev", "lo", "parent", "1:3", "netem",
           "delay", "85ms", "limit", "10000")
        for direction in ("src_port", "dst_port"):
            tc("filter", "add", "dev", "lo", "parent", "1:", "protocol", "ip",
               "flower", "ip_proto", "tcp", direction, str(port), "classid", "1:3")
        with child("tunnel", "--tun", "ncb0", "--outbound", outbound,
                   "--window-kib", "64", "--workers", "1", f"--{key}", str(port)):
            yield
    finally:
        tc("qdisc", "del", "dev", "lo", "root")


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise RuntimeError("short transfer")
        data.extend(chunk)
    return data


def check_delay():
    # Complete the dial and handshake before timing the echo.
    with socket.create_connection(APP, timeout=10) as stream:
        stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        stream.sendall(b"Ex")
        if read_exact(stream, 1) != b"x":
            raise RuntimeError("echo setup failed")
        start = time.monotonic()
        stream.sendall(b"y")
        if read_exact(stream, 1) != b"y" or time.monotonic() - start < 0.95 * RTT:
            raise RuntimeError("outbound echo did not traverse the delayed path")


def sample_sender(port, upload, stop):
    # Only the sender on the delayed leg. Never print endpoints or raw ss output.
    field = "dport" if upload else "sport"
    peak = window = cwnd = retrans = 0
    while not stop.wait(0.1):
        info = subprocess.check_output(
            ["ss", "-Htin", "state", "established", field, "=", f":{port}"],
            text=True, timeout=3,
        )
        for line in info.splitlines():
            pattern = r"(bytes_sent|bytes_retrans|bytes_acked|snd_wnd|cwnd):(\d+)"
            counters = {k: int(v) for k, v in re.findall(pattern, line)}
            if "bytes_sent" in counters and "bytes_acked" in counters:
                # Approximate unique sent bytes still awaiting cumulative ACK.
                sent = counters["bytes_sent"] - counters.get("bytes_retrans", 0)
                peak = max(peak, sent - counters["bytes_acked"])
            window = max(window, counters.get("snd_wnd", 0))
            cwnd = max(cwnd, counters.get("cwnd", 0))
            retrans = max(retrans, counters.get("bytes_retrans", 0))
    return peak, window, cwnd, retrans


def backlog_drops():
    # Packets the loopback receive backlog dropped (second column, hex, per CPU).
    try:
        with open("/proc/net/softnet_stat") as stat:
            return sum(int(line.split()[1], 16) for line in stat if line.strip())
    except OSError:
        return 0


def transfer(upload, blocks):
    size = blocks * len(BLOCK)
    with socket.create_connection(APP, timeout=20) as stream:
        begin = time.monotonic()
        if upload:
            stream.sendall(b"U")
            for _ in range(blocks):
                stream.sendall(BLOCK)
            stream.shutdown(socket.SHUT_WR)
            # Count only bytes confirmed by the sink, including drain time.
            total = int.from_bytes(read_exact(stream, 8), "big")
            if total != size:
                raise RuntimeError("upload count mismatch")
        else:
            stream.sendall(b"D")
            for _ in range(blocks):
                read_exact(stream, len(BLOCK))
        elapsed = time.monotonic() - begin
    return size / elapsed


def measure(label, port, upload, blocks=128):
    stop = threading.Event()
    drops = backlog_drops()
    with ThreadPoolExecutor(1) as pool:
        sample = pool.submit(sample_sender, port, upload, stop)
        try:
            rate = transfer(upload, blocks)
        finally:
            stop.set()
        peak, window, cwnd, retrans = sample.result()
    drops = backlog_drops() - drops
    kib = rate * RTT / KIB
    direction = "upload" if upload else "download"
    samples = " | ".join(f"{n / KIB:.1f}" if n else "n/a" for n in (peak, window))
    # Diagnostics only (not gated): what the sender's TCP did in this run.
    extra = f"{cwnd} | {retrans / KIB:.1f} | {drops}"
    print(f"| {label} | {direction} | {rate * 8 / 1e6:.2f} | {kib:.1f} | {samples} | {extra} |", flush=True)
    return kib


def capped_sink(listener):
    with listener.accept()[0] as peer:
        peer.settimeout(20)
        if peer.recv(1) != b"U":
            raise RuntimeError("expected upload")
        total = 0
        while data := peer.recv(len(BLOCK)):
            total += len(data)
        peer.sendall(total.to_bytes(8, "big"))


def control():
    # Limit only the WAN receiver. Lock its buffer to prevent auto-growth.
    with socket.socket() as listener:
        listener.settimeout(15)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * KIB)
        listener.setsockopt(socket.IPPROTO_TCP, socket.TCP_WINDOW_CLAMP, 64 * KIB)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        with tunnel("redirect", "sink", port), ThreadPoolExecutor(1) as pool:
            done = pool.submit(capped_sink, listener)
            kib = measure("64 KiB peer", port, True, blocks=16)
            done.result()
            return kib


def main():
    print("### Single flow at 170 ms RTT (64 KiB local TCP windows)\n")
    print("| Path | Direction | Mbit/s | Delivered KiB/RTT | Peak unacked KiB | Peak peer window KiB | Peak cwnd (segments) | Retransmitted KiB | Backlog drops |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    failures = []
    if control() >= 96:
        failures.append("clamped control reached 96 KiB/RTT")
    with child("server") as words:
        ports = dict(word.split("=", 1) for word in words)
        for outbound, key in (("redirect", "sink"), ("vless-reality", "reality")):
            port = int(ports[key])
            with tunnel(outbound, key, port):
                check_delay()
                for upload in (True, False):
                    if measure(outbound, port, upload) <= MIN_KIB:
                        direction = "upload" if upload else "download"
                        failures.append(f"{outbound} {direction} <= {MIN_KIB} KiB/RTT")
    if failures:
        raise SystemExit(", ".join(failures))


if __name__ == "__main__":
    main()
