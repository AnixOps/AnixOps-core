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


def ss_sockets(field, port):
    # One dict per matching socket: Recv-Q plus the TCP_INFO counters. Never
    # keep endpoints or raw ss output.
    out = subprocess.check_output(
        ["ss", "-Htin", "state", "established", field, "=", f":{port}"],
        text=True, timeout=3,
    )
    sockets = []
    for line in out.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            queues = re.match(r"\s*(?:[A-Za-z-]+\s+)?(\d+)\s+(\d+)\s", line)
            sockets.append({"recvq": int(queues.group(1)) if queues else 0})
        elif sockets:
            sockets[-1].update(parse_info(line))
            # PROBE: receiver-side fields, no endpoints on this line.
            sockets[-1]["raw"] = " ".join(w for w in line.split() if w.split(":")[0] in (
                "skmem", "ts", "wscale", "rtt", "rcv_rtt", "rcv_space", "rcv_ssthresh",
                "rcv_wnd", "minrtt", "ato", "mss", "rcvmss", "advmss", "segs_in", "data_segs_in"))
    return sockets


def parse_info(line):
    pattern = (r"\b(bytes_sent|bytes_retrans|bytes_acked|snd_wnd|snd_cwnd|cwnd|"
               r"rcv_space|busy|rwnd_limited|sndbuf_limited):(\d+)")
    info = {k: int(v) for k, v in re.findall(pattern, line)}
    # rwnd_limited:5000ms(27.8%) -> percent of busy time, as ss reports it.
    for key in ("rwnd_limited", "sndbuf_limited"):
        found = re.search(rf"\b{key}:\d+ms\(([\d.]+)%\)", line)
        if found:
            info[key + "_pct"] = float(found.group(1))
    rtt = re.search(r"\brcv_rtt:([\d.]+)", line)
    if rtt:
        info["rcv_rtt"] = float(rtt.group(1))
    return info


def sample_sender(port, upload, stop):
    # Sender: the socket on the delayed leg. Receiver: the other end of the
    # same connection (the opposite port field). Never print endpoints.
    field, peer_field = ("dport", "sport") if upload else ("sport", "dport")
    peak = window = cwnd = retrans = 0
    series, final = [], {}
    begin = time.monotonic()
    while not stop.wait(0.1):
        now = time.monotonic() - begin
        row = {"t": now}
        for sock in ss_sockets(field, port):
            if "bytes_sent" in sock and "bytes_acked" in sock:
                # Approximate unique sent bytes still awaiting cumulative ACK.
                sent = sock["bytes_sent"] - sock.get("bytes_retrans", 0)
                unacked = sent - sock["bytes_acked"]
                peak = max(peak, unacked)
                row.update(acked=sock["bytes_acked"], unacked=unacked)
            window = max(window, sock.get("snd_wnd", 0))
            cwnd = max(cwnd, sock.get("cwnd", 0))
            retrans = max(retrans, sock.get("bytes_retrans", 0))
            row.update(snd_wnd=sock.get("snd_wnd"), cwnd=sock.get("snd_cwnd"))
            final.update({k: v for k, v in sock.items() if k != "recvq"})
        for sock in ss_sockets(peer_field, port):
            row.update(recvq=sock["recvq"], rcv_space=sock.get("rcv_space"))
            row["peer"] = sock.get("raw")
        if "acked" in row:
            series.append(row)
    return peak, window, cwnd, retrans, series, final


def pct(value):
    return "n/a" if value is None else f"{value:.1f}"


def limits(final, series):
    # busy is milliseconds; express it against the time the socket was seen.
    span = series[-1]["t"] * 1000 if series else 0
    busy = final.get("busy")
    return (final.get("rwnd_limited_pct"), final.get("sndbuf_limited_pct"),
            busy * 100 / span if busy is not None and span else None)


def classify(rwnd, sndbuf):
    rwnd, sndbuf = rwnd or 0, sndbuf or 0
    if max(rwnd, sndbuf) < 50:
        return "application"
    return "receiver-window" if rwnd >= sndbuf else "send-buffer"


def print_series(label, direction, series, final, limit=200):
    step = -(-len(series) // limit)
    print(f"\n#### {label} {direction} time series (limited by "
          f"{classify(*limits(final, series)[:2])}; rcv_rtt {final.get('rcv_rtt', 'n/a')} ms)\n")
    print("```")
    print("t_s bytes_acked unacked snd_wnd cwnd recv_q rcv_space")
    for row in series[::step]:
        print(" ".join(str(row.get(k, "n/a")) if k != "t" else f"{row[k]:.1f}"
                       for k in ("t", "acked", "unacked", "snd_wnd", "cwnd", "recvq", "rcv_space")))
    print("```", flush=True)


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
        peak, window, cwnd, retrans, series, final = sample.result()
    drops = backlog_drops() - drops
    kib = rate * RTT / KIB
    direction = "upload" if upload else "download"
    samples = " | ".join(f"{n / KIB:.1f}" if n else "n/a" for n in (peak, window))
    # Diagnostics only (not gated): what the sender's TCP did in this run.
    extra = f"{cwnd} | {retrans / KIB:.1f} | {drops}"
    rwnd, sndbuf, busy = limits(final, series)
    limited = f"{pct(rwnd)} | {pct(sndbuf)} | {pct(busy)}"
    print(f"| {label} | {direction} | {rate * 8 / 1e6:.2f} | {kib:.1f} | {samples} | {extra} | {limited} |", flush=True)
    return kib, (label, direction, series, final)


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
            kib, _ = measure("64 KiB peer", port, True, blocks=16)
            done.result()
            return kib


def probe():
    print("PROBE", subprocess.check_output(["uname", "-r"], text=True).strip())
    for key in ("tcp_rmem", "tcp_wmem", "tcp_moderate_rcvbuf", "tcp_adv_win_scale",
                "tcp_no_metrics_save", "tcp_timestamps", "tcp_window_scaling"):
        with open(f"/proc/sys/net/ipv4/{key}") as f:
            print("PROBE", key, f.read().strip())
    with child("server") as words:
        ports = dict(word.split("=", 1) for word in words)
        for outbound, key in (("redirect", "sink"), ("vless-reality", "reality")):
            port = int(ports[key])
            with tunnel(outbound, key, port):
                check_delay()
                runs = []
                for i in range(10):
                    kib, detail = measure(outbound, port, True)
                    runs.append((kib, detail))
                runs.sort(key=lambda r: r[0])
                print("PROBE", outbound, "upload KiB/RTT:", [round(r[0], 1) for r in runs])
                for kib, (label, direction, series, final) in (runs[0], runs[-1]):
                    print(f"\n#### PROBE {label} {kib:.1f} receiver series\n```")
                    for row in series:
                        print(f"{row['t']:.1f} acked={row.get('acked')} unacked={row.get('unacked')} "
                              f"snd_wnd={row.get('snd_wnd')} | {row.get('peer')}")
                    print("```", flush=True)


def main():
    print("### Single flow at 170 ms RTT (64 KiB local TCP windows)\n")
    print("| Path | Direction | Mbit/s | Delivered KiB/RTT | Peak unacked KiB | Peak peer window KiB | Peak cwnd (segments) | Retransmitted KiB | Backlog drops | rwnd_limited % | sndbuf_limited % | busy % |")
    print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    failures, details = [], []
    if control() >= 96:
        failures.append("clamped control reached 96 KiB/RTT")
    with child("server") as words:
        ports = dict(word.split("=", 1) for word in words)
        for outbound, key in (("redirect", "sink"), ("vless-reality", "reality")):
            port = int(ports[key])
            with tunnel(outbound, key, port):
                check_delay()
                for upload in (True, False):
                    kib, detail = measure(outbound, port, upload)
                    if kib <= MIN_KIB:
                        direction = "upload" if upload else "download"
                        failures.append(f"{outbound} {direction} <= {MIN_KIB} KiB/RTT")
                        details.append(detail)
    for detail in details:
        print_series(*detail)
    if failures:
        raise SystemExit(", ".join(failures))


if __name__ == "__main__":
    probe()
