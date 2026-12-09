#!/usr/bin/env python3
"""A stand-in for Control's device API, for the device service smoke test.

Serves HTTPS on 127.0.0.1 (certificate for "localhost") and answers the
device without the Agent (docs/deploy/mesh-device.md) the way the panel
does, with no networks:

- POST /api/v5/mesh/device/enroll: 201 for the credential mse_ci-smoke.
- GET /api/v5/mesh/device/config: 200 {"data":{"networks":[]}}.

While the file DIR/networks.json exists (a JSON list), its networks are
answered instead of none, by enrolment and by every configuration read; the
privilege test (mesh-device-privdrop-linux.sh) writes it.
- POST /api/v5/mesh/device/report: 204.

Config and report need the device token; while the file DIR/revoke exists
both answer 401, as for a revoked device. Each request is counted in
DIR/<kind>.count. The port is written to DIR/port once the server listens.
With --relay-source, only TLS connections from that loopback source may
reach the request handlers.

With --r29, successful config reads and reassignment requests go to
DIR/r29-events.jsonl, and DIR/report.json holds the latest authenticated
report. DIR/reassign.json supplies the fixture's region, old address and
replacement CIDR. Only a delivered access network advertises the opt-in.

    mesh-device-mock-control.py --cert LEAF.pem --key LEAF.key --dir DIR
"""

import argparse
import http.server
import ipaddress
import json
import os
import ssl
import sys
import threading
import time

CREDENTIAL = "mse_ci-smoke"
TOKEN = "msd_ci-smoke-token"
DEVICE_ID = 5
R29_ROUTE = "/api/v5/mesh/device/address-reassignment"
R29_HEADER = "AnixOps-Mesh-Address-Reassignment"
R29_LOCK = threading.RLock()


def count(directory, kind):
    path = os.path.join(directory, kind + ".count")
    try:
        with open(path, encoding="ascii") as handle:
            value = int(handle.read().strip() or "0")
    except FileNotFoundError:
        value = 0
    with open(path, "w", encoding="ascii") as handle:
        handle.write(str(value + 1))


def networks(directory):
    try:
        with open(os.path.join(directory, "networks.json"), encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return []


def r29_event(directory, **values):
    with R29_LOCK, open(os.path.join(directory, "r29-events.jsonl"), "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"time": time.monotonic(), **values}) + "\n")


def r29_write(directory, name, value):
    path = os.path.join(directory, name)
    temporary = path + ".tmp"
    with R29_LOCK:
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(value, handle)
        os.replace(temporary, path)


def r29_reassign(directory, request):
    if (not isinstance(request, dict) or set(request) != {"region", "address"}
            or not isinstance(request["region"], str)):
        return 400
    address = request["address"]
    try:
        if not isinstance(address, str) or str(ipaddress.IPv4Address(address)) != address:
            return 400
    except ipaddress.AddressValueError:
        return 400
    with R29_LOCK:
        current = networks(directory)
        network = next((item for item in current if item["id"] == request["region"]), None)
        if network is None or network.get("role") != "access":
            return 409
        try:
            with open(os.path.join(directory, "reassign.json"), encoding="utf-8") as handle:
                replacement = json.load(handle)
        except FileNotFoundError:
            return 409
        if request["region"] != replacement["region"]:
            return 409
        if network["address"].split("/", 1)[0] != address:
            return 204  # The requesting device no longer holds that address.
        if address != replacement["address"]:
            return 409
        network["address"] = replacement["replacement"]
        r29_write(directory, "networks.json", current)
        return 204


def handler(directory, r29=False, device_token=TOKEN):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # noqa: N802 - stdlib name
            sys.stderr.write("mock-control: " + (fmt % args) + "\n")

        def answer(self, status, body=None, headers=()):
            data = b"" if body is None else json.dumps(body).encode()
            self.send_response(status)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)

        def body(self):
            length = int(self.headers.get("Content-Length") or "0")
            return json.loads(self.rfile.read(length) or b"null")

        def authorized(self):
            if os.path.exists(os.path.join(directory, "revoke")):
                return False
            return self.headers.get("Authorization") == "Bearer " + device_token

        def do_POST(self):  # noqa: N802 - stdlib name
            if self.path == "/api/v5/mesh/device/enroll":
                count(directory, "enroll")
                request = self.body()
                if request.get("token") != CREDENTIAL or not request.get("device_key"):
                    self.answer(401, {"error": {"code": "unauthorized"}})
                    return
                self.answer(
                    201,
                    {
                        "data": {
                            "device_id": DEVICE_ID,
                            "device_token": device_token,
                            "config": {"networks": networks(directory)},
                        }
                    },
                )
            elif self.path == "/api/v5/mesh/device/report":
                count(directory, "report")
                report = self.body()
                if not self.authorized():
                    self.answer(401, {"error": {"code": "unauthorized"}})
                    return
                if r29:
                    r29_write(directory, "report.json", report)
                self.answer(204)
            elif r29 and self.path == R29_ROUTE:
                count(directory, "reassignment")
                request = self.body()
                status = r29_reassign(directory, request) if self.authorized() else 401
                r29_event(directory, method="POST", status=status, request=request if status == 204 else None)
                error = {400: "invalid_request", 401: "unauthorized", 409: "mesh_conflict"}.get(status)
                self.answer(status, None if error is None else {"error": {"code": error}})
            else:
                self.answer(404, {"error": {"code": "not_found"}})

        def do_GET(self):  # noqa: N802 - stdlib name
            if self.path.split("?", 1)[0] == "/api/v5/mesh/device/config":
                count(directory, "config")
                if not self.authorized():
                    self.answer(401, {"error": {"code": "unauthorized"}})
                    return
                current = networks(directory)
                headers = ()
                if r29:
                    access = any(network.get("role") == "access" for network in current)
                    supported = access and os.path.exists(os.path.join(directory, "reassign.json"))
                    if supported:
                        headers = ((R29_HEADER, "1"),)
                    r29_event(directory, method="GET", status=200, supported=supported,
                              addresses=[network.get("address") for network in current])
                self.answer(200, {"data": {"networks": current}}, headers)
            else:
                self.answer(404, {"error": {"code": "not_found"}})

    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--dir", required=True)
    parser.add_argument("--relay-source")
    parser.add_argument("--r29", action="store_true")
    parser.add_argument("--device-token", default=TOKEN)
    args = parser.parse_args()

    class ControlServer(http.server.ThreadingHTTPServer):
        def verify_request(self, request, client_address):
            return args.relay_source is None or client_address[0] == args.relay_source

    os.makedirs(args.dir, exist_ok=True)
    server = ControlServer(("127.0.0.1", 0), handler(args.dir, args.r29, args.device_token))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    # Readers poll for the file: it appears whole or not at all.
    port_file = os.path.join(args.dir, "port")
    with open(port_file + ".tmp", "w", encoding="ascii") as handle:
        handle.write(str(server.server_address[1]))
    os.replace(port_file + ".tmp", port_file)
    server.serve_forever()


if __name__ == "__main__":
    main()
