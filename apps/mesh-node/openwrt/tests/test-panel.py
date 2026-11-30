#!/usr/bin/env python3
"""A test panel for the real `anixops-mesh` program (docs/deploy/mesh-device.md).

It speaks only the device protocol, over HTTPS with a certificate the
workflow makes for the test, and records every request as one JSON line in
the log file so that container-test.sh can check what the program sent:

    {"method":"POST","path":"/api/v5/mesh/device/report","status":204,"body":{...}}

It accepts one enrolment credential and one device token, both fixed, so
that a test run has nothing to look up. With --networks FILE, the networks
in that file (a JSON list, read at every request) are what the
configuration answer carries, as long as the file exists; the test writes
it, to run a network on the device. The standard library is enough.
"""

import argparse
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CREDENTIAL = "mse_real-test"
DEVICE_TOKEN = "msd_real-test-token"
DEVICE_ID = 7
# A request for this network is refused, to see the program's exit code 10.
REFUSED_CIDR = "10.99.0.0/16"
MAX_BODY = 1 << 20

PREFIX = "/api/v5/mesh/device/"
LOG_LOCK = threading.Lock()


class Panel(BaseHTTPRequestHandler):
    # The program closes the connection after each request.
    protocol_version = "HTTP/1.1"
    log_file = ""
    networks_file = ""

    def log_message(self, *_):
        pass  # the request log below is the record

    def record(self, status, body):
        line = json.dumps(
            {"method": self.command, "path": self.path, "status": status, "body": body},
            separators=(",", ":"),
        )
        with LOG_LOCK, open(self.log_file, "a", encoding="utf-8") as log:
            log.write(line + "\n")

    def answer(self, status, body, sent=None):
        self.record(status, sent)
        payload = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if payload:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def refuse(self, status, code, sent=None):
        self.answer(status, {"error": {"code": code}}, sent)

    def read_json(self):
        """The request body as an object, or None when it is not one."""
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 <= length <= MAX_BODY:
                return None
            value = json.loads(self.rfile.read(length))
        except ValueError:
            return None
        return value if isinstance(value, dict) else None

    def authorized(self):
        return self.headers.get("Authorization") == f"Bearer {DEVICE_TOKEN}"

    def do_GET(self):
        route = self.path.split("?", 1)[0]
        if route != PREFIX + "config":
            return self.refuse(404, "not_found")
        if not self.authorized():
            return self.refuse(401, "unauthorized")
        if "features=" not in self.path:
            return self.refuse(400, "invalid_request")
        self.answer(200, {"data": {"networks": self.networks()}})

    def networks(self):
        """The networks the test put in the file; none when there is no file."""
        if not self.networks_file:
            return []
        try:
            with open(self.networks_file, encoding="utf-8") as handle:
                value = json.load(handle)
        except (OSError, ValueError):
            return []
        return value if isinstance(value, list) else []

    def do_POST(self):
        if not self.path.startswith(PREFIX) or "?" in self.path:
            return self.refuse(404, "not_found")
        route = self.path[len(PREFIX):]
        body = self.read_json()
        if route == "enroll":
            return self.enroll(body)
        if route not in ("report", "subnet-request"):
            return self.refuse(404, "not_found", body)
        if not self.authorized():
            return self.refuse(401, "unauthorized", body)
        if route == "report":
            valid = (
                body is not None
                and isinstance(body.get("instance_id"), str)
                and isinstance(body.get("networks"), list)
                and isinstance(body.get("features"), list)
            )
            if not valid:
                return self.refuse(400, "invalid_request", body)
            return self.answer(204, None, body)
        cidrs = None if body is None else body.get("cidrs")
        if not isinstance(cidrs, list) or not all(isinstance(c, str) for c in cidrs):
            return self.refuse(400, "invalid_request", body)
        if REFUSED_CIDR in cidrs:
            return self.refuse(400, "invalid_request", body)
        self.answer(202, None, body)

    def enroll(self, body):
        valid = (
            body is not None
            and isinstance(body.get("token"), str)
            and isinstance(body.get("device_key"), str)
            and isinstance(body.get("latencies"), dict)
            and isinstance(body.get("features"), list)
        )
        if not valid:
            return self.refuse(400, "invalid_request", body)
        if body["token"] != CREDENTIAL:
            return self.refuse(401, "invalid_token", body)
        self.answer(
            201,
            {
                "data": {
                    "device_id": DEVICE_ID,
                    "device_token": DEVICE_TOKEN,
                    "config": {"networks": []},
                }
            },
            body,
        )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--networks", default="")
    args = parser.parse_args()

    Panel.log_file = args.log
    Panel.networks_file = args.networks
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.cert, args.key)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Panel)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
