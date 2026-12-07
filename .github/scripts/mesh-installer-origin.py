#!/usr/bin/env python3
"""An https origin for the installer tests (private CA, certificate for
"localhost"), serving the files of one directory.

- GET /<name>: the file DIR/<name>.
- GET /redirect-http/<name>: 302 to the same file on a plain-http port of
  this server, which the installers must refuse (they only accept a
  download that ends at an https address).

The https port is written to DIR/../origin.port once the server listens;
the plain-http port to DIR/../origin.http-port.

    mesh-installer-origin.py --cert LEAF.pem --key LEAF.key --dir DIR
"""

import argparse
import functools
import http.server
import os
import ssl
import sys
import threading


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--dir", required=True)
    args = parser.parse_args()
    directory = os.path.abspath(args.dir)
    parent = os.path.dirname(directory)

    plain = http.server.ThreadingHTTPServer(
        ("127.0.0.1", 0), functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory))
    plain_port = plain.server_address[1]

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=directory, **kw)

        def log_message(self, fmt, *a):  # noqa: N802 - stdlib name
            sys.stderr.write("origin: " + (fmt % a) + "\n")

        def do_GET(self):  # noqa: N802 - stdlib name
            prefix = "/redirect-http/"
            if self.path.startswith(prefix):
                self.send_response(302)
                self.send_header("Location", "http://localhost:%d/%s" % (plain_port, self.path[len(prefix):]))
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            super().do_GET()

    secure = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    secure.socket = context.wrap_socket(secure.socket, server_side=True)
    threading.Thread(target=plain.serve_forever, daemon=True).start()
    with open(os.path.join(parent, "origin.http-port"), "w", encoding="ascii") as handle:
        handle.write(str(plain_port))
    with open(os.path.join(parent, "origin.port"), "w", encoding="ascii") as handle:
        handle.write(str(secure.server_address[1]))
    secure.serve_forever()


if __name__ == "__main__":
    main()
