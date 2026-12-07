#!/usr/bin/env python3
"""A local https origin for the node installer test.

Serves the files of DIR over https on 127.0.0.1 (certificate for
"localhost", from mesh-device-certs.sh) and writes the port to --port-file
once it listens.

    mesh-node-installer-origin.py --cert LEAF.pem --key LEAF.key --dir DIR --port-file FILE
"""

import argparse
import functools
import http.server
import ssl
import sys


def step(message):
    print(f"origin: {message}", file=sys.stderr, flush=True)


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--dir", required=True)
    parser.add_argument("--port-file", required=True)
    args = parser.parse_args()
    step("args parsed")
    handler = functools.partial(Quiet, directory=args.dir)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    step(f"bound port {server.server_address[1]}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    step("certificate loaded")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    with open(args.port_file, "w", encoding="ascii") as handle:
        handle.write(str(server.server_address[1]))
    step("port file written")
    server.serve_forever()


if __name__ == "__main__":
    main()
