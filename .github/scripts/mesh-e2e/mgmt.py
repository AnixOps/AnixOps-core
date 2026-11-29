#!/usr/bin/env python3
"""Calls the anixcore management API on this namespace's loopback.

Usage: mgmt.py METHOD PATH TOKEN PORT [BODY_FILE]

Prints {"status": int, "body": parsed JSON or text}. Standard library only.
"""

import json
import sys
import urllib.error
import urllib.request


def main():
    if len(sys.argv) not in (5, 6):
        print(__doc__, file=sys.stderr)
        return 2
    method, path, token, port = sys.argv[1:5]
    data = None
    if len(sys.argv) == 6:
        with open(sys.argv[5], "rb") as handle:
            data = handle.read()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data, method=method,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    except OSError as error:
        print(json.dumps({"status": 0, "body": str(error)}))
        return 1
    try:
        body = json.loads(raw)
    except ValueError:
        body = raw.decode("utf-8", "replace")
    print(json.dumps({"status": status, "body": body}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
