#!/usr/bin/env bash
# Run before platform setup, on the runner that will test this checkout.
set -euo pipefail
test -f README.md
test -f AGENT.md
test -f LICENSE
find . -maxdepth 3 -type f | sort | sed -n '1,160p'
