#!/usr/bin/env bash
set -euo pipefail

docker run --rm -v "$GITHUB_WORKSPACE/crates/mesh-native-core/tests:/vectors:ro" \
  -v "$GITHUB_WORKSPACE/crates/mesh-native-graph/tests/vectors:/cert-vectors:ro" \
  -v "$GITHUB_WORKSPACE/crates/mesh-native-node/tests/vectors:/node-vectors:ro" \
  debian:trixie-slim sh -ec '
    apt-get update -qq
    apt-get install -y --no-install-recommends openssl python3 python3-cryptography libsodium23
    python3 /vectors/verify_reference.py
    python3 /vectors/verify_symmetric_reference.py
    python3 -B /cert-vectors/reference.py --check
    python3 -B /cert-vectors/graph_reference.py --check
    PYTHONPATH=/cert-vectors python3 -B /node-vectors/session_reference.py --check
    python3 -B /node-vectors/access_reference.py --check
    python3 -B /node-vectors/frame_reference.py --check
    python3 -B /node-vectors/nat_reference.py --check
    PYTHONPATH=/cert-vectors python3 -B /node-vectors/spread_reference.py --check
    PYTHONPATH=/cert-vectors python3 -B /node-vectors/routing_reference.py --check'
