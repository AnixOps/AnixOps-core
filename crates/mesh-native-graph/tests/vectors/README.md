# Mesh Native V1, V2 and network graph vectors

These fixtures follow [Mesh Native §§2.2–2.4 and §17](../../../../docs/protocols/mesh-native.md#22-证书格式确定性编码). The Python reference uses the standard library and derives every test key from public fictional labels.

- `v1.tsv` contains the case name, `accept` or `reject`, certificate bytes, and the `cert_hash`, `core_hash`, and `auth_hash` values. A dash marks each digest field of a rejected certificate.
- `v2.tsv` contains the case name, `accept` or `reject`, CA public keys as comma-separated `id=hex` entries, and certificate bytes. Every certificate in this file passes structural decoding. The first row supplies both CA public keys used by accepted V1 fixtures.

Byte fields use lowercase hexadecimal. Lines starting with `#` record the column names. The V1 fixtures include the 204-byte structural minimum, which is rejected because its empty source list cannot cover a virtual address. The shortest accepted fixture is 222 bytes. The typical and maximum fixtures are 236 and 746 bytes.

The `typical`, `typical_renewed`, `typical_rotated`, `signing_key_rotated`, `static_key_rotated`, and `typical_authorization_changed` cases encode the same node. At Unix time `1700001800`, all six are inside their certificate validity intervals. The renewal changes the CA key ID, generation, and validity. `typical_rotated` changes both public keys. `signing_key_rotated` keeps the static key, and `static_key_rotated` keeps the signing key. All three rotations update the generation and validity. The authorization change replaces one group and increases the generation.

For §2.7, the first 16 bytes of BLAKE2s-256 over the `typical` static public key are `2589dc40aa1e63d993806c7dccf5d533`.

The V1 member-key cases include an order-eight point, a canonical `y` with no curve point, and a sign bit of one for `x = 0`. The V2 rows `cofactor_only_equation` and `mixed_order_commitment` use commitments with torsion components of order four and two respectively. Both satisfy the cofactored equation and fail the strict equation. The small-order CA, mixed-order CA, small-order commitment, and `S > L` cases satisfy the strict equation and isolate the relevant point or scalar admission check. A separate row covers `S = L`.

GitHub Actions runs `python3 -B crates/mesh-native-graph/tests/vectors/reference.py --check` to compare the fixture bytes to the Python reference and check the rejection and equation outcomes. To author updated fixtures, use the reference script with `--write`.

## Network graph vectors

`graph.tsv` follows [Mesh Native §§11.2–11.4](../../../../docs/protocols/mesh-native.md#112-网络图格式确定性编码). `graph_reference.py` encodes manifests and pages from the specification, reusing the certificate reference for member hashes. `K` rows carry trust anchors, `P` rows name page bytes, and `S` rows are ordered steps: steps sharing a case name share one persisted trust state. `expect` is `accept` or the name of the `GraphError` variant.

The choices the specification leaves open, as encoded here: the CA page header count equals the inner one-byte count; `ca_key_hash` is undomained BLAKE2s-256 of the public key; endpoint ports are little endian; without an offline root, a CA key's recorded expiry bounds later graphs it signs, so an expired key cannot extend itself.

Run `python3 -B graph_reference.py --check` to compare the fixtures, or `--write` to author them.
