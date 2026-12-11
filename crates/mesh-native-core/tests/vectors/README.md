# T1 primitive vectors

The Rust tests read static fixtures without network access or external tools.
The fixture inputs are public test values.

| Fixture | Provenance |
| --- | --- |
| `v4.hex` | Python `hashlib.blake2s` and `hmac.digest` generated the hash, HMAC and two-output Noise HKDF answers. Python `cryptography` 43.0.0 with OpenSSL generated the X25519 public keys and shared secrets from four consecutive 32-byte ranges starting at 0, 32, 64 and 96. The HKDF inputs are the v1 protocol name hash as chaining key and either the `es` result or an empty input. |
| `v9.hex` | Python `cryptography` 43.0.0 with OpenSSL generated the AEAD ciphertext and appended tag. The key contains the bytes 0 through 31, the counter is `0x0102030405060708` and the receiver index is `0x11223344`. The plaintext `0202007001` is an unpadded §5.4 SessionClose with reason 1 (normal closure). The nonce and AAD use the little-endian layout in §4.2. |
| `protocol.hex`, `v9_max.hex` | Python `hashlib`, `hmac` and `cryptography` generated the V4 final DH mixing step, V6 prologue hash and authentication tag, V7 cookie reply and V9 keepalive and maximum packet. V4 uses the three preceding DH results and the ML-KEM round-trip fixture. Its final AEAD operation uses a fixed transcript digest. V9 uses a 1280-byte inner IPv6 packet on a direct path with MTU 1363. |
| `probes.hex` | Python HMAC with `hashlib.blake2s` and `cryptography` produced V12 Ping/Pong and V21 request/response key and AEAD answers. Each case fixes its RFC 5869 info, nonce, AAD and plaintext. The DH inputs are the V4 static/static or ephemeral/static outputs and the network ID contains bytes 0 through 15. |
| `ml_kem_keygen_*.hex` | [NIST ACVP ML-KEM keyGen/FIPS203, group 2, case 26](https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json), Git blob `e44d0d0d661b45e4feff80cea83dbd55ddc926b1`. |
| `ml_kem_encap_*.hex` | [NIST ACVP ML-KEM encapDecap/FIPS203, group 2, case 26](https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json), Git blob `95d3aef93c4e183152e93992610190d00e05efdf`. |
| `ml_kem_roundtrip_*.hex` | [OpenSSL 3.5](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) 3.5.10 generated a key pair from the ACVP keygen `d` and `z`, then encapsulated using the ACVP encapsulation `m`. The implicit-rejection case toggles bit 0 of the first ciphertext byte and records the secret OpenSSL returns. |

`verify_reference.py` checks the two NIST ACVP cases against OpenSSL 3.5 and
independently computes the implicit-rejection secret with Python SHAKE256
using the FIPS 203 algorithm 18 formula `J(z ∥ c)`.

The Linux Rust build job also runs `verify_symmetric_reference.py` to reproduce
the hash and HKDF answers with OpenSSL and the DH and AEAD answers with libsodium.

## T3 fragment vectors

`v8-fragments.hex` and `v8-fragments-python.hex` record the case, fragment index,
packet length and 16-byte header. ECMAScript `DataView` and Python `struct`
generated the two fixtures independently. The Rust contract test cross-checks
them in CI. For message lengths 1562, 2072, 2072, 1920 and 2072, use respective
fragment payload capacities of 1152, 960, 691, 1152 and 2072. For each index `i`
below `ceil(total / capacity)`, write the little-endian `BBBBIIHH` header
using type (2 for the response and 1 otherwise),
`i`, fragment count, zero, sender index `0x11223344`, receiver index (zero or
`0x55667788` for the response), `total` and `i * capacity`. Record the packet
length as `48 + min(capacity, total - i * capacity)`. The Rust tests use
payload bytes 0 through 255 on repeat. The fixed tags exercise the envelope
API. V7 covers the MAC algorithms.
