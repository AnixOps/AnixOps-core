# Native mesh reference vectors

The Rust tests read static fixtures without network access or external tools.
The fixture inputs are public test values.

| Fixture | Provenance |
| --- | --- |
| `v4.hex` | Python `hashlib.blake2s` and `hmac.digest` generated the hash, HMAC and two-output Noise HKDF answers. Python `cryptography` 43.0.0 with OpenSSL generated the X25519 public keys and shared secrets from four consecutive 32-byte ranges starting at 0, 32, 64 and 96. The HKDF inputs are the v1 protocol name hash as chaining key and either the `es` result or an empty input. |
| `v4_handshake.hex` | The Python reference implements the full §3.3–§3.4 transcript using `hashlib` and `hmac` for Noise hashing and HKDF and `cryptography` for X25519 and ChaCha20-Poly1305. It uses the four X25519 inputs from `v4.hex`, the ML-KEM public key and round-trip fixtures below, and two synthetic 204-byte certificate fields. It records both complete Noise messages, every chaining key, the final handshake hash, and the two Split keys. The negative message 2 substitutes `DH(s_R, e_I)` at `se` and fails payload authentication. |
| `v9.hex` | Python `cryptography` 43.0.0 with OpenSSL generated the AEAD ciphertext and appended tag. The key contains the bytes 0 through 31, the counter is `0x0102030405060708` and the receiver index is `0x11223344`. The plaintext `0202007001` is an unpadded §5.4 SessionClose with reason 1 (normal closure). The nonce and AAD use the little-endian layout in §4.2. |
| `protocol.hex`, `v9_max.hex` | Python `hashlib`, `hmac` and `cryptography` generated the V4 final DH mixing step, V6 prologue hash and authentication tag, V7 cookie reply and V9 keepalive and maximum packet. V4 uses the three preceding DH results and the ML-KEM round-trip fixture. Its final AEAD operation uses a fixed transcript digest. V9 uses a 1280-byte inner IPv6 packet on a direct path with MTU 1363. |
| `v9_datagrams.hex` | Python `cryptography` generated the complete §4.2–§4.3 datagrams with the key bytes 0 through 31, receiver index `0x11223344`, and counters 0 through 4. The short and padded examples carry §5.4 SessionClose with reason 1. The negative padding example has a valid AEAD tag and a nonzero last padding byte. The maximum example uses the §4.6 direct IPv6 UDP budget at path MTU `P = 1500`. The carrier can deliver `M = 1452` bytes and the 1417-byte inner packet plus 35 bytes of session overhead fills it exactly. `mtu` is `M` as a little-endian u16. `path_mtu` and `ip_version` document how it was derived. |
| `v10_replay.tsv` | Python `cryptography` sealed §4.2 keepalives with key bytes 32 through 63 and index `0x11223344`. Each row records a decimal counter, a §3.10 or §4.4 disposition, and the full datagram in hex. Feed rows in order to one receiving session. The `bad_tag` case flips the final tag bit. The following counter 3 must still be accepted in the old window. The cases at and above `REJECT_AFTER_MESSAGES` have valid tags and isolate the counter limit. |
| `probes.hex` | Python HMAC with `hashlib.blake2s` and `cryptography` produced V12 Ping/Pong and V21 request/response key and AEAD answers. Each case fixes its RFC 5869 info, nonce, AAD and plaintext. The DH inputs are the V4 static/static or ephemeral/static outputs and the network ID contains bytes 0 through 15. |
| `ml_kem_keygen_*.hex` | [NIST ACVP ML-KEM keyGen/FIPS203, group 2, case 26](https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json), Git blob `e44d0d0d661b45e4feff80cea83dbd55ddc926b1`. |
| `ml_kem_encap_*.hex` | [NIST ACVP ML-KEM encapDecap/FIPS203, group 2, case 26](https://github.com/usnistgov/ACVP-Server/blob/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json), Git blob `95d3aef93c4e183152e93992610190d00e05efdf`. |
| `ml_kem_roundtrip_*.hex` | [OpenSSL 3.5](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) 3.5.10 generated a key pair from the ACVP keygen `d` and `z`, then encapsulated using the ACVP encapsulation `m`. The implicit-rejection case toggles bit 0 of the first ciphertext byte and records the secret OpenSSL returns. |

`verify_reference.py` checks the two NIST ACVP cases against OpenSSL 3.5 and
independently computes the implicit-rejection secret with Python SHAKE256
using the FIPS 203 algorithm 18 formula `J(z ∥ c)`.

The Linux Rust build job also runs `verify_symmetric_reference.py` to reproduce
the primitive hash and HKDF answers with OpenSSL and the DH and AEAD answers
with libsodium. It then runs the Python V4 handshake cross-check, which
recomputes all four DH values from the responder's keys and checks rejection
of the incorrect `se` ciphertext. The reference generator's `--write`
option regenerates `v4_handshake.hex` for intentional fixture changes.

`generate_data_vectors.py` writes `v9_datagrams.hex` and `v10_replay.tsv`
from the protocol layouts and public test inputs above. The generator uses
Python's `cryptography` AEAD and is independent of the Rust crate. The Rust
tests consume the checked-in fixture bytes without running the generator.
The Linux CI reference check reconstructs the packets with libsodium and checks
the replay dispositions against a set of authenticated counters.
