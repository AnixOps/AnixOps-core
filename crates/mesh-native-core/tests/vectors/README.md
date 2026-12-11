# Native mesh reference vectors

The Rust tests read static fixtures without network access or external tools.
The fixture inputs are public test values.

## V15 session and timer fixtures

The expected values come from §3.10 and the maintainer's T7(a) and T7(b)
rulings dated 2026-12-11. The session traces were derived by following
the slots separately at the initiator and responder. For the timer traces,
the four base waits are 5,000, 10,000, 20,000 and 40,000 milliseconds. Each
wait is scaled by `(100 + jitter_percent) / 100`, then added to the preceding
send time. The resulting sequences after the first send are 4,000, 12,000,
28,000 and 60,000 ms at −20%, and 6,000, 18,000, 42,000 and 90,000 ms at
+20%. The send at 90,000 ms is suppressed. An authenticated response at that
same instant precedes the window expiration. Count thresholds are exactly
`2^60` and `2^64 - 2^13 - 1`. Packet-bearing rekey rows still allow traffic on
the old session. Age-based rejection retires the session and clears its keys.

- `v15-sessions.txt` gives the case, time in milliseconds, side (`I` or `R`),
  group, operation, session ID, carrier, expected slot, confirmation output,
  and additional slot assertions. Each case begins with fresh peers. Only the
  initiator supplies a group to identify its logical attempt or race.
  Responder rows use `-`. In `late-stage`, the second carrier's message 1
  arrives after the first session is confirmed. The responder promotes the
  newly staged session when it confirms and moves the old current to previous.
  Under the §3.10 convergence rule, the initiator promotes B on its first
  authenticated non-keepalive data on B. At B's former standby deadline both
  peers still use B. In `race-split`, data on responder standby A leaves B current.
  `stage` represents the responder creating `next` and sending message 2. `response` delivers a valid message 2
  at the initiator. `confirm` delivers an authenticated confirmation packet at
  the responder. `receive` accepts a later authenticated packet by session ID.
  `poll` advances timers and inspects the named session. `removed` requires the
  named session to be absent. The last column contains comma-separated
  `id:slot` assertions, or `-` when there is no additional assertion.
- `v15-timers.txt` gives the case, injected jitter percentage, time in
  milliseconds, input and expected action. `start` starts a new attempt;
  `tick` services due timers, `traffic` requests a traffic-triggered attempt,
  and `response` supplies a valid message 2. `send` emits a message 1,
  `fail` ends the attempt and starts cooldown, `complete` ends the attempt
  successfully, and `idle` emits nothing. For a case with multiple events
  at the same instant, the rows specify event order.
- `v15-thresholds.txt` treats each age, count or delay as an independent case.
  `live` permits traffic without triggering rekey, `rekey` permits traffic
  and starts rekey, and `reject` rejects the packet. `keepalive` expects one
  empty data packet after an authenticated nonempty packet and no intervening
  outgoing traffic.

## Byte fixtures

| Fixture | Provenance |
| --- | --- |
| `v4.hex` | Python `hashlib.blake2s` and `hmac.digest` generated the hash, HMAC and two-output Noise HKDF answers. Python `cryptography` 43.0.0 with OpenSSL generated the X25519 public keys and shared secrets from four consecutive 32-byte ranges starting at 0, 32, 64 and 96. The HKDF inputs are the v1 protocol name hash as chaining key and either the `es` result or an empty input. |
| `v4_handshake.hex` | The Python reference implements the full §3.3–§3.4 transcript using `hashlib` and `hmac` for Noise hashing and HKDF and `cryptography` for X25519 and ChaCha20-Poly1305. It uses the four X25519 inputs from `v4.hex`, the ML-KEM public key and round-trip fixtures below, and two synthetic 204-byte certificate fields. It records both complete Noise messages, every chaining key, the final handshake hash, and the two Split keys. The negative message 2 substitutes `DH(s_R, e_I)` at `se` and fails payload authentication. |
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
the primitive hash and HKDF answers with OpenSSL and the DH and AEAD answers
with libsodium. It then runs the Python V4 handshake cross-check, which
recomputes all four DH values from the responder's keys and checks rejection
of the incorrect `se` ciphertext. The reference generator's `--write`
option regenerates `v4_handshake.hex` for intentional fixture changes.
