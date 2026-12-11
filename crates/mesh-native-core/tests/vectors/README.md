# Native mesh test vectors

The Rust tests read static fixtures without network access or external tools.
The fixture inputs are public test values.

## T4 handshake admission vectors

`v7_admission.hex` uses Python `hashlib.blake2s` in keyed mode with a 16-byte
digest and Python `cryptography` ChaCha20-Poly1305. The network ID, receiver
static public key, cookie secret and salt contain byte ranges 0–15, 32–63,
64–95 and 96–111. Two fragments use sender index `0x12345678`, total length
1530 and offsets 0 and 960. Byte `i` of their combined data is
`(17 * i + 3) mod 256`. The sources are `192.0.2.15:5353`,
`[2001:db8::9]:5353` and forwarded session `0x11223344` with source node
`0x55667788`. The fixture includes the MACs for both fragments and complete
cookie replies under all three bindings. V25 uses deterministic virtual
arrival times and synthetic endpoint records.

The V7 CI reference recomputes these fields with the OpenSSL BLAKE2SMAC
provider (16-byte output) and libsodium IETF ChaCha20-Poly1305.
The V7/V25 reassembly contract admits two unsigned first fragments on iOS.
The second fills the unverified quota. Both slots accept their unsigned tails,
while subsequent first fragments need a cookie. A slot opened with a valid
MAC2 requires a valid MAC2 on each tail.

`v22-replay.txt` records timestamps in milliseconds for one peer at wall time
104000 ms. The two decision columns were generated independently. Python
retained the four largest accepted timestamps and updated the eviction floor.
ECMAScript kept the full history, deriving the bound from the fifth-largest
accepted value before each candidate. Both applied the absolute and lateness
windows in §3.7. The Rust contract test consumes both columns in CI.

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

### T1 fixtures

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

## T6 data-plane vectors

`generate_data_vectors.py` writes `v9_datagrams.hex` and `v10_replay.tsv`
from the protocol layouts and public test inputs above. The generator uses
Python's `cryptography` AEAD and is independent of the Rust crate. The Rust
tests consume the checked-in fixture bytes without running the generator.
The Linux CI reference check reconstructs the packets with libsodium and checks
the replay dispositions against a set of authenticated counters.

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
