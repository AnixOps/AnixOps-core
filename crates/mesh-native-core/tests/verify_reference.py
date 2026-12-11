"""Cross-check the checked-in ML-KEM-768 fixtures using OpenSSL 3.5."""

from hashlib import shake_256
from pathlib import Path
from subprocess import PIPE, run
from tempfile import TemporaryDirectory

VECTORS = Path(__file__).with_name("vectors")


def vector(name):
    return bytes.fromhex((VECTORS / f"ml_kem_{name}.hex").read_text())


def openssl(*args):
    return run(["openssl", *args], check=True, stdout=PIPE).stdout


def compare(name, actual):
    if actual != vector(name):
        raise SystemExit(f"ML-KEM reference mismatch: {name}")


def encapsulate(key, ciphertext, secret):
    openssl(
        "pkeyutl", "-encap", "-inkey", key, "-pubin", "-keyform", "DER",
        "-pkeyopt", f"hexikme:{vector('encap_m').hex()}",
        "-out", ciphertext, "-secret", secret,
    )


def check_vectors(work):
    private_key = work / "private.der"
    public_key = work / "public.der"
    ciphertext = work / "ciphertext"
    shared = work / "secret"
    seed = vector("keygen_d") + vector("keygen_z")
    openssl(
        "genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", f"hexseed:{seed.hex()}",
        "-provparam", "ml-kem.output_formats=priv-only",
        "-outform", "DER", "-out", private_key,
    )

    # PKCS#8 PrivateKeyInfo with an expanded ML-KEM-768 OCTET STRING (RFC 9935).
    private_prefix = bytes.fromhex("30820978020100300b06096086480165030404020482096404820960")
    if not private_key.read_bytes().startswith(private_prefix):
        raise SystemExit("Unexpected OpenSSL ML-KEM-768 private key encoding")
    compare("keygen_dk", private_key.read_bytes()[len(private_prefix):])

    # SubjectPublicKeyInfo with id-alg-ml-kem-768 and its 1184-byte public key.
    public_prefix = bytes.fromhex("308204b2300b0609608648016503040402038204a100")
    der = openssl("pkey", "-in", private_key, "-inform", "DER", "-pubout", "-outform", "DER")
    if not der.startswith(public_prefix):
        raise SystemExit("Unexpected OpenSSL ML-KEM-768 public key encoding")
    compare("keygen_ek", der[len(public_prefix):])

    public_key.write_bytes(public_prefix + vector("encap_ek"))
    encapsulate(public_key, ciphertext, shared)
    compare("encap_c", ciphertext.read_bytes())
    compare("encap_k", shared.read_bytes())

    public_key.write_bytes(der)
    encapsulate(public_key, ciphertext, shared)
    compare("roundtrip_c", ciphertext.read_bytes())
    compare("roundtrip_k", shared.read_bytes())
    openssl(
        "pkeyutl", "-decap", "-inkey", private_key, "-keyform", "DER",
        "-in", ciphertext, "-secret", shared,
    )
    compare("roundtrip_k", shared.read_bytes())

    tampered = bytearray(ciphertext.read_bytes())
    tampered[0] ^= 1
    ciphertext.write_bytes(tampered)
    openssl(
        "pkeyutl", "-decap", "-inkey", private_key, "-keyform", "DER",
        "-in", ciphertext, "-secret", shared,
    )
    compare("roundtrip_rejected_k", shared.read_bytes())
    compare("roundtrip_rejected_k", shake_256(vector("keygen_z") + tampered).digest(32))


if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        check_vectors(Path(directory))
