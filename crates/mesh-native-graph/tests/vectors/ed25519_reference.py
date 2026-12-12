"""Edwards25519 arithmetic for public, deterministic test vectors."""

from functools import cache
from hashlib import sha256, sha512


P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
SQRT_MINUS_ONE = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1, 1, 0)
ORDER_TWO = (0, P - 1, 1, 0)
ORDER_FOUR = (SQRT_MINUS_ONE, 0, 1, 0)


def little32(value):
    return value.to_bytes(32, "little")


def add(a, b):
    # Extended coordinates represent x = X/Z, y = Y/Z and T = XY/Z.
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    a_minus = (y1 - x1) * (y2 - x2) % P
    a_plus = (y1 + x1) * (y2 + x2) % P
    cross = 2 * D * t1 * t2 % P
    scales = 2 * z1 * z2 % P
    e, f = a_plus - a_minus, scales - cross
    g, h = scales + cross, a_plus + a_minus
    return e * f % P, g * h % P, f * g % P, e * h % P


def multiply(scalar, point):
    result = IDENTITY
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def equal(a, b):
    x1, y1, z1, _ = a
    x2, y2, z2, _ = b
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def encode(point):
    x, y, z, _ = point
    z_inverse = pow(z, -1, P)
    x, y = x * z_inverse % P, y * z_inverse % P
    return little32(y | ((x & 1) << 255))


def decode(encoded):
    bits = int.from_bytes(encoded, "little")
    sign = bits >> 255
    y = bits & (2**255 - 1)
    if y >= P:
        return None
    y_squared = y * y % P
    x_squared = (y_squared - 1) * pow(D * y_squared + 1, -1, P) % P
    x = pow(x_squared, (P + 3) // 8, P)
    if x * x % P != x_squared:
        x = x * SQRT_MINUS_ONE % P
    if x * x % P != x_squared or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = decode(little32(4 * pow(5, -1, P) % P))


@cache
def key(label):
    seed = sha256(b"mesh-native fictional test vector " + label).digest()
    expanded = sha512(seed).digest()
    scalar = int.from_bytes(expanded[:32], "little")
    scalar = (scalar & (2**254 - 8)) | 2**254
    return scalar, expanded[32:], encode(multiply(scalar, BASE))


def challenge(commitment, public, message):
    return int.from_bytes(sha512(commitment + public + message).digest(), "little")


def sign(label, message):
    scalar, prefix, public = key(label)
    nonce = int.from_bytes(sha512(prefix + message).digest(), "little") % L
    commitment = encode(multiply(nonce, BASE))
    response = (nonce + challenge(commitment, public, message) * scalar) % L
    return commitment + little32(response)


def admissible(point):
    return point is not None and not equal(point, IDENTITY) and equal(multiply(L, point), IDENTITY)


def order_eight_point():
    for y in range(2, 256):
        candidate = decode(little32(y))
        if candidate is None:
            continue
        torsion = multiply(L, candidate)
        if equal(multiply(8, torsion), IDENTITY) and not equal(multiply(4, torsion), IDENTITY):
            return torsion
    raise ValueError("no order-eight point in reference search")


def off_curve_encoding():
    for y in range(2, 256):
        encoded = little32(y)
        if decode(encoded) is None:
            return encoded
    raise ValueError("no off-curve y in reference search")


def equations(public, commitment, response, message):
    """Return the strict and cofactored outcomes, independently of input admission."""
    a, r = decode(public), decode(commitment)
    if a is None or r is None:
        return False, False
    h = challenge(commitment, public, message)
    lhs = multiply(response, BASE)
    rhs = add(r, multiply(h, a))
    return equal(lhs, rhs), equal(multiply(8, lhs), multiply(8, rhs))


def verify(public, signature, message):
    commitment = signature[:32]
    response = int.from_bytes(signature[32:], "little")
    if response >= L or not admissible(decode(public)):
        return False
    point = decode(commitment)
    if point is None or equal(multiply(8, point), IDENTITY):
        return False
    strict, _ = equations(public, commitment, response, message)
    return strict
