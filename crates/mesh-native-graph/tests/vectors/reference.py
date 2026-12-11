#!/usr/bin/env python3
"""Generate and cross-check the Mesh Native specification's V1 and V2 vectors."""

import argparse
import ipaddress
import re
import struct
import sys
from dataclasses import dataclass, replace
from hashlib import blake2s
from pathlib import Path

sys.dont_write_bytecode = True
import ed25519_reference as ed


DIRECTORY = Path(__file__).resolve().parent
DOMAIN = b"mesh-native/1 cert\x00"
START = 1_700_000_000
CA_LABELS = {7: b"CA 7", 19: b"CA 19"}
PRIVATE = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
))
SHARED = ipaddress.ip_network("100.64.0.0/10")
SMALL_X25519 = (
    0, 1,
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    39382357235489614581723060781553021112529911719440698176882885853963445705823,
    ed.P - 1,
)


@dataclass(frozen=True)
class Certificate:
    ca_key_id: int = 7
    network_id: bytes = b"mesh-vector-net1"
    node_id: int = 0x01020304
    instance: bytes = b"sample-node"
    static: bytes = ed.little32(9)
    signing: bytes = ed.key(b"member")[2]
    region: bytes = b"r01"
    role: int = 2
    groups: tuple = (0x1234,)
    allowed: tuple = ("10.20.0.0/16",)
    advertised: tuple = ()
    caps: int = 1
    address4: str = "10.20.4.5"
    address6: str = "::"
    not_before: int = START
    not_after: int = START + 3600
    generation: int = 3


def encode_prefix(value):
    if isinstance(value, bytes):
        return value
    network = ipaddress.ip_network(value)
    return bytes([network.version, network.prefixlen]) + network.network_address.packed.ljust(16, b"\x00")


def encode(certificate):
    c = certificate
    fields = [
        ("version", b"\x01"),
        ("ca_key_id", bytes([c.ca_key_id])),
        ("body_len", bytes(2)),
        ("network_id", c.network_id),
        ("node_id", struct.pack("<I", c.node_id)),
        ("inst_len", bytes([len(c.instance)])),
        ("instance", c.instance),
        ("static", c.static),
        ("signing", c.signing),
        ("region_len", bytes([len(c.region)])),
        ("region", c.region),
        ("role", bytes([c.role])),
        ("group_count", bytes([len(c.groups)])),
        ("groups", b"".join(struct.pack("<H", group) for group in c.groups)),
        ("src_count", bytes([len(c.allowed)])),
        ("allowed", b"".join(map(encode_prefix, c.allowed))),
        ("adv_count", bytes([len(c.advertised)])),
        ("advertised", b"".join(map(encode_prefix, c.advertised))),
        ("caps", struct.pack("<I", c.caps)),
        ("address4", ipaddress.IPv4Address(c.address4).packed),
        ("address6", ipaddress.IPv6Address(c.address6).packed),
        ("not_before", struct.pack("<Q", c.not_before)),
        ("not_after", struct.pack("<Q", c.not_after)),
        ("generation", struct.pack("<I", c.generation)),
    ]
    layout = {}
    encoded = bytearray()
    for name, value in fields:
        layout[name] = slice(len(encoded), len(encoded) + len(value))
        encoded.extend(value)
    encoded[layout["body_len"]] = struct.pack("<H", len(encoded) - 4)
    layout["signature"] = slice(len(encoded), len(encoded) + 64)
    return bytes(encoded), layout


def digest(label, wire):
    return blake2s(b"mesh-native/1 " + label + b"\x00" + wire).hexdigest()


def certificate_hashes(wire, layout):
    masked = bytearray(wire)
    for name in ("ca_key_id", "not_before", "not_after", "generation", "signature"):
        field = layout[name]
        masked[field] = bytes(field.stop - field.start)
    core = digest(b"corehash", masked)
    for name in ("static", "signing"):
        masked[layout[name]] = bytes(32)
    return digest(b"certhash", wire), core, digest(b"authhash", masked)


def signed(certificate, patch=None):
    unsigned, layout = encode(certificate)
    if patch is not None:
        field, value = patch
        region = layout[field]
        unsigned = unsigned[:region.start] + value + unsigned[region.stop:]
    return unsigned + ed.sign(CA_LABELS[certificate.ca_key_id], DOMAIN + unsigned), layout


def make_v1_positives():
    typical = Certificate()
    permit = (
        "10.0.0.0/8", "10.20.0.0/16", "10.21.0.0/16", "100.64.1.0/24",
        "172.16.0.0/12", "172.17.0.0/16", "192.168.0.0/16", "192.168.20.0/24",
        "fc00::/7", "fc00::/8", "fd00::/8", "fd00:1::/32",
    )
    advertise = (
        "10.20.1.0/24", "10.21.1.0/24", "100.64.1.16/32", "172.16.4.0/24",
        "172.17.5.0/24", "192.168.1.0/24", "192.168.20.0/24", "fc00::/8",
        "fc00:1::/32", "fd00::/8", "fd00:1::/32", "fd00:1::/48",
    )
    # Montgomery doubling of u = 9 provides a second public X25519 coordinate.
    u = 9
    doubled = (u*u - 1)**2 * pow(4*u*(u*u + 486662*u + 1), -1, ed.P) % ed.P
    return {
        "minimum_valid": replace(typical, instance=b"a", region=b"r", groups=()),
        "typical": typical,
        "typical_renewed": replace(typical, ca_key_id=19, generation=4, not_before=START + 120,
                                   not_after=START + 7200),
        "typical_rotated": replace(typical, static=ed.little32(doubled),
                                   signing=ed.key(b"rotated member")[2], generation=4,
                                   not_before=START + 60, not_after=START + 7200),
        "signing_key_rotated": replace(typical, signing=ed.key(b"rotated member")[2], generation=4,
                                       not_before=START + 60, not_after=START + 7200),
        "static_key_rotated": replace(typical, static=ed.little32(doubled), generation=4,
                                      not_before=START + 60, not_after=START + 7200),
        "typical_authorization_changed": replace(typical, groups=(0x1235,), generation=4),
        "advertising": replace(typical, advertised=("10.20.4.0/24",)),
        "maximum": replace(typical, instance=b"A1" + b"-x" * 31, region=b"regionsample0001",
                           groups=tuple(range(0x100, 0x110)), allowed=permit, advertised=advertise,
                           role=0x0E, caps=0x3F, address6="fd00:1::7", not_after=START + 2592000),
        "access_native_only": replace(typical, role=1),
        "access_low_power": replace(typical, role=1, caps=0x21),
        "full_border": replace(typical, role=6, caps=0x10),
        "full_relay": replace(typical, role=10, caps=0x02),
        "dedicated_relay": replace(typical, role=8, caps=0x12),
        "ipv6_only": replace(typical, address4="0.0.0.0", address6="fd00:43::7",
                             allowed=("fd00:43::/48",)),
        "shared_source": replace(typical, address4="100.64.1.9", allowed=("100.64.1.0/24",)),
    }


def header_negatives(c):
    yield "unsupported_version", signed(c, ("version", b"\x02"))[0]
    yield "body_length_mismatch", signed(c, ("body_len", bytes(2)))[0]
    unsigned, _ = encode(c)
    trailing = bytearray(unsigned + b"\x7f")
    trailing[2:4] = struct.pack("<H", len(trailing) - 4)
    yield "extra_body_byte", trailing + ed.sign(CA_LABELS[c.ca_key_id], DOMAIN + trailing)
    wire, _ = signed(c)
    yield "truncated_signature", wire[:-1]
    yield "total_length_limit", wire.ljust(769, b"\x00")


def v1_negatives(positives):
    c = positives["typical"]
    variants = {
        "structural_minimum_missing_source": replace(positives["minimum_valid"], allowed=()),
        "zero_node_id": replace(c, node_id=0),
        "empty_instance": replace(c, instance=b""),
        "oversize_instance": replace(c, instance=b"a" * 65),
        "invalid_instance_first": replace(c, instance=b"-node"),
        "invalid_instance_character": replace(c, instance=b"node_7"),
        "non_ascii_instance": replace(c, instance=b"node\xff"),
        "empty_region": replace(c, region=b""),
        "oversize_region": replace(c, region=b"r" * 17),
        "uppercase_region": replace(c, region=b"Region"),
        "invalid_region_character": replace(c, region=b"r_7"),
        "oversize_group_count": replace(c, groups=tuple(range(17))),
        "groups_out_of_order": replace(c, groups=(2, 1)),
        "duplicate_group": replace(c, groups=(1, 1)),
        "reserved_group": replace(c, groups=(1, 0xFFFF)),
        "reserved_role": replace(c, role=0x12),
        "border_without_full": replace(c, role=4),
        "nonexclusive_access": replace(c, role=3),
        "missing_role": replace(c, role=0),
        "reserved_capability": replace(c, caps=0x41),
        "access_advertises": replace(c, role=1, advertised=("10.20.4.0/24",)),
        "access_with_waypoint": replace(c, role=1, caps=0x03),
        "access_with_reflect": replace(c, role=1, caps=0x11),
        "access_missing_native_only": replace(c, role=1, caps=0x20),
        "ext_bridge_without_full": replace(c, role=8, caps=0x04),
        "host_gateway_without_full": replace(c, role=8, caps=0x08),
        "both_virtual_addresses_absent": replace(c, address4="0.0.0.0"),
        "virtual_ipv4_not_covered": replace(c, address4="10.21.0.9"),
        "virtual_ipv6_not_covered": replace(c, address6="fd00::1"),
        "virtual_address_outside_whitelist": replace(c, address4="198.51.100.5"),
        "advertisement_not_covered": replace(c, advertised=("10.21.4.0/24",)),
        "advertisement_partially_covered": replace(c, advertised=("10.20.0.0/15",)),
        "shared_prefix_whole_range": replace(c, allowed=c.allowed + ("100.64.0.0/10",)),
        "shared_prefix_wider_range": replace(c, allowed=c.allowed + ("100.0.0.0/9",)),
        "shared_advertisement_without_ext_bridge": replace(
            c, allowed=c.allowed + ("100.64.1.0/24",), advertised=("100.64.1.8/32",)),
        "shared_advertisement_not_host": replace(
            c, caps=0x05, allowed=c.allowed + ("100.64.1.0/24",), advertised=("100.64.1.0/24",)),
        "short_validity": replace(c, not_after=START + 3599),
        "excessive_validity": replace(c, not_after=START + 2592001),
        "zero_validity": replace(c, not_after=START),
        "reversed_validity": replace(c, not_after=START - 1),
        "sign_zero": replace(c, signing=bytes(32)),
        "sign_identity": replace(c, signing=ed.encode(ed.IDENTITY)),
        "sign_small_order_two": replace(c, signing=ed.encode(ed.ORDER_TWO)),
        "sign_small_order_eight": replace(c, signing=ed.encode(ed.order_eight_point())),
        "sign_mixed_order": replace(c, signing=ed.encode(ed.add(ed.BASE, ed.ORDER_TWO))),
        "sign_noncanonical_y": replace(c, signing=ed.little32(ed.P)),
        "sign_off_curve": replace(c, signing=ed.off_curve_encoding()),
        "sign_negative_zero": replace(c, signing=ed.little32((2**255) | 1)),
    }
    for name, certificate in variants.items():
        yield name, signed(certificate)[0]
    yield from header_negatives(c)
    yield from v1_prefix_negatives(c)
    for i, value in enumerate(SMALL_X25519):
        yield f"static_low_order_{i}", signed(replace(c, static=ed.little32(value)))[0]
    for name, value in (("p", ed.P), ("p_plus_one", ed.P + 1), ("high_bit", 2**255 + 9)):
        yield f"static_noncanonical_{name}", signed(replace(c, static=ed.little32(value)))[0]


def v1_prefix_negatives(c):
    base = encode_prefix(c.allowed[0])
    host4 = base[:5] + b"\x01" + base[6:]
    unused4 = base[:6] + b"\x01" + base[7:]
    host6 = encode_prefix("fd00::/8")[:-1] + b"\x01"
    first_adv, second_adv = "10.20.4.0/24", "10.20.5.0/24"
    many_sources = tuple(f"10.20.{i}.0/24" for i in range(13))
    for name, prefix in (
        ("ipv4_host_bits", host4), ("ipv6_host_bits", host6), ("ipv4_unused_bytes", unused4),
        ("invalid_family", b"\x05" + base[1:]), ("ipv4_prefix_length", b"\x04\x21" + base[2:]),
        ("ipv6_prefix_length", b"\x06\x81" + bytes(16)), ("zero_prefix_length", "0.0.0.0/0"),
        ("ipv4_outside_whitelist", "198.51.100.0/24"), ("ipv6_outside_whitelist", "2001:db8::/32"),
    ):
        yield name, signed(replace(c, allowed=c.allowed + (prefix,)))[0]
    cases = (
        ("src_prefixes_out_of_order", replace(c, allowed=("10.21.0.0/16", *c.allowed))),
        ("src_prefix_length_out_of_order", replace(c, allowed=(*c.allowed, "10.20.0.0/15"))),
        ("src_prefix_families_out_of_order", replace(c, allowed=("fd00::/8", *c.allowed))),
        ("duplicate_src_prefix", replace(c, allowed=c.allowed * 2)),
        ("adv_prefixes_out_of_order", replace(c, advertised=(second_adv, first_adv))),
        ("duplicate_adv_prefix", replace(c, advertised=(first_adv, first_adv))),
        ("oversize_src_count", replace(c, allowed=many_sources)),
        ("oversize_adv_count", replace(c, advertised=many_sources)),
    )
    for name, certificate in cases:
        yield name, signed(certificate)[0]


def v1_rows(positives):
    for name, certificate in positives.items():
        wire, layout = signed(certificate)
        yield name, "accept", wire.hex(), *certificate_hashes(wire, layout)
    for name, wire in v1_negatives(positives):
        yield name, "reject", wire.hex(), "-", "-", "-"


def altered_commitment(label, unsigned, torsion):
    message = DOMAIN + unsigned
    scalar, _, public = ed.key(label)
    nonce = 17
    commitment = ed.encode(ed.add(ed.multiply(nonce, ed.BASE), torsion))
    response = (nonce + ed.challenge(commitment, public, message) * scalar) % ed.L
    return commitment + ed.little32(response)


def inadmissible_ca_signature(ca_scalar, ca_point, unsigned):
    # Use a challenge that annihilates an order-two component for both scalar conventions.
    public = ed.encode(ca_point)
    message = DOMAIN + unsigned
    nonce = 1
    while True:
        commitment = ed.encode(ed.multiply(nonce, ed.BASE))
        h = ed.challenge(commitment, public, message)
        if h % 2 == 0 and (h % ed.L) % 2 == 0:
            response = (nonce + h * ca_scalar) % ed.L
            return public, commitment + ed.little32(response)
        nonce += 1


def v2_signature_cases(typical, keys):
    label = CA_LABELS[typical.ca_key_id]
    good, layout = signed(typical)
    unsigned, signature = good[:-64], good[-64:]
    message = DOMAIN + unsigned
    scalar, _, public = ed.key(label)
    response = int.from_bytes(signature[32:], "little")
    yield "scalar_equal_to_order", keys, unsigned + signature[:32] + ed.little32(ed.L)
    yield "noncanonical_scalar", keys, unsigned + signature[:32] + ed.little32(response + ed.L)
    small_ca, small_a_sig = inadmissible_ca_signature(0, ed.ORDER_TWO, unsigned)
    yield "small_order_ca", {7: small_ca}, unsigned + small_a_sig
    mixed_point = ed.add(ed.decode(public), ed.ORDER_TWO)
    mixed_ca, mixed_a_sig = inadmissible_ca_signature(scalar, mixed_point, unsigned)
    yield "mixed_order_ca", {7: mixed_ca}, unsigned + mixed_a_sig
    commitment = ed.encode(ed.IDENTITY)
    response = ed.challenge(commitment, public, message) * scalar % ed.L
    yield "small_order_commitment", keys, unsigned + commitment + ed.little32(response)
    yield "noncanonical_ca_y", {7: ed.little32(ed.P)}, good
    yield "noncanonical_commitment_y", keys, unsigned + ed.little32(ed.P + 1) + signature[32:]
    yield "noncanonical_commitment_sign", keys, unsigned + ed.little32((2**255) | 1) + signature[32:]
    yield "cofactor_only_equation", keys, unsigned + altered_commitment(label, unsigned, ed.ORDER_FOUR)
    yield "mixed_order_commitment", keys, unsigned + altered_commitment(label, unsigned, ed.ORDER_TWO)
    yield "wrong_domain", keys, unsigned + ed.sign(label, DOMAIN[:-1] + unsigned)
    altered = bytearray(good)
    altered[layout["generation"].start] ^= 0x01
    yield "modified_signed_body", keys, altered
    altered_header = bytearray(good)
    altered_header[layout["ca_key_id"]] = b"\x13"
    yield "modified_signed_header", {7: public, 19: public}, altered_header


def v2_rows(positives):
    keys = {key_id: ed.key(label)[2] for key_id, label in CA_LABELS.items()}
    selected = signed(positives["typical_renewed"])[0]
    yield "ca_key_selection", "accept", key_map_text(keys), selected.hex()
    yield "unknown_ca_id", "reject", key_map_text({7: keys[7]}), selected.hex()
    yield "wrong_ca_at_selected_id", "reject", key_map_text({7: keys[19], 19: keys[7]}), selected.hex()
    yield "signature_valid", "accept", key_map_text(keys), signed(positives["typical"])[0].hex()
    for name, case_keys, wire in v2_signature_cases(positives["typical"], keys):
        yield name, "reject", key_map_text(case_keys), wire.hex()


def key_map_text(keys):
    return ",".join(f"{key_id}={public.hex()}" for key_id, public in sorted(keys.items()))


def render(header, rows):
    return "# " + "\t".join(header) + "\n" + "".join("\t".join(row) + "\n" for row in rows)


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Reader:
    def __init__(self, data, offset=0):
        self.data = data
        self.offset = offset

    def take(self, count):
        end = self.offset + count
        require(end <= len(self.data), "truncated field")
        value = self.data[self.offset:end]
        self.offset = end
        return value

    def number(self, size):
        return int.from_bytes(self.take(size), "little")

    def count(self, maximum):
        count = self.number(1)
        require(count <= maximum, "excess list or string length")
        return count

    def prefixes(self):
        prefixes = []
        for _ in range(self.count(12)):
            family, length = self.take(2)
            raw = self.take(16)
            require(family in (4, 6), "prefix family")
            if family == 4:
                require(raw[4:] == bytes(12), "unused IPv4 prefix bytes")
                raw = raw[:4]
            address = ipaddress.ip_address(raw)
            network = ipaddress.ip_network((address, length), strict=True)
            require(length > 0 and any(contains(parent, network) for parent in PRIVATE), "prefix whitelist")
            require(network != SHARED, "entire shared prefix")
            prefixes.append(network)
        order = [(p.version, int(p.network_address), p.prefixlen) for p in prefixes]
        require(order == sorted(set(order)), "prefix ordering")
        return prefixes


def contains(parent, child):
    return parent.version == child.version and child.subnet_of(parent)


def check_authorization_fields(role, caps, allowed, advertised, addresses):
    require(role in (1, 2, 6, 8, 10, 14), "invalid role")
    require(caps & ~0x3f == 0, "reserved capabilities")
    if role == 1:
        require(not advertised and caps in (1, 0x21), "access restrictions")
    if caps & 0x0c:
        require(role & 2, "capability requires full role")
    for advertised_prefix in advertised:
        require(any(contains(parent, advertised_prefix) for parent in allowed), "advertise coverage")
        if contains(SHARED, advertised_prefix):
            require(caps & 4 and advertised_prefix.prefixlen == 32, "shared advertisement")
    assigned = [addr for addr in addresses if int(addr) != 0]
    require(assigned, "missing virtual address")
    for address in assigned:
        require(any(address in network for network in PRIVATE), "virtual address whitelist")
        require(any(address in network for network in allowed), "virtual address not covered")


def decode(wire):
    require(204 <= len(wire) <= 768, "certificate length")
    unsigned, signature = wire[:-64], wire[-64:]
    reader = Reader(unsigned)
    version, ca_key_id = reader.take(2)
    require(version == 1 and reader.number(2) == len(unsigned) - 4, "certificate header")
    reader.take(16)
    require(reader.number(4) != 0, "zero node ID")
    instance = reader.take(reader.count(64))
    require(re.fullmatch(rb"[a-zA-Z0-9][a-zA-Z0-9-]*", instance), "instance ID")
    static = reader.number(32)
    require(static < ed.P and static not in SMALL_X25519, "X25519 public key")
    require(ed.admissible(ed.decode(reader.take(32))), "Ed25519 member key")
    region = reader.take(reader.count(16))
    require(re.fullmatch(rb"[a-z0-9-]+", region), "region code")
    role = reader.number(1)
    groups = [reader.number(2) for _ in range(reader.count(16))]
    require(groups == sorted(set(groups)) and 0xFFFF not in groups, "group list")
    allowed, advertised = reader.prefixes(), reader.prefixes()
    caps = reader.number(4)
    addresses = ipaddress.IPv4Address(reader.take(4)), ipaddress.IPv6Address(reader.take(16))
    check_authorization_fields(role, caps, allowed, advertised, addresses)
    not_before, not_after = reader.number(8), reader.number(8)
    require(3600 <= not_after - not_before <= 2592000, "certificate duration")
    reader.take(4)
    require(reader.offset == len(unsigned), "unused certificate bytes")
    return ca_key_id, unsigned, signature


def signature_valid(wire, keys):
    ca_key_id, unsigned, signature = decode(wire)
    public = keys.get(ca_key_id)
    return public is not None and ed.verify(public, signature, DOMAIN + unsigned)


def check_v1(rows, keys):
    cases = {row[0]: row[1:] for row in rows}
    require(len(cases) == len(rows), "duplicate V1 case")
    for name, (outcome, wire_hex, _, _, _) in cases.items():
        wire = bytes.fromhex(wire_hex)
        try:
            decode(wire)
        except ValueError as error:
            require(outcome == "reject", f"V1 {name}: {error}")
        else:
            require(outcome == "accept", f"V1 {name}: reference decoder accepted")
            require(signature_valid(wire, keys), f"V1 {name}: test CA signature")
    for name, length in (("structural_minimum_missing_source", 204), ("minimum_valid", 222),
                         ("typical", 236), ("maximum", 746)):
        require(len(bytes.fromhex(cases[name][1])) == length, f"V1 {name}: size")
    cert, core, auth = cases["typical"][2:]
    for name, same_hashes in (
        ("typical_renewed", (False, True, True)), ("typical_rotated", (False, False, True)),
        ("signing_key_rotated", (False, False, True)), ("static_key_rotated", (False, False, True)),
        ("typical_authorization_changed", (False, False, False)),
    ):
        hashes = cases[name][2:]
        observed = tuple(a == b for a, b in zip((cert, core, auth), hashes))
        require(observed == same_hashes, f"V1 {name}: digest dependency")
    typical = bytes.fromhex(cases["typical"][1])
    static_offset = 25 + typical[24]
    revocation_hash = blake2s(typical[static_offset:static_offset + 32]).digest()[:16]
    require(revocation_hash.hex() == "2589dc40aa1e63d993806c7dccf5d533", "V1 static key revocation hash")
    check_v1_member_keys(cases)


def check_v1_member_keys(cases):
    keys = {}
    for name in ("sign_small_order_eight", "sign_off_curve", "sign_negative_zero"):
        wire = bytes.fromhex(cases[name][1])
        offset = 25 + wire[24] + 32
        keys[name] = wire[offset:offset + 32]
    order_eight = ed.decode(keys["sign_small_order_eight"])
    require(order_eight is not None and ed.equal(ed.multiply(8, order_eight), ed.IDENTITY)
            and not ed.equal(ed.multiply(4, order_eight), ed.IDENTITY), "V1 order-eight point")
    off_curve = keys["sign_off_curve"]
    require(1 < int.from_bytes(off_curve, "little") < ed.P - 1 and ed.decode(off_curve) is None,
            "V1 canonical off-curve y")
    negative_zero = keys["sign_negative_zero"]
    require(negative_zero == ed.little32((2**255) | 1) and ed.decode(negative_zero) is None,
            "V1 negative zero")


def parse_key_map(text):
    keys = {}
    if text != "-":
        for entry in text.split(","):
            key_id, public = entry.split("=")
            keys[int(key_id)] = bytes.fromhex(public)
    return keys


def check_equation_cases(cases):
    # Prove which equation each vector satisfies independently of public-key admission.
    expected = {
        "noncanonical_scalar": (True, True),
        "small_order_ca": (True, True),
        "mixed_order_ca": (True, True),
        "small_order_commitment": (True, True),
        "cofactor_only_equation": (False, True),
        "mixed_order_commitment": (False, True),
    }
    for name, outcomes in expected.items():
        keys, wire = cases[name]
        ca_key_id, unsigned, signature = decode(wire)
        public, commitment = keys[ca_key_id], signature[:32]
        response = int.from_bytes(signature[32:], "little")
        require(ed.equations(public, commitment, response, DOMAIN + unsigned) == outcomes, f"V2 {name}: equations")
        a, r = ed.decode(public), ed.decode(commitment)
        memberships = (
            response < ed.L, ed.admissible(a), ed.equal(ed.multiply(8, a), ed.IDENTITY),
            ed.equal(ed.multiply(8, r), ed.IDENTITY), ed.equal(ed.multiply(ed.L, r), ed.IDENTITY),
        )
        required = {
            "noncanonical_scalar": (False, True, False, False, True),
            "small_order_ca": (True, False, True, False, True),
            "mixed_order_ca": (True, False, False, False, True),
            "small_order_commitment": (True, True, False, True, True),
            "cofactor_only_equation": (True, True, False, False, False),
            "mixed_order_commitment": (True, True, False, False, False),
        }
        require(memberships == required[name], f"V2 {name}: scalar or point class")


def check_v2(rows):
    cases = {}
    for name, outcome, key_map, wire_hex in rows:
        require(name not in cases, "duplicate V2 case")
        wire, keys = bytes.fromhex(wire_hex), parse_key_map(key_map)
        ca_key_id, unsigned, signature = decode(wire)
        require(signature_valid(wire, keys) == (outcome == "accept"), f"V2 {name}: signature validity")
        if name == "wrong_domain":
            require(ed.verify(keys[ca_key_id], signature, DOMAIN[:-1] + unsigned), "V2 alternate domain")
        if name == "scalar_equal_to_order":
            require(int.from_bytes(signature[32:], "little") == ed.L, "V2 exact scalar upper bound")
        cases[name] = keys, wire
    check_equation_cases(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="author fixture files")
    mode.add_argument("--check", action="store_true", help="cross-check committed fixtures in CI")
    args = parser.parse_args()
    positives = make_v1_positives()
    encoding_rows, signature_rows = list(v1_rows(positives)), list(v2_rows(positives))
    files = {
        "v1.tsv": render(("case", "result", "certificate", "cert_hash", "core_hash", "auth_hash"), encoding_rows),
        "v2.tsv": render(("case", "result", "ca_keys", "certificate"), signature_rows),
    }
    for filename, content in files.items():
        path = DIRECTORY / filename
        encoded = content.encode("ascii")
        if args.write:
            path.write_bytes(encoded)
        else:
            require(path.read_bytes() == encoded, f"{filename}: reference bytes differ from fixtures")
    if args.check:
        check_v1(encoding_rows, parse_key_map(signature_rows[0][2]))
        check_v2(signature_rows)
        print(f"Checked {len(encoding_rows)} V1 and {len(signature_rows)} V2 cases")


if __name__ == "__main__":
    main()
