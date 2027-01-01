#!/usr/bin/env python3
"""Generate and cross-check Mesh Native network graph vectors (§11.2, §11.4, V3).

The encoder below is written from the specification, independently of the Rust
parser. Every key is derived from a public fictional label.
"""

import argparse
import ipaddress
import struct
import sys
from dataclasses import dataclass, replace
from hashlib import blake2s
from pathlib import Path

sys.dont_write_bytecode = True
import ed25519_reference as ed
import reference as certs


DIRECTORY = Path(__file__).resolve().parent
START = certs.START
NOW = START + 1800
DAY = 86400
ISSUED = NOW - 60
NETWORK = b"mesh-vector-net1"
OTHER_NETWORK = b"mesh-vector-net2"
CA = {7: b"CA 7", 19: b"CA 19", 23: b"CA 23"}
ROOT = b"graph root"

MEMBERS, DIRECTORY_PAGE, RELAYS, ACL, REVOCATIONS, CA_KEYS, ROTATIONS, NAMES, RENEWALS, SUSPENSIONS = range(1, 11)
ROOT_KINDS = (MEMBERS, DIRECTORY_PAGE, ACL, CA_KEYS, ROTATIONS, NAMES)


def digest(label, data):
    return blake2s(b"mesh-native/1 " + label + b"\x00" + data).digest()


def public(label):
    return ed.key(label)[2]


def u16(value):
    return struct.pack("<H", value)


def u32(value):
    return struct.pack("<I", value)


def u64(value):
    return struct.pack("<Q", value)


def counted(data):
    return bytes([len(data)]) + data


def prefix_list(values):
    return bytes([len(values)]) + b"".join(map(certs.encode_prefix, values))


def endpoint(text, port=51900, carrier=1):
    address = ipaddress.ip_address(text)
    return bytes([carrier, address.version]) + address.packed.ljust(16, b"\x00") + u16(port)


@dataclass(frozen=True)
class Member:
    node_id: int
    static: bytes
    signing: bytes
    hashes: tuple
    address: str
    status: int = 0
    flags: int = 1
    role: int = 2
    caps: int = 1
    address6: str = "::"
    host: bytes = b"node"
    compat: bytes = b""
    endpoints: tuple = (endpoint("10.20.0.9"),)
    advertised: tuple = ()

    def parts(self):
        head = u32(self.node_id)
        identity = bytes([self.flags, self.role]) + u32(self.caps) + self.static + self.signing
        tail = self.hashes[1] + self.hashes[2]
        tail += ipaddress.IPv4Address(self.address).packed + ipaddress.IPv6Address(self.address6).packed
        tail += counted(self.host) + self.compat
        return head, identity, tail, prefix_list(self.advertised)

    def record(self):
        head, identity, tail, advertised = self.parts()
        ends = bytes([len(self.endpoints)]) + b"".join(self.endpoints)
        return head + bytes([self.status]) + identity + self.hashes[0] + tail + ends + advertised

    def projection(self):
        return b"".join(self.parts())


def certified(certificate, node_id=None, **changes):
    """A member record matching a certificate from the V1 reference."""
    if node_id is not None:
        certificate = replace(certificate, node_id=node_id)
    wire, layout = certs.signed(certificate)
    hashes = tuple(bytes.fromhex(value) for value in certs.certificate_hashes(wire, layout))
    member = Member(certificate.node_id, certificate.static, certificate.signing, hashes,
                    certificate.address4, role=certificate.role, caps=certificate.caps)
    return replace(member, **changes)


def positives():
    return certs.make_v1_positives()


def other_member(**changes):
    certificate = replace(certs.Certificate(), instance=b"peer", static=ed.little32(1000),
                          signing=public(b"peer member"), address4="10.20.4.6")
    return certified(certificate, node_id=5, host=b"peer", **changes)


def typical(**changes):
    return certified(positives()["typical"], **changes)


@dataclass(frozen=True)
class Region:
    code: bytes
    network: bytes
    subnets: tuple
    borders: tuple = (900,)


@dataclass(frozen=True)
class Rule:
    src_groups: tuple = (0x1234,)
    dst_groups: tuple = ()
    src: tuple = ()
    dst: tuple = ()
    ports: tuple = ((22, 22),)
    action: int = 0


HOME = Region(b"r01", NETWORK, ("10.20.0.0/16",))
AWAY = Region(b"r02", OTHER_NETWORK, ("10.30.0.0/16",))
PRINTER = (5, "10.20.9.9/32", b"printer")


@dataclass(frozen=True)
class Graph:
    version: int = 10
    issued: int = ISSUED
    valid: int = ISSUED + DAY
    flags: int = 0
    rc_version: int = 0
    signed_at: int = 0
    member_pages: tuple = ((other_member(),), (typical(),))
    revocations: tuple = ()
    suspensions: tuple = ()
    renewals: tuple = ()
    rotations: tuple = ()
    ca_ids: tuple = (7, 19)
    signer: int = 7
    ca_until: int = START + 365 * DAY
    network: bytes = NETWORK
    region_pages: tuple = ((HOME, AWAY),)
    relay_pages: tuple = ((5,),)
    rules: tuple = (Rule(),)
    name_pages: tuple = ((PRINTER,),)

    def rooted(self, rc_version=None, signed_at=None):
        return replace(self, rc_version=self.version if rc_version is None else rc_version,
                       signed_at=ISSUED - 30 if signed_at is None else signed_at)


def page(kind, index, count, body):
    return bytes([kind]) + u16(index) + u16(count) + body


def directory_page(index, regions):
    body, projection = b"", b""
    for region in regions:
        fixed = (counted(region.code) + region.network + digest_ca() + prefix_list(region.subnets)
                 + bytes([len(region.borders)]))
        body += fixed
        projection += fixed
        for node_id in region.borders:
            border = u32(node_id) + ed.little32(2000 + region.network[-1] + node_id - 900)
            body += border + b"\x01" + endpoint("192.168.1.1")
            projection += border
    return page(DIRECTORY_PAGE, index, len(regions), body), projection


def digest_ca():
    return blake2s(public(CA[7])).digest()


def group_list(values):
    return bytes([len(values)]) + b"".join(map(u16, values))


def acl_rule(rule):
    ports = b"".join(u16(low) + u16(high) for low, high in rule.ports)
    return (bytes([rule.action, 6, 0]) + group_list(rule.src_groups) + group_list(rule.dst_groups)
            + prefix_list(rule.src) + prefix_list(rule.dst) + bytes([len(rule.ports)]) + ports)


def acl_page(rules):
    return page(ACL, 0, len(rules), b"\x00" + u16(len(rules)) + b"".join(map(acl_rule, rules)))


def revocation(item):
    key, since = item
    if key[0] == 0:
        return b"\x00" + u32(key[1]) + u32(key[2]) + u64(since)
    return b"\x01" + key[1] + u64(since)


def suspension(item):
    return u32(item[0]) + u64(item[1])


def tables(graph):
    """Yield (kind, page bytes, first_id, rc projection or None)."""
    for index, members in enumerate(graph.member_pages):
        body = b"".join(member.record() for member in members)
        yield (MEMBERS, page(MEMBERS, index, len(members), body), members[0].node_id,
               b"".join(member.projection() for member in members))
    for index, regions in enumerate(graph.region_pages):
        directory, projection = directory_page(index, regions)
        yield DIRECTORY_PAGE, directory, 0, projection
    for index, relays in enumerate(graph.relay_pages):
        body = b"".join(u32(node_id) + counted(b"r01") for node_id in relays)
        yield RELAYS, page(RELAYS, index, len(relays), body), 0, None
    yield ACL, acl_page(graph.rules), 0, None
    if graph.revocations:
        yield REVOCATIONS, page(REVOCATIONS, 0, len(graph.revocations), b"".join(map(revocation, graph.revocations))), 0, None
    keys = b"".join(bytes([key_id]) + public(CA[key_id]) + u64(graph.ca_until) for key_id in graph.ca_ids)
    yield CA_KEYS, page(CA_KEYS, 0, len(graph.ca_ids), keys), 0, None
    if graph.rotations:
        body = b"".join(u32(node) + b"\x01" + cert + static + signing for node, cert, static, signing in graph.rotations)
        yield ROTATIONS, page(ROTATIONS, 0, len(graph.rotations), body), graph.rotations[0][0], None
    for index, names in enumerate(graph.name_pages):
        body = b"".join(u32(owner) + certs.encode_prefix(address) + counted(label)
                        for owner, address, label in names)
        yield NAMES, page(NAMES, index, len(names), body), 0, None
    if graph.renewals:
        body = b"".join(u32(node) + b"\x00" + cert for node, cert in graph.renewals)
        yield RENEWALS, page(RENEWALS, 0, len(graph.renewals), body), graph.renewals[0][0], None
    if graph.suspensions:
        yield SUSPENSIONS, page(SUSPENSIONS, 0, len(graph.suspensions), b"".join(map(suspension, graph.suspensions))), 0, None


def items(graph):
    result = []
    for kind, data, first_id, projection in tables(graph):
        index = struct.unpack("<H", data[1:3])[0]
        rc_hash = None
        if kind in (MEMBERS, DIRECTORY_PAGE):
            rc_hash = digest(b"rcpage", bytes([kind]) + u16(index) + projection)
        result.append({"kind": kind, "index": index, "first_id": first_id, "len": len(data),
                       "hash": digest(b"page", data), "rc_hash": rc_hash, "data": data})
    return result


def encode_item(item):
    encoded = bytes([item["kind"]]) + u16(item["index"]) + u32(item["first_id"]) + u32(item["len"]) + item["hash"]
    return encoded + (item["rc_hash"] or b"")


def rc_digest(graph, listed):
    chosen = [item for item in listed if item["kind"] in ROOT_KINDS]
    body = b"".join(bytes([i["kind"]]) + u16(i["index"]) + (i["rc_hash"] or i["hash"]) for i in chosen)
    return digest(b"rcdigest", graph.network + bytes([graph.flags]) + u16(len(chosen)) + body)


def rs_digest(graph):
    base_r = [item for item in graph.revocations if item[1] <= graph.rc_version]
    base_s = [item for item in graph.suspensions if item[1] <= graph.rc_version]
    data = graph.network + u32(len(base_r)) + b"".join(map(revocation, base_r))
    return digest(b"rsdigest", data + u32(len(base_s)) + b"".join(map(suspension, base_s)))


def build(graph, listed=None, override=None):
    """Return (manifest bytes, page list). `override` replaces header fields."""
    listed = items(graph) if listed is None else listed
    rooted = graph.rc_version != 0
    fields = {
        "magic": b"MNG1\x01", "flags": bytes([graph.flags]), "reserved": bytes(2), "network": graph.network,
        "version": u64(graph.version), "issued": u64(graph.issued), "valid": u64(graph.valid),
        "rc_version": u64(graph.rc_version),
        "rc_digest": rc_digest(graph, listed) if rooted else bytes(32),
        "rs_digest": rs_digest(graph) if rooted else bytes(32),
        "signed_at": u64(graph.signed_at),
        "pages": u16(len(listed)) + b"".join(map(encode_item, listed)),
    }
    fields.update(override or {})
    signed = b"".join(fields.values())
    signatures = bytes([0, graph.signer]) + ed.sign(CA[graph.signer], b"mesh-native/1 graph\x00" + signed)
    if rooted:
        message = (b"mesh-native/1 graph-root\x00" + graph.network + fields["rc_version"] + fields["signed_at"]
                   + fields["rc_digest"] + fields["rs_digest"])
        signatures += b"\x01\x00" + ed.sign(ROOT, message)
    manifest = signed + bytes([2 if rooted else 1]) + signatures
    return manifest, [item["data"] for item in listed]


def with_page(graph, kind, change):
    """Rebuild one page's bytes and keep the manifest consistent with it."""
    listed = items(graph)
    item = next(i for i in listed if i["kind"] == kind)
    item["data"] = change(item["data"])
    item["len"] = len(item["data"])
    item["hash"] = digest(b"page", item["data"])
    return build(graph, listed)


def flip(data, position):
    changed = bytearray(data)
    changed[position] ^= 1
    return bytes(changed)


def step(case, expect, built, rooted=False, mode="adopt", minimum=(1, 1), wall=NOW, reliable=1, trim=None):
    manifest, pages = built
    return (case, mode, int(rooted), minimum[0], minimum[1], wall, reliable, expect, manifest, pages)


def monotonic_steps():
    base = Graph()
    yield step("monotonic", "accept", build(base))
    yield step("monotonic", "accept", build(base))
    yield step("monotonic", "VersionConflict", build(replace(base, issued=ISSUED + 1)))
    yield step("monotonic", "accept", build(replace(base, version=11)))
    yield step("monotonic", "Rollback", build(base))
    yield step("monotonic", "VersionGap", build(replace(base, version=11 + 2**20 + 1)))
    yield step("monotonic", "accept", build(replace(base, version=11 + 2**20)))
    yield step("monotonic", "accept", build(replace(base, version=11 + 2**20)), mode="restore", wall=NOW + 30 * DAY)
    yield step("monotonic", "CacheMismatch", build(base), mode="restore")
    yield step("first_minimum", "BelowEnrollment", build(base), minimum=(11, 1))


def time_and_signature_steps():
    base = Graph()
    good = build(base)
    yield step("expired", "Expired", good, wall=base.valid + 1)
    yield step("valid_until_inclusive", "accept", good, wall=base.valid)
    yield step("future", "IssuedInFuture", good, wall=base.issued - 3601)
    yield step("future_edge", "accept", good, wall=base.issued - 3600)
    far = replace(base, issued=NOW + 41 * DAY, valid=NOW + 42 * DAY)
    yield step("unreliable_future", "IssuedInFuture", build(far), reliable=0)
    yield step("window_too_long", "Window", build(replace(base, valid=ISSUED + 7 * DAY + 1)))
    yield step("window_empty", "Window", build(replace(base, valid=ISSUED)))
    manifest, pages = good
    yield step("ca_signature", "CaSignature", (flip(manifest, len(manifest) - 1), pages))
    yield step("ca_not_pinned", "CaKey", build(replace(base, signer=19)))
    yield step("ca_key_unlisted", "CaKey", build(replace(base, ca_ids=(19,))))
    yield step("network", "Network", build(replace(base, network=OTHER_NETWORK)))
    yield step("trailing_byte", "Encoding", (manifest + b"\x00", pages))
    yield step("truncated", "Encoding", (manifest[:-1], pages))
    yield step("oversize_manifest", "SizeLimit", (manifest.ljust(40961, b"\x00"), pages))
    yield step("reserved_flag", "Header", build(base, override={"flags": b"\x02"}))
    yield step("reserved_field", "Header", build(base, override={"reserved": b"\x01\x00"}))
    yield step("version_zero", "VersionRange", build(replace(base, version=0)))


def ca_chain_steps():
    base = Graph()
    yield step("ca_rollover", "accept", build(base))
    yield step("ca_rollover", "accept", build(replace(base, version=11, signer=19, ca_ids=(19,))))
    yield step("ca_rollover", "CaKey", build(replace(base, version=12)))

    short = replace(base, ca_until=NOW + 100)
    yield step("ca_expired", "accept", build(short), wall=NOW + 100)
    yield step("ca_expired", "CaKey", build(replace(short, version=11)), wall=NOW + 101)
    # An expired key cannot extend itself; only the offline root can.
    yield step("ca_expired", "CaKey", build(replace(base, version=11)), wall=NOW + 101)
    yield step("ca_expired", "accept", build(replace(base, version=11)), wall=NOW + 100)
    rooted = replace(short, version=20).rooted()
    yield step("ca_extended_by_root", "accept", build(rooted), rooted=True)
    extended = replace(base, version=21).rooted()
    yield step("ca_extended_by_root", "accept", build(extended), rooted=True, wall=NOW + 101)
    yield step("ca_extended_by_root", "accept", build(extended), rooted=True, mode="restore", wall=NOW + 101)


def page_steps():
    base = Graph()
    manifest, pages = build(base)
    yield step("page_missing", "MissingPage", (manifest, [p for p in pages if p[0] != ACL]))
    yield step("page_optional_absent", "accept", (manifest, [p for p in pages if p[0] not in (MEMBERS, RELAYS, NAMES)]))
    yield step("page_altered", "UnlistedPage", (manifest, [flip(p, len(p) - 1) if p[0] == ACL else p for p in pages]))
    yield step("page_oversize", "SizeLimit", (manifest, pages + [bytes(8193)]))

    listed = items(base)
    listed[-1]["kind"] = 11
    yield step("page_unknown_kind", "UnknownPageKind", build(base, listed))
    listed = items(base)
    listed[0], listed[1] = listed[1], listed[0]
    yield step("page_list_order", "PageList", build(base, listed))
    listed = items(base)
    listed[0]["len"] += 1
    yield step("page_length_hint", "PageHash", build(base, listed))
    listed = items(base)
    listed[0]["first_id"] = 4
    yield step("page_first_id", "PageContent", build(base, listed))
    listed = items(base)
    listed[0]["rc_hash"] = bytes(32)
    yield step("page_rc_hash", "PageContent", build(base, listed))
    yield step("page_trailing_byte", "Encoding", with_page(base, ACL, lambda data: data + b"\x00"))


def graph_of(*members, **changes):
    return replace(Graph(member_pages=(members,)), **changes)


def record_steps():
    peer, target = other_member(), typical()
    yield step("members_order", "Order", build(graph_of(target, peer)))
    yield step("duplicate_static_key", "Consistency", build(graph_of(replace(peer, static=target.static), target)))
    yield step("duplicate_address", "Consistency", build(graph_of(replace(peer, address=target.address), target)))
    yield step("address_outside_region", "Consistency", build(graph_of(replace(peer, address="10.30.0.1"), target)))
    yield step("prefix_covers_member", "Consistency",
               build(graph_of(replace(peer, advertised=("10.20.4.0/24",)), target)))
    yield step("suspended_without_entry", "Consistency", build(graph_of(replace(peer, status=1), target)))
    yield step("suspension_without_member", "Consistency", build(replace(Graph(), suspensions=((6, 10),))))
    yield step("since_in_future", "Record", build(replace(Graph(), revocations=(((0, 5, 1), 11),))))
    yield step("revocation_order", "Order",
               build(replace(Graph(), revocations=(((0, 6, 1), 10), ((0, 5, 1), 10)))))
    yield step("revocation_duplicate", "Order",
               build(replace(Graph(), revocations=(((0, 5, 1), 9), ((0, 5, 1), 10)))))
    native_without_compat_transit = replace(peer, flags=5)
    yield step("transit_without_compat", "Record", build(graph_of(native_without_compat_transit, target)))


def rooted_steps():
    base = replace(Graph(version=20), revocations=(((0, 77, 2), 15), ((1, bytes(range(16))), 18))).rooted()

    def refresh(version, **changes):
        return replace(base, version=version, **changes)

    yield step("rooted", "accept", build(base), rooted=True)
    yield step("rooted", "accept", build(refresh(21)), rooted=True)
    appended = base.revocations[:1] + (((0, 88, 1), 22),) + base.revocations[1:]
    yield step("rooted", "accept", build(refresh(22, revocations=appended)), rooted=True)
    yield step("rooted", "RevocationRollback", build(refresh(23)), rooted=True)
    yield step("rooted", "RootSetDigest",
               build(refresh(23, revocations=appended[1:]), override={"rs_digest": rs_digest(base)}), rooted=True)
    # A new review at version 21 cannot have seen the item appended at 22.
    yield step("rooted", "RevocationRollback", build(refresh(23).rooted(21, ISSUED - 20)), rooted=True)
    # A review at 23 saw it, so deleting it is an administrator decision.
    yield step("rooted", "accept", build(refresh(23).rooted(23, ISSUED - 10)), rooted=True)
    yield step("rooted", "RootRollback", build(refresh(24).rooted(22, ISSUED - 10)), rooted=True)
    yield step("rooted", "RootConflict", build(refresh(24).rooted(23, ISSUED - 9)), rooted=True)

    manifest, pages = build(base)
    yield step("root_signature", "RootSignature", (flip(manifest, len(manifest) - 1), pages), rooted=True)
    yield step("root_content", "RootContentDigest",
               build(replace(base, flags=1), override={"rc_digest": rc_digest(base, items(base))}), rooted=True)
    yield step("root_required", "RootFields", build(Graph()), rooted=True)
    yield step("root_unexpected", "RootFields", build(base), rooted=False)
    yield step("root_signed_in_future", "RootFields", build(base.rooted(20, ISSUED + 301)), rooted=True)
    yield step("root_version_above", "RootFields", build(base.rooted(21)), rooted=True)
    yield step("root_minimum", "BelowEnrollment", build(base), rooted=True, minimum=(1, 21))


def stale_steps():
    signed_at = NOW - 10 * DAY
    base = Graph(version=30).rooted(30, signed_at)

    def at(version, now):
        return replace(base, version=version, issued=now - 60, valid=now + DAY)

    late = signed_at + 14 * DAY + 301
    yield step("stale_new_node", "RootSignatureStale", build(at(30, late)), rooted=True, wall=late)
    yield step("stale", "accept", build(at(30, NOW)), rooted=True)
    yield step("stale", "accept", build(at(31, late)), rooted=True, wall=late)
    changed = replace(at(32, late), rc_version=32)
    yield step("stale", "RootSignatureStale", build(changed), rooted=True, wall=late)
    gone = NOW + 14 * DAY + 1
    yield step("stale", "RootSignatureStale", build(at(33, gone)), rooted=True, wall=gone)


def rotation_graph():
    """The member moved to new keys; the old certificate and keys stay listed."""
    old = positives()["typical"]
    wire, _ = certs.signed(old)
    current = certified(positives()["typical_rotated"])
    return graph_of(other_member(), current,
                    rotations=((old.node_id, digest(b"certhash", wire), old.static, old.signing),))


def transition_steps():
    peer, target = other_member(), typical()
    unchanged = ((target.node_id, bytes(32), target.static, target.signing),)
    yield step("rotation_same_keys", "Consistency", build(graph_of(peer, target, rotations=unchanged)))
    foreign = ((target.node_id, bytes(32), peer.static, target.signing),)
    yield step("rotation_foreign_key", "Consistency", build(graph_of(peer, target, rotations=foreign)))
    yield step("renewal_unknown_member", "Consistency", build(graph_of(peer, target, renewals=((6, bytes(32)),))))
    four = tuple((target.node_id, bytes(31) + bytes([n])) for n in range(4))
    yield step("renewal_limit", "accept", build(graph_of(peer, target, renewals=four)))
    five = four + ((target.node_id, bytes(31) + b"\x04"),)
    yield step("renewal_over_limit", "SizeLimit", build(graph_of(peer, target, renewals=five)))


def transition_graph():
    """The member moved to the renewed certificate; the old one stays listed."""
    old = positives()["typical"]
    wire, _ = certs.signed(old)
    current = certified(positives()["typical_renewed"])
    return graph_of(other_member(), current, renewals=((old.node_id, digest(b"certhash", wire)),))


def authorization_steps():
    target = typical()
    yield step("admit", "accept", build(Graph()))
    yield step("admit_renewal", "accept", build(transition_graph()))
    yield step("admit_rotation", "accept", build(rotation_graph()))
    yield step("admit_revoked", "accept", build(replace(Graph(), revocations=(((0, target.node_id, 4), 10),))))
    suspended = graph_of(other_member(), replace(target, status=1), suspensions=((target.node_id, 10),))
    yield step("admit_suspended", "accept", build(suspended))


def compat_member(**changes):
    member = Member(5, bytes(32), bytes(32), (bytes(32),) * 3, "10.20.4.6", flags=2, role=0, caps=0,
                    host=b"compat", compat=b"\x07" * 32)
    return replace(member, **changes)


def ca_page_steps():
    base = Graph()

    def inner_count(data):
        # The former layout: the header count repeated in front of the records.
        return data[:5] + bytes([data[3]]) + data[5:]

    yield step("ca_inner_count", "Record", with_page(base, CA_KEYS, inner_count))
    yield step("ca_key_order", "Order", build(replace(base, ca_ids=(19, 7))))
    yield step("ca_key_duplicate", "Order", build(replace(base, ca_ids=(7, 7))))
    yield step("ca_key_count", "Record", build(replace(base, ca_ids=(7, 19, 23))))


def list_order_steps():
    base = Graph()
    low, high = "10.20.8.0/24", "10.20.9.0/24"
    wide = replace(HOME, subnets=("10.20.0.0/16", "10.40.0.0/16"), borders=(900, 901))
    peer = other_member(advertised=("192.168.10.0/24", "192.168.20.0/24", "fd00:1::/64"))
    target = typical(endpoints=(endpoint("10.20.0.9"), endpoint("10.20.0.8")))
    # Rules and endpoints keep their order; every set-like list ascends.
    ordered = graph_of(
        peer, target,
        region_pages=((wide,), (AWAY,)),
        relay_pages=((4, 5), (6,)),
        rules=(Rule((2, 3), (1, 2), ("10.20.0.0/16", "10.20.0.0/24"), (low, high), ((22, 22), (22, 30), (80, 80))),
               Rule((1,), action=1)),
        name_pages=(((5, "10.20.9.9/32", b"a"), (5, "10.20.9.9/32", b"b"), (5, "10.20.9.10/32", b"a")),
                    ((6, "10.20.9.1/32", b"a"),)),
    )
    yield step("lists_ascending", "accept", build(ordered))

    for name, rule in (
        ("src_group_order", Rule(src_groups=(2, 1))),
        ("src_group_duplicate", Rule(src_groups=(1, 1))),
        ("dst_group_order", Rule(dst_groups=(2, 1))),
        ("src_prefix_order", Rule(src=(high, low))),
        ("dst_prefix_order", Rule(dst=(high, low))),
        ("dst_prefix_duplicate", Rule(dst=(low, low))),
        ("port_order", Rule(ports=((80, 80), (22, 22)))),
        ("port_end_order", Rule(ports=((22, 30), (22, 22)))),
        ("port_duplicate", Rule(ports=((22, 22), (22, 22)))),
    ):
        yield step(name, "Order", build(replace(base, rules=(rule,))))

    for name, advertised in (
        ("advertise_order", ("192.168.20.0/24", "192.168.10.0/24")),
        ("advertise_duplicate", ("192.168.10.0/24", "192.168.10.0/24")),
    ):
        yield step(name, "Order", build(graph_of(other_member(advertised=advertised), typical())))

    two = ("10.20.0.0/16", "10.40.0.0/16")
    for name, pages in (
        ("subnet_order", ((replace(HOME, subnets=two[::-1]), AWAY),)),
        ("border_order", ((replace(HOME, borders=(901, 900)), AWAY),)),
        ("border_duplicate", ((replace(HOME, borders=(900, 900)), AWAY),)),
        ("region_order", ((AWAY, HOME),)),
        ("region_pages_order", ((AWAY,), (HOME,))),
    ):
        yield step(name, "Order", build(replace(base, region_pages=pages)))

    for name, pages in (
        ("relay_order", ((6, 5),)),
        ("relay_pages_order", ((6,), (5,))),
        ("relay_pages_duplicate", ((5,), (5,))),
    ):
        yield step(name, "Order", build(replace(base, relay_pages=pages)))

    first, later = (5, "10.20.9.9/32", b"b"), (6, "10.20.9.1/32", b"a")
    for name, pages in (
        ("name_owner_order", ((later, first),)),
        ("name_address_order", (((5, "10.20.9.10/32", b"b"), first),)),
        ("name_label_order", ((first, (5, "10.20.9.9/32", b"a")),)),
        ("name_pages_order", ((later,), (first,))),
    ):
        yield step(name, "Order", build(replace(base, name_pages=pages)))


def compat_and_range_steps():
    base = Graph()
    yield step("compat_member", "accept", build(graph_of(compat_member(), typical())))
    yield step("compat_advertise", "Record",
               build(graph_of(compat_member(advertised=("192.168.10.0/24",)), typical())))
    # Node 4 is below the first member page, which starts at node 5.
    gone = (4, bytes(32), ed.little32(3000), public(b"gone member"))
    yield step("suspension_below_first", "Consistency", build(replace(base, suspensions=((4, 10),))))
    yield step("renewal_below_first", "Consistency", build(replace(base, renewals=((4, bytes(32)),))))
    yield step("rotation_below_first", "Consistency", build(replace(base, rotations=(gone,))))
    yield step("revocation_below_first", "accept", build(replace(base, revocations=(((0, 4, 1), 10),))))


def all_steps():
    for source in (monotonic_steps, time_and_signature_steps, ca_chain_steps, page_steps, record_steps,
                   transition_steps, rooted_steps, stale_steps, authorization_steps, ca_page_steps,
                   list_order_steps, compat_and_range_steps):
        yield from source()


def check_invariants():
    """Renewal, suspension and endpoint changes keep rc_digest; authority changes do not."""
    base = Graph()
    peer, target = other_member(), typical()
    unchanged = replace(target, status=1, hashes=(bytes(32),) + target.hashes[1:], endpoints=())
    same = replace(base, member_pages=((peer,), (unchanged,)))
    require(rc_digest(base, items(base)) == rc_digest(same, items(same)), "renewal changed rc_digest")
    for changed in (replace(base, flags=1),
                    replace(base, member_pages=((peer,), (replace(target, caps=3),))),
                    replace(base, member_pages=((peer,), (replace(target, host=b"renamed"),)))):
        require(rc_digest(base, items(base)) != rc_digest(changed, items(changed)), "rc_digest missed a change")
    appended = replace(base.rooted(), revocations=(((0, 1, 1), 11),), version=11)
    require(rs_digest(appended) == rs_digest(base.rooted()), "appended item changed rs_digest")
    require(len(target.projection()) == 4 + 1 + 1 + 4 + 128 + 20 + 1 + len(target.host) + 1, "projection length")


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def render():
    names = {}
    rows = []
    for case, mode, rooted, minimum, min_rc, wall, reliable, expect, manifest, pages in all_steps():
        listed = []
        for data in pages:
            listed.append(names.setdefault(data, f"p{len(names)}"))
        rows.append("\t".join(map(str, ("S", case, mode, rooted, minimum, min_rc, wall, reliable, expect,
                                        manifest.hex(), ",".join(listed)))))
    header = [
        "# K\tname\thex",
        "# P\tname\tpage",
        "# S\tcase\tmode\trooted\tmin_version\tmin_rc_version\twall\treliable\texpect\tmanifest\tpages",
        f"K\tnetwork\t{NETWORK.hex()}",
        f"K\tca_hash\t{digest_ca().hex()}",
        f"K\troot\t{public(ROOT).hex()}",
        f"K\tref_time\t{u64(START).hex()}",
    ]
    page_rows = [f"P\t{name}\t{data.hex()}" for data, name in names.items()]
    return "\n".join(header + page_rows + rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="author fixture files")
    mode.add_argument("--check", action="store_true", help="cross-check committed fixtures in CI")
    args = parser.parse_args()
    check_invariants()
    encoded = render().encode("ascii")
    path = DIRECTORY / "graph.tsv"
    if args.write:
        path.write_bytes(encoded)
    else:
        require(path.read_bytes() == encoded, "graph.tsv: reference bytes differ from fixtures")
        print(f"Checked {len(list(all_steps()))} graph steps")


if __name__ == "__main__":
    main()
