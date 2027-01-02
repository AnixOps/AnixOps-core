"""The panel's half of the native mesh protocol, for the testbed only.

Reads a node's signed enrollment request and issues the certificate and the
network graph the node is then given over `PUT /v1/mesh/native/...`. The
encoders are the independent Python references behind the vectors of
`mesh-native-graph`, and the CA key is their public test label: nothing signed
here is of use outside the testbed, and no product build contains this file.
Standard library only.
"""

import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]
                       / "crates/mesh-native-graph/tests/vectors"))

import ed25519_reference as ed  # noqa: E402
import graph_reference as graphs  # noqa: E402
import reference as certs  # noqa: E402

ENROLL_DOMAIN = b"mesh-native/1 enroll\x00"
NETWORK_ID = b"anixops-e2e-net1"
REGION = b"r01"
SUBNET = "10.144.0.0/16"
CA_KEY_ID = 7
ACCESS, FULL, FULL_RELAY = 1, 2, 10


def ca_key_hash():
    return graphs.digest_ca().hex()


def parameters(ref_time):
    """The body of `POST /v1/mesh/native/request` for a first enrollment."""
    return {"network_id": NETWORK_ID.hex(), "parameters": {
        "network_id": NETWORK_ID.hex(),
        "ca_key_hash": ca_key_hash(),
        "min_graph_version": 1,
        "ref_time": ref_time,
        "credential_id": "11" * 16,
        "panel_nonce": "22" * 16,
    }}


def read_request(request):
    """The fields of a signed enrollment request; its signature is checked."""
    if request[:16] != NETWORK_ID:
        raise ValueError("the request names another network")
    end = 17 + request[16]
    instance, rest = request[17:end], request[end:]
    # static, signing, generation, credential, nonce, time, signature.
    if len(rest) != 32 + 32 + 4 + 16 + 16 + 8 + 64:
        raise ValueError(f"unexpected request length {len(request)}")
    signing = rest[32:64]
    if not ed.verify(signing, request[-64:], ENROLL_DOMAIN + request[:-64]):
        raise ValueError("the request's signature does not verify")
    return {"instance": instance, "static": rest[:32], "signing": signing,
            "generation": int.from_bytes(rest[64:68], "little")}


def issue(request, node_id, address, now, relay=False, access=False):
    """The certificate for one request. An access member (a client) carries the
    `native_only` capability, which its role requires."""
    fields = read_request(request)
    return certs.Certificate(
        ca_key_id=CA_KEY_ID, network_id=NETWORK_ID, node_id=node_id,
        instance=fields["instance"], static=fields["static"], signing=fields["signing"],
        region=REGION, role=ACCESS if access else FULL_RELAY if relay else FULL, groups=(1,),
        allowed=(SUBNET,),
        caps=2 if relay else 1, address4=address,
        not_before=now - 60, not_after=now + 86400, generation=fields["generation"])


def encoded(certificate):
    return certs.signed(certificate)[0]


def graph(members, now):
    """(manifest, pages) of version 1. `members` is a list of
    (certificate, host name, underlay address, port), the address `None` for
    an access member, which has no endpoint; every member may reach every
    other (the access list allows by default)."""
    records, relays = [], []
    for certificate, hostname, underlay, port in sorted(members, key=lambda m: m[0].node_id):
        record = graphs.certified(certificate, host=hostname.encode())
        endpoints = () if underlay is None else (graphs.endpoint(underlay, port),)
        records.append(replace(record, endpoints=endpoints))
        if certificate.role == FULL_RELAY:
            relays.append(certificate.node_id)
    region = graphs.Region(REGION, NETWORK_ID, (SUBNET,), borders=())
    network = graphs.Graph(
        version=1, issued=now - 5, valid=now + 86400, network=NETWORK_ID,
        member_pages=(tuple(records),), region_pages=((region,),),
        relay_pages=(tuple(relays),) if relays else (), rules=(), name_pages=(),
        ca_ids=(CA_KEY_ID,), signer=CA_KEY_ID, ca_until=now + 365 * 86400)
    # The reference's access list denies by default and its rules are TCP only.
    allow_all = graphs.page(graphs.ACL, 0, 0, b"\x01" + graphs.u16(0))
    return graphs.with_page(network, graphs.ACL, lambda _: allow_all)
