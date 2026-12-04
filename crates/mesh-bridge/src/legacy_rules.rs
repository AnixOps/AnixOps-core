//! nftables rules for locally authorized legacy/managed network pairs.
//!
//! The caller supplies interfaces belonging to one live managed process
//! and one generation of verified routes. No route is derived from a grant
//! alone. The entire pair set is replaced in one transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io;
use std::num::{NonZeroU32, NonZeroU64};

use outbound_mesh::routes::MAX_SUBNETS_PER_PEER;
use outbound_mesh::scope::is_intranet_network;
use outbound_mesh::status::MAX_MANAGED_NETWORKS;
use outbound_mesh::IpNet;

use crate::config::valid_interface;
use crate::ruleset::{set, split};

pub const TABLE: &str = "anixops_legacy_forwarding";

const OWNER_MASK: u128 = u128::MAX << 64;
// The low half otherwise belongs to other local policy. This reserved bit
// records that our own NAT rule ran, not just that FORWARD saw the tuple.
const NAT_COMMITTED: u128 = 1 << 63;
const RESERVED_MASK: u128 = OWNER_MASK | NAT_COMMITTED;

// nft's ct_label datatype parses each numeric token as a bit index, not a
// 128-bit integer. Use typed bit expressions; XOR of one bit with itself is
// an actual zero value under nft's constant bitwise evaluator.
fn label_bits(mask: u128) -> String {
    let bits = (0..128)
        .filter(|bit| mask & (1u128 << *bit) != 0)
        .map(|bit| format!("\"{bit}\""))
        .collect::<Vec<_>>();
    if bits.is_empty() {
        "(\"63\" ^ \"63\")".to_owned()
    } else {
        format!("({})", bits.join(" | "))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link<'a> {
    pub index: NonZeroU32,
    pub name: &'a str,
}

pub struct Direction<'a> {
    pub ingress: Link<'a>,
    pub egress: Link<'a>,
    pub sources: &'a [IpNet],
    pub destinations: &'a [IpNet],
    /// Actual previously advertised destinations of this exact ingress
    /// generation whose withdrawal has not yet been confirmed. Do not pass
    /// raw configured aggregates or routes of another interface or claim.
    pub protected: &'a [IpNet],
    /// Exact addresses delivered locally by the opposite TUN's connected
    /// route, including kernel IPv4 broadcast entries. The caller proves
    /// these entries belong to the same exclusive interface generation.
    pub local_delivery: &'a [IpNet],
    pub translated: &'a [IpNet],
    /// Local owner IDs committed to recovery state before installing.
    /// Each applies only to the translated destinations of its family.
    pub nat_v4: Option<NonZeroU64>,
    pub nat_v6: Option<NonZeroU64>,
}

pub fn replacement(directions: &[Direction<'_>]) -> io::Result<String> {
    if directions.len() > MAX_MANAGED_NETWORKS * 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many migration directions",
        ));
    }
    let mut links = BTreeMap::new();
    let mut indexes = BTreeMap::new();
    let mut paths = BTreeSet::new();
    let mut nat_owners = BTreeSet::new();
    let mut out = format!("table inet {TABLE}\ndelete table inet {TABLE}\ntable inet {TABLE} {{\n");
    let mut allowed = String::new();
    let mut protected = String::new();
    let mut local_delivery_guard = String::new();
    let mut nat = String::new();
    let mut translated_guard = String::new();

    for (n, direction) in directions.iter().enumerate() {
        let Direction {
            ingress,
            egress,
            sources,
            destinations,
            protected: covers,
            local_delivery,
            translated,
            nat_v4,
            nat_v6,
        } = direction;
        for link in [ingress, egress] {
            if !valid_interface(link.name)
                || links
                    .insert(link.index, link.name)
                    .is_some_and(|name| name != link.name)
                || indexes
                    .insert(link.name, link.index)
                    .is_some_and(|index| index != link.index)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid migration interface identity",
                ));
            }
        }
        if ingress == egress
            || !paths.insert((ingress.index, egress.index))
            || [sources, destinations, covers, translated]
                .into_iter()
                .any(|prefixes| {
                    prefixes.len() > MAX_SUBNETS_PER_PEER
                        || prefixes.iter().any(|prefix| {
                            prefix.address() != prefix.network() || !is_intranet_network(prefix)
                        })
                })
            || translated
                .iter()
                .any(|target| !destinations.iter().any(|net| net.covers(target)))
            || local_delivery.len() > 4
            || local_delivery.iter().any(|prefix| {
                prefix.prefix() != if prefix.is_ipv4() { 32 } else { 128 }
                    || !is_intranet_network(prefix)
            })
            || [(true, *nat_v4), (false, *nat_v6)]
                .into_iter()
                .any(|(ipv4, owner)| {
                    let needs_nat = translated.iter().any(|net| net.is_ipv4() == ipv4);
                    match owner {
                        Some(owner) => {
                            !needs_nat
                                || cfg!(target_endian = "big")
                                || !sources.iter().any(|source| source.is_ipv4() == ipv4)
                                || !nat_owners.insert(owner)
                        }
                        None => needs_nat,
                    }
                })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid migration direction",
            ));
        }
        let from = format!("meta iif {} iifname \"{}\"", ingress.index, ingress.name);
        let output = format!("meta oif {} oifname \"{}\"", egress.index, egress.name);
        let path = format!("{from} {output}");
        for prefix in *local_delivery {
            let family = if prefix.is_ipv4() { "ip" } else { "ip6" };
            let _ = writeln!(
                local_delivery_guard,
                "\t\t{from} {family} daddr {} drop",
                prefix.address()
            );
        }
        let sources = split(sources);
        let destinations = split(destinations);
        let protected_ranges = split(covers);
        let translated = split(translated);
        for (family, sources, destinations, protected_ranges, translated, owner) in [
            (
                "ip",
                &sources.0,
                &destinations.0,
                &protected_ranges.0,
                &translated.0,
                *nat_v4,
            ),
            (
                "ip6",
                &sources.1,
                &destinations.1,
                &protected_ranges.1,
                &translated.1,
                *nat_v6,
            ),
        ] {
            let source_set = format!("source_{n}_{family}");
            let destination_set = format!("destination_{n}_{family}");
            let protected_set = format!("protected_{n}_{family}");
            let translated_set = format!("translated_{n}_{family}");
            if !destinations.is_empty() {
                set(
                    &mut out,
                    &destination_set,
                    family == "ip",
                    true,
                    destinations,
                );
                let _ = writeln!(
                    protected,
                    "\t\t{from} {family} daddr @{destination_set} drop"
                );
                if !sources.is_empty() {
                    set(&mut out, &source_set, family == "ip", true, sources);
                    let exact = format!("{path} {family} saddr @{source_set}");
                    let mut exclude_translated = String::new();
                    if let Some(owner) = owner {
                        set(&mut out, &translated_set, family == "ip", true, translated);
                        let owner_mask = label_bits(OWNER_MASK);
                        let reserved_mask = label_bits(RESERVED_MASK);
                        let owner_label = label_bits(u128::from(owner.get()) << 64);
                        let committed = label_bits(NAT_COMMITTED);
                        let zero = label_bits(0);
                        let label = format!("ct label & {owner_mask} == {owner_label}");
                        let original = format!("ct direction original {label}");
                        let translate = format!("{exact} {family} daddr @{translated_set}");
                        let _ = writeln!(
                            allowed,
                            "\t\t{translate} ct direction original ct state new ct status & (confirmed | snat | dnat) == 0 ct label & {reserved_mask} == {zero} ct label set ct label | {owner_label}\n\t\t{translate} {original} accept"
                        );
                        let _ = writeln!(
                            nat,
                            "\t\t{output} {family} saddr @{source_set} {family} daddr @{translated_set} {original} ct label set ct label | {committed} masquerade"
                        );
                        let _ = writeln!(
                            translated_guard,
                            "\t\t{output} {family} daddr @{translated_set} {original} ct label & {committed} == {committed} ct status snat return\n\t\t{original} drop"
                        );
                        exclude_translated = format!(" {family} daddr != @{translated_set}");
                    }
                    let _ = writeln!(
                        allowed,
                        "\t\t{exact} {family} daddr @{destination_set}{exclude_translated} accept"
                    );
                }
            }
            if !protected_ranges.is_empty() {
                set(
                    &mut out,
                    &protected_set,
                    family == "ip",
                    true,
                    protected_ranges,
                );
                let _ = writeln!(protected, "\t\t{from} {family} daddr @{protected_set} drop");
            }
        }
    }

    if links.len() > MAX_MANAGED_NETWORKS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many migration interfaces",
        ));
    }
    if !links.is_empty() {
        let elements = links
            .iter()
            .map(|(index, name)| format!("{index} . \"{name}\""))
            .collect::<Vec<_>>();
        let _ = writeln!(
            out,
            "\tset participants {{\n\t\ttype iface_index . ifname\n\t\telements = {{ {} }}\n\t}}",
            elements.join(", ")
        );
    }
    out.push_str("\tchain forward {\n\t\ttype filter hook forward priority -5; policy accept;\n");
    out.push_str(&allowed);
    out.push_str(&protected);
    if !links.is_empty() {
        // Only authorized traffic may pass between distinct participating
        // links, including across independent pairs. This does not govern
        // forwarding wholly within one link or ordinary traffic to a LAN.
        for (index, name) in &links {
            let _ = writeln!(
                out,
                "\t\tmeta iif {index} iifname \"{name}\" meta oif {index} oifname \"{name}\" return"
            );
        }
        out.push_str("\t\tmeta iif . meta iifname @participants meta oif . meta oifname @participants drop\n");
    }
    out.push_str("\t}\n");
    if !local_delivery_guard.is_empty() {
        out.push_str(
            "\tchain local_delivery {\n\t\ttype filter hook input priority -5; policy accept;\n",
        );
        out.push_str(&local_delivery_guard);
        out.push_str("\t}\n");
    }
    if !nat.is_empty() {
        out.push_str(
            "\tchain postrouting {\n\t\ttype nat hook postrouting priority 95; policy accept;\n",
        );
        out.push_str(&nat);
        out.push_str("\t}\n");
        // A failed label assignment, a foreign preexisting NAT mapping or
        // untracked traffic must not fall through and leave this host.
        out.push_str(
            "\tchain require_translation {\n\t\ttype filter hook postrouting priority 105; policy accept;\n",
        );
        out.push_str(&translated_guard);
        out.push_str("\t}\n");
    }
    out.push_str("}\n");
    Ok(out)
}

#[cfg(all(test, target_endian = "little"))]
mod tests {
    use super::*;

    #[test]
    fn translation_requires_a_reserved_direction_owner() {
        let ingress = Link {
            index: NonZeroU32::new(2).unwrap(),
            name: "mesh0",
        };
        let egress = Link {
            index: NonZeroU32::new(9).unwrap(),
            name: "mesh1",
        };
        let sources = [IpNet::parse("10.80.0.0/24").unwrap()];
        let destinations = [IpNet::parse("192.168.20.0/24").unwrap()];
        let mut direction = Direction {
            ingress,
            egress,
            sources: &sources,
            destinations: &destinations,
            protected: &[],
            local_delivery: &[],
            translated: &destinations,
            nat_v4: None,
            nat_v6: None,
        };
        assert!(replacement(std::slice::from_ref(&direction)).is_err());

        direction.nat_v4 = NonZeroU64::new(42);
        let script = replacement(std::slice::from_ref(&direction)).unwrap();
        assert!(script.contains("ct label set ct label | (\"65\" | \"67\" | \"69\")"));
        assert!(script.contains(&format!(
            "ct label & {} == {}",
            label_bits(OWNER_MASK),
            label_bits(42u128 << 64)
        )));
        assert!(script.contains(&format!(
            "ct label & {} == {}",
            label_bits(RESERVED_MASK),
            label_bits(0)
        )));
        assert!(script.contains("ct label & (\"63\") == (\"63\") ct status snat return"));
        assert!(script.contains("ct status & (confirmed | snat | dnat) == 0"));
        assert!(script.contains("priority 105"));
        assert!(script.contains("ct status snat return"));
        assert!(script.contains("ip daddr != @translated_0_ip accept"));
        let reverse = Direction {
            ingress: egress,
            egress: ingress,
            sources: &destinations,
            destinations: &sources,
            protected: &[],
            local_delivery: &[],
            translated: &sources,
            nat_v4: direction.nat_v4,
            nat_v6: None,
        };
        assert!(replacement(&[direction, reverse]).is_err());
    }

    #[test]
    fn typed_label_expressions_cover_exact_reserved_bits() {
        let owner = label_bits(OWNER_MASK);
        let reserved = label_bits(RESERVED_MASK);
        for bit in 0..128 {
            let token = format!("\"{bit}\"");
            assert_eq!(owner.contains(&token), bit >= 64);
            assert_eq!(reserved.contains(&token), bit >= 63);
        }
        assert_eq!(label_bits(0), "(\"63\" ^ \"63\")");
    }
}

/// Verify the installed input guards before treating local FIB entries as
/// guarded. Call while holding the same host lock that protects table updates;
/// the caller must also revalidate interface identities and route generation.
/// An empty request is rejected because it proves no local-delivery guard.
pub fn verify_local_delivery_guards(
    host: &dyn crate::Host,
    directions: &[Direction<'_>],
) -> io::Result<String> {
    let mut expected = BTreeSet::new();
    for direction in directions {
        for prefix in direction.local_delivery {
            if !valid_interface(direction.ingress.name)
                || prefix.prefix() != if prefix.is_ipv4() { 32 } else { 128 }
                || !is_intranet_network(prefix)
                || !expected.insert((
                    direction.ingress.index.get(),
                    direction.ingress.name.to_owned(),
                    prefix.address(),
                ))
            {
                return Err(readback_error());
            }
        }
    }
    if expected.is_empty() {
        return Err(readback_error());
    }
    let output = host.nft(&["-j", "-n", "list", "table", "inet", TABLE], None)?;
    verify_local_delivery_json(&output, &expected, registered_ifindex)?;
    Ok(output)
}

fn readback_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "migration local-delivery guard readback mismatch",
    )
}

fn verify_local_delivery_json(
    output: &str,
    expected: &BTreeSet<(u32, String, std::net::IpAddr)>,
    lookup_index: impl Fn(&str) -> Option<u32>,
) -> io::Result<()> {
    let json: serde_json::Value = serde_json::from_str(output).map_err(|_| readback_error())?;
    let items = json
        .get("nftables")
        .and_then(|v| v.as_array())
        .ok_or_else(readback_error)?;
    let mut table = 0;
    let mut chain = 0;
    let mut actual = BTreeSet::new();
    for item in items {
        if let Some(value) = item.get("table") {
            if value["family"] == "inet" && value["name"] == TABLE {
                table += 1;
            } else {
                return Err(readback_error());
            }
        }
        if let Some(value) = item.get("chain") {
            if value["name"] != "local_delivery" {
                continue;
            }
            if value["family"] != "inet"
                || value["table"] != TABLE
                || value["type"] != "filter"
                || value["hook"] != "input"
                || value["prio"] != -5
                || value["policy"] != "accept"
            {
                return Err(readback_error());
            }
            chain += 1;
        }
        if let Some(rule) = item.get("rule") {
            if rule["chain"] != "local_delivery" {
                continue;
            }
            if rule["family"] != "inet" || rule["table"] != TABLE {
                return Err(readback_error());
            }
            let expr = rule["expr"].as_array().ok_or_else(readback_error)?;
            if expr.len() != 4 {
                return Err(readback_error());
            }
            let matches = |v: &serde_json::Value, left: serde_json::Value| -> bool {
                v.as_object().is_some_and(|o| o.len() == 1)
                    && v.get("match").is_some_and(|m| {
                        m.as_object().is_some_and(|o| o.len() == 3)
                            && m["op"] == "=="
                            && m["left"] == left
                    })
            };
            if !matches(&expr[0], serde_json::json!({"meta":{"key":"iif"}}))
                || !matches(&expr[1], serde_json::json!({"meta":{"key":"iifname"}}))
                || expr[3] != serde_json::json!({"drop":null})
            {
                return Err(readback_error());
            }
            let name = expr[1]["match"]["right"]
                .as_str()
                .filter(|n| valid_interface(n))
                .ok_or_else(readback_error)?;
            let selector = &expr[0]["match"]["right"];
            let index = if let Some(number) = selector.as_u64() {
                u32::try_from(number).ok()
            } else {
                selector.as_str().and_then(|text| {
                    // nftables 1.1.6 prints iface_index through its text
                    // renderer, resolving a live index to its device name.
                    // Recheck the same name against the kernel in this
                    // namespace and retain the exact expected index check.
                    if text == name {
                        lookup_index(text)
                    } else {
                        text.parse().ok()
                    }
                })
            }
            .filter(|index| *index != 0)
            .ok_or_else(readback_error)?;
            let address: std::net::IpAddr = expr[2]["match"]["right"]
                .as_str()
                .ok_or_else(readback_error)?
                .parse()
                .map_err(|_| readback_error())?;
            let protocol = if address.is_ipv4() { "ip" } else { "ip6" };
            if !matches(
                &expr[2],
                serde_json::json!({"payload":{"protocol":protocol,"field":"daddr"}}),
            ) || !actual.insert((index, name.to_owned(), address))
            {
                return Err(readback_error());
            }
        }
    }
    if table != 1 || chain != 1 || &actual != expected {
        return Err(readback_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn registered_ifindex(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: name is a live NUL-terminated interface name.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

#[cfg(not(target_os = "linux"))]
fn registered_ifindex(_: &str) -> Option<u32> {
    None
}

#[cfg(test)]
mod local_delivery_readback_tests {
    use super::*;
    use serde_json::{json, Value};

    fn fixture() -> (Value, BTreeSet<(u32, String, std::net::IpAddr)>) {
        let rule = |address: &str, protocol: &str| {
            json!({"rule":{"family":"inet","table":TABLE,"chain":"local_delivery","expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":7}},
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"mesh0"}},
                {"match":{"op":"==","left":{"payload":{"protocol":protocol,"field":"daddr"}},"right":address}},
                {"drop":null}
            ]}})
        };
        let expected = [
            (7, "mesh0".to_owned(), "10.0.0.1".parse().unwrap()),
            (7, "mesh0".to_owned(), "fd00::1".parse().unwrap()),
        ]
        .into_iter()
        .collect();
        (
            json!({"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":TABLE}},
            {"chain":{"family":"inet","table":TABLE,"name":"local_delivery","type":"filter","hook":"input","prio":-5,"policy":"accept"}},
            rule("10.0.0.1", "ip"), rule("fd00::1", "ip6")]}),
            expected,
        )
    }

    #[test]
    fn exact_hosts_only_on_the_expected_input_chain() {
        let (value, expected) = fixture();
        let verify =
            |value: &Value| verify_local_delivery_json(&value.to_string(), &expected, |_| None);
        assert!(verify(&value).is_ok());
        let mut wrong = value.clone();
        wrong["nftables"][2]["chain"]["hook"] = json!("forward");
        assert!(verify(&wrong).is_err());
        let mut wrong = value.clone();
        wrong["nftables"][3]["rule"]["expr"][1]["match"]["right"] = json!("mesh1");
        assert!(verify(&wrong).is_err());
        let mut wrong = value;
        wrong["nftables"][3]["rule"]["expr"][2]["match"]["right"] =
            json!({"prefix":{"addr":"10.0.0.0","len":24}});
        assert!(verify(&wrong).is_err());
    }

    #[test]
    fn an_interface_name_readback_requires_its_current_exact_index() {
        let (mut value, expected) = fixture();
        value["nftables"][3]["rule"]["expr"][0]["match"]["right"] = json!("mesh0");
        value["nftables"][4]["rule"]["expr"][0]["match"]["right"] = json!("7");
        let value = value.to_string();
        assert!(verify_local_delivery_json(&value, &expected, |name| {
            (name == "mesh0").then_some(7)
        })
        .is_ok());
        assert!(verify_local_delivery_json(&value, &expected, |_| Some(8)).is_err());
        assert!(verify_local_delivery_json(&value, &expected, |_| None).is_err());
    }
}
