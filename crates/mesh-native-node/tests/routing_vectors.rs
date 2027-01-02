//! The routing messages, signatures, cost formula and feasibility condition
//! against their reference cases (V14 and V20).
#![cfg(feature = "routing")]

use mesh_native_graph::Prefix;
use mesh_native_node::routing::{
    advertise_digest, feasible, link_cost, startup_seqno, Item, LinkCarrier, Message, Subject,
    Update,
};

const CASES: &str = include_str!("vectors/routing.tsv");

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(hex: &str) -> [u8; N] {
    bytes(hex).try_into().unwrap()
}

fn rows(kind: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
    CASES
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(move |fields| fields[0] == kind)
        .map(|fields| fields[1..].to_vec())
}

fn number<T: std::str::FromStr>(text: &str) -> T {
    text.parse().ok().unwrap()
}

fn list(nodes: &[u32]) -> String {
    let nodes: Vec<String> = nodes.iter().map(u32::to_string).collect();
    nodes.join(",")
}

fn item(item: &Item, network: &[u8; 16], key: &[u8; 32]) -> String {
    match item {
        Item::Node {
            seqno,
            metric,
            hops,
            node,
        } => format!("N:{seqno}:{metric}:{hops}:{node}"),
        Item::Summary {
            seqno,
            metric,
            hops,
            origin,
            prefix,
        } => format!("S:{seqno}:{metric}:{hops}:{origin}:{}", prefix.prefix_len()),
        Item::Announce(held) => {
            let verdict = if held.verify(network, key) {
                "ok"
            } else {
                "bad"
            };
            let (origin, seqno, ts) = (held.origin, held.seqno, held.ts);
            match held.subject {
                Subject::Node { .. } => format!("A3:{origin}:{seqno}:{ts}:{verdict}"),
                Subject::Summary(prefix) => {
                    format!("A4:{origin}:{seqno}:{ts}:{}:{verdict}", prefix.prefix_len())
                }
            }
        }
    }
}

fn update(update: &Update, network: &[u8; 16], key: &[u8; 32]) -> String {
    let mut reading = format!(
        "U:{}:{}:{}",
        u8::from(update.full),
        u8::from(update.last),
        update.interval_s
    );
    for entry in &update.items {
        reading.push('|');
        reading.push_str(&item(entry, network, key));
    }
    reading
}

fn reading(message: &Message, network: &[u8; 16], key: &[u8; 32]) -> String {
    match message {
        Message::Probe { seq, tx_us } => format!("P:{seq}:{tx_us}"),
        Message::ProbeAck {
            seq,
            tx_us,
            load,
            transit,
        } => format!("K:{seq}:{tx_us}:{load}:{}", u8::from(*transit)),
        Message::Update(sent) => update(sent, network, key),
        Message::Request {
            summaries,
            announcements,
            nodes,
        } => format!(
            "R:{}:{}:{}",
            u8::from(*summaries),
            u8::from(*announcements),
            list(nodes)
        ),
        Message::SeqnoRequest {
            node,
            seqno,
            hop_count,
        } => format!("Q:{node}:{seqno}:{hop_count}"),
        Message::TraceReq(trace) => format!(
            "T:{}:{}:{}:{}:{}",
            trace.trace_id,
            trace.origin,
            trace.target,
            trace.ttl,
            list(&trace.nodes)
        ),
        Message::TraceResp {
            trace_id,
            origin,
            nodes,
        } => format!("V:{trace_id}:{origin}:{}", list(nodes)),
    }
}

#[test]
fn messages_and_signatures_read_as_the_reference_says() {
    let key = rows("key").next().unwrap();
    let (network, public): ([u8; 16], [u8; 32]) = (array(key[0]), array(key[1]));
    let mut checked = 0;
    for row in rows("message") {
        let [name, hex, expected]: [&str; 3] = row.try_into().unwrap();
        let body = bytes(hex);
        let decoded = Message::decode(&body);
        let actual = decoded
            .as_ref()
            .map_or("drop".to_owned(), |m| reading(m, &network, &public));
        assert_eq!(actual, expected, "{name}");
        // A canonical message encodes back to itself.
        if let Some(message) = decoded.filter(|_| name != "ack-reserved-flags") {
            assert_eq!(message.encode(), body, "{name}");
        }
        checked += 1;
    }
    assert_eq!(checked, 36);
}

#[test]
fn digests_costs_feasibility_and_starting_seqnos_match() {
    for row in rows("digest") {
        let prefixes: Vec<Prefix> = row[0]
            .split(',')
            .filter(|hex| !hex.is_empty())
            .map(|hex| Prefix::decode(&array(hex)).unwrap())
            .collect();
        assert_eq!(advertise_digest(&prefixes), array(row[1]), "{}", row[0]);
    }
    for row in rows("cost") {
        let carrier = match row[3] {
            "udp" => LinkCarrier::Udp,
            "quic" => LinkCarrier::Quic,
            "tcp" => LinkCarrier::Tcp,
            _ => LinkCarrier::Relay,
        };
        let cost = link_cost(
            number(row[0]),
            number(row[1]),
            number(row[2]),
            carrier,
            number(row[4]),
        );
        assert_eq!(cost, number::<u16>(row[5]), "{row:?}");
    }
    for row in rows("feasible") {
        let distance = row[0]
            .split_once(':')
            .map(|(seqno, metric)| (number(seqno), number(metric)));
        let actual = feasible(distance, number(row[1]), number(row[2]));
        assert_eq!(actual, row[3] == "1", "{row:?}");
    }
    for row in rows("start") {
        assert_eq!(startup_seqno(number(row[0])), number::<u16>(row[1]));
    }
}
