//! The extra fields of the connection list and the `connection_details`
//! switches (`docs/architecture/connection-details.md`): where a connection
//! came from, the destination address and where it lies, and the decision
//! trace. The process fields are checked with a real local socket in
//! `tests/local_proxy.rs`.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use config_core::routing::{PolicyGroupSpec, RoutingSpec};
use config_core::rule_set::{BareDomain, RuleSet, RuleSetBuilder};
use engine_embedded::connections::{Dispatcher, FlowOrigin, Mode};
use engine_embedded::control;
use engine_embedded::lan_guard::LanPeer;
use engine_embedded::routing::{DomainResolver, FlowSource, RoutedOutbound};
use engine_outbound::{BoxFuture, BoxStream, TargetAddr, TcpOutbound};
use serde_json::{json, Value};

/// Accepts every connection without dialing.
struct Accept(&'static str);

impl TcpOutbound for Accept {
    fn protocol(&self) -> &'static str {
        self.0
    }

    fn connect<'a>(&'a self, _target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async {
            let (client, _server) = tokio::io::duplex(64);
            Ok(Box::new(client) as BoxStream)
        })
    }
}

/// Resolves every name to one address.
struct Fixed(IpAddr);

impl DomainResolver for Fixed {
    fn resolve<'a>(&'a self, _domain: &'a str) -> BoxFuture<'a, io::Result<IpAddr>> {
        let address = self.0;
        Box::pin(async move { Ok(address) })
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn ip(address: &str) -> TargetAddr {
    TargetAddr::Ip(address.parse().unwrap())
}

fn name(host: &str) -> TargetAddr {
    TargetAddr::Domain(host.to_string(), 443)
}

fn list(text: &str) -> RuleSet {
    RuleSetBuilder::parse_list(text, BareDomain::Suffix)
        .0
        .build()
}

/// A routed dispatcher with one node, `hk-1`, a select group `Proxy` over it,
/// the given rules and rule sets, and a resolver that answers 198.51.100.7.
fn dispatcher(rules: &[&str], sets: &[(&str, &str)]) -> Dispatcher {
    let spec = RoutingSpec {
        rules: rules.iter().map(|rule| rule.to_string()).collect(),
        groups: vec![PolicyGroupSpec {
            id: "Proxy".to_string(),
            kind: "select".to_string(),
            members: vec!["hk-1".to_string()],
            ..PolicyGroupSpec::default()
        }],
    };
    let nodes = BTreeMap::from([(
        "hk-1".to_string(),
        Arc::new(Accept("test-node")) as Arc<dyn TcpOutbound>,
    )]);
    let sets = sets
        .iter()
        .map(|(name, text)| (name.to_string(), list(text)))
        .collect();
    let routed = RoutedOutbound::with_rule_sets(&spec, Arc::new(Accept("direct")), nodes, sets)
        .unwrap()
        .with_resolver(Arc::new(Fixed("198.51.100.7".parse().unwrap())));
    Dispatcher::routed(Arc::new(routed))
}

fn control_json(dispatcher: &Dispatcher, request: &str) -> Value {
    serde_json::from_slice(&control::handle(dispatcher, request.as_bytes()).unwrap()).unwrap()
}

/// The open connection to `destination` as the `connections` command lists it.
fn listed(dispatcher: &Dispatcher, destination: &str) -> Value {
    let list = control_json(dispatcher, r#"{"cmd":"connections"}"#);
    list["active"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connection| connection["destination"] == destination)
        .unwrap_or_else(|| panic!("no connection to {destination}: {list}"))
        .clone()
}

#[test]
fn the_switches_start_off_and_are_set_independently() {
    let dispatcher = dispatcher(&["FINAL,DIRECT"], &[]);
    let off = json!({ "process": false, "route_trace": false });
    assert_eq!(
        control_json(&dispatcher, r#"{"cmd":"connection_details"}"#),
        off
    );
    assert!(!dispatcher.wants_process());

    // An empty request changes nothing and answers the switches.
    assert_eq!(
        control_json(&dispatcher, r#"{"cmd":"set_connection_details"}"#),
        off
    );
    assert_eq!(
        control_json(
            &dispatcher,
            r#"{"cmd":"set_connection_details","process":true}"#
        ),
        json!({ "process": true, "route_trace": false })
    );
    assert!(dispatcher.wants_process());
    assert_eq!(
        control_json(
            &dispatcher,
            r#"{"cmd":"set_connection_details","route_trace":true}"#
        ),
        json!({ "process": true, "route_trace": true })
    );
    assert_eq!(
        control_json(
            &dispatcher,
            r#"{"cmd":"set_connection_details","process":false}"#
        ),
        json!({ "process": false, "route_trace": true })
    );
    assert!(!dispatcher.wants_process());
    assert_eq!(
        control_json(&dispatcher, r#"{"cmd":"connection_details"}"#),
        json!({ "process": false, "route_trace": true })
    );

    // A flow without a routing config has the switches too.
    let single = Dispatcher::single(Arc::new(Accept("direct")));
    assert!(!single.wants_process());
    single.set_connection_details(Some(true), None);
    assert!(single.wants_process());
    assert_eq!(single.connection_details(), (true, false));
}

#[test]
fn wants_process_follows_the_rules_without_the_switch() {
    let plain = dispatcher(&["FINAL,DIRECT"], &[]);
    assert!(!plain.wants_process());
    let by_process = dispatcher(&["PROCESS-NAME,curl,hk-1", "FINAL,DIRECT"], &[]);
    assert!(by_process.wants_process());
    // As before, only the rule mode asks for a name the rules would use.
    by_process.set_mode(Mode::Global);
    assert!(!by_process.wants_process());
    by_process.set_connection_details(Some(true), None);
    assert!(by_process.wants_process());
}

#[test]
fn source_tells_this_computer_from_a_lan_device() {
    runtime().block_on(async {
        let dispatcher = dispatcher(&["DOMAIN-SUFFIX,example.test,hk-1", "FINAL,DIRECT"], &[]);
        let local = dispatcher
            .connect_flow(&name("local.example.test"), None)
            .await
            .unwrap();

        let phone = FlowOrigin {
            process: Some("LAN 192.168.1.23"),
            source: FlowSource {
                address: Some("192.168.1.23".parse().unwrap()),
                in_port: Some(8899),
                port: Some(50000),
            },
            lan_peer: Some(LanPeer {
                via: "192.168.1.5".parse().unwrap(),
                share_port: 8899,
                block_private_networks: false,
            }),
            ..FlowOrigin::default()
        };
        let lan = dispatcher
            .connect_origin_flow(&name("phone.example.test"), None, phone, None)
            .await
            .unwrap();

        let local_entry = listed(&dispatcher, "local.example.test:443");
        assert_eq!(local_entry["source"], json!({ "kind": "local" }));
        let lan_entry = listed(&dispatcher, "phone.example.test:443");
        // The address alone while no name is known; the old label stays.
        assert_eq!(
            lan_entry["source"],
            json!({ "kind": "lan", "address": "192.168.1.23" })
        );
        assert_eq!(lan_entry["process"], "LAN 192.168.1.23");

        // `set_devices` names the address; the name is kept as stored.
        let changed = control_json(
            &dispatcher,
            r#"{"cmd":"set_devices","devices":{"192.168.1.23":"Phone"}}"#,
        );
        assert_eq!(changed["changed"], true);
        let named = dispatcher
            .connect_origin_flow(&name("again.example.test"), None, phone, None)
            .await
            .unwrap();
        assert_eq!(
            listed(&dispatcher, "again.example.test:443")["source"],
            json!({ "kind": "lan", "address": "192.168.1.23", "device": "phone" })
        );
        drop((local, lan, named));
    });
}

#[test]
fn remote_ip_and_geo_come_from_what_the_engine_knows() {
    runtime().block_on(async {
        let dispatcher = dispatcher(
            &["IP-CIDR,203.0.113.0/24,REJECT", "FINAL,hk-1"],
            &[
                ("geoip-us", "IP-CIDR,198.51.100.0/24"),
                ("geoip-cn", "IP-CIDR,198.51.100.0/24"),
                ("asn-13335", "IP-CIDR,198.51.100.0/25"),
            ],
        );

        // An address target is its own remote address; the sets name its
        // country (the first by name, `cn` before `us`) and AS number.
        let _a = dispatcher
            .connect_flow(&ip("198.51.100.9:443"), None)
            .await
            .unwrap();
        let entry = listed(&dispatcher, "198.51.100.9:443");
        assert_eq!(entry["remote_ip"], "198.51.100.9");
        assert_eq!(
            entry["remote_geo"],
            json!({ "country": "CN", "asn": 13335 })
        );

        // Outside the AS set only the country is known.
        let _b = dispatcher
            .connect_flow(&ip("198.51.100.200:443"), None)
            .await
            .unwrap();
        let entry = listed(&dispatcher, "198.51.100.200:443");
        assert_eq!(entry["remote_geo"], json!({ "country": "CN" }));

        // No set holds it: the address is known, where it lies is not.
        let _c = dispatcher
            .connect_flow(&ip("192.0.2.1:443"), None)
            .await
            .unwrap();
        let entry = listed(&dispatcher, "192.0.2.1:443");
        assert_eq!(entry["remote_ip"], "192.0.2.1");
        assert!(entry.get("remote_geo").is_none(), "{entry}");

        // A name the IP rule resolved for the decision gets the address.
        let _d = dispatcher
            .connect_flow(&name("site.example.test"), None)
            .await
            .unwrap();
        let entry = listed(&dispatcher, "site.example.test:443");
        assert_eq!(entry["remote_ip"], "198.51.100.7");
        assert_eq!(
            entry["remote_geo"],
            json!({ "country": "CN", "asn": 13335 })
        );
    });
}

#[test]
fn a_name_sent_to_a_proxy_unresolved_has_no_remote_ip() {
    runtime().block_on(async {
        let dispatcher = dispatcher(&["DOMAIN-SUFFIX,example.test,hk-1", "FINAL,DIRECT"], &[]);
        let _stream = dispatcher
            .connect_flow(&name("www.example.test"), None)
            .await
            .unwrap();
        let entry = listed(&dispatcher, "www.example.test:443");
        assert_eq!(entry["outbound"], "hk-1");
        assert!(entry.get("remote_ip").is_none(), "{entry}");
        assert!(entry.get("remote_geo").is_none(), "{entry}");
    });
}

const TRACED_RULES: [&str; 4] = [
    "DOMAIN-SUFFIX,blocked.test,REJECT",
    "IP-CIDR,203.0.113.0/24,REJECT,no-resolve",
    "DOMAIN-SUFFIX,example.test,Proxy",
    "FINAL,DIRECT",
];

#[test]
fn the_route_trace_is_kept_only_while_its_switch_is_on() {
    runtime().block_on(async {
        let dispatcher = dispatcher(&TRACED_RULES, &[]);
        let _before = dispatcher
            .connect_flow(&name("before.example.test"), None)
            .await
            .unwrap();
        control_json(
            &dispatcher,
            r#"{"cmd":"set_connection_details","route_trace":true}"#,
        );
        let _after = dispatcher
            .connect_flow(&name("after.example.test"), None)
            .await
            .unwrap();
        // Connections opened before the switch have none.
        assert!(listed(&dispatcher, "before.example.test:443")
            .get("route_trace")
            .is_none());

        let trace = listed(&dispatcher, "after.example.test:443")["route_trace"].clone();
        assert_eq!(
            trace,
            json!({
                "mode": "rule",
                "checked": [{
                    "index": 1,
                    "rule": "IP-CIDR,203.0.113.0/24,no-resolve",
                    "result": "skipped_no_address",
                }],
                "checked_total": 1,
                // The blocked.test rule came before the match and was not tried.
                "skipped_by_index": 1,
                "matched": { "index": 2, "rule": "DOMAIN-SUFFIX,example.test" },
                "groups": [{
                    "group": "Proxy",
                    "kind": "select",
                    "picked": "hk-1",
                    "reason": "selected",
                }],
                "outbound": "hk-1",
            })
        );

        control_json(
            &dispatcher,
            r#"{"cmd":"set_connection_details","route_trace":false}"#,
        );
        let _off = dispatcher
            .connect_flow(&name("off.example.test"), None)
            .await
            .unwrap();
        assert!(listed(&dispatcher, "off.example.test:443")
            .get("route_trace")
            .is_none());
    });
}

#[test]
fn the_trace_of_final_has_a_null_index_and_no_groups() {
    runtime().block_on(async {
        let dispatcher = dispatcher(&TRACED_RULES, &[]);
        dispatcher.set_connection_details(None, Some(true));
        let _stream = dispatcher
            .connect_flow(&name("elsewhere.test"), None)
            .await
            .unwrap();
        let trace = listed(&dispatcher, "elsewhere.test:443")["route_trace"].clone();
        assert!(trace["matched"]["index"].is_null(), "{trace}");
        assert_eq!(trace["matched"]["rule"], "FINAL");
        assert_eq!(trace["groups"], json!([]));
        assert_eq!(trace["outbound"], "DIRECT");
        // Both domain rules were passed over by the index; the address
        // rule was passed over for lack of an address.
        assert_eq!(trace["skipped_by_index"], 2);
        assert_eq!(trace["checked_total"], 1);
        assert_eq!(trace["checked"][0]["result"], "skipped_no_address");
    });
}

#[test]
fn global_and_direct_modes_trace_the_mode_without_rules() {
    runtime().block_on(async {
        let dispatcher = dispatcher(&TRACED_RULES, &[]);
        dispatcher.set_connection_details(None, Some(true));

        dispatcher.set_mode(Mode::Global);
        let _global = dispatcher
            .connect_flow(&name("global.example.test"), None)
            .await
            .unwrap();
        let trace = listed(&dispatcher, "global.example.test:443")["route_trace"].clone();
        assert_eq!(trace["mode"], "global");
        assert!(trace.get("checked").is_none(), "{trace}");
        assert!(trace.get("checked_total").is_none(), "{trace}");
        assert!(trace.get("matched").is_none(), "{trace}");
        assert_eq!(trace["groups"][0]["group"], "Proxy");
        assert_eq!(trace["groups"][0]["picked"], "hk-1");
        assert_eq!(trace["outbound"], "hk-1");

        dispatcher.set_mode(Mode::Direct);
        let _direct = dispatcher
            .connect_flow(&name("direct.example.test"), None)
            .await
            .unwrap();
        let trace = listed(&dispatcher, "direct.example.test:443")["route_trace"].clone();
        assert_eq!(trace["mode"], "direct");
        assert!(trace.get("checked").is_none(), "{trace}");
        assert_eq!(trace["groups"], json!([]));
        assert_eq!(trace["outbound"], "DIRECT");
    });
}

#[test]
fn connections_without_the_new_data_serialize_as_before() {
    runtime().block_on(async {
        let dispatcher = Dispatcher::single(Arc::new(Accept("test-echo")));
        let _stream = dispatcher
            .connect_flow(&name("www.example.test"), None)
            .await
            .unwrap();
        let entry = listed(&dispatcher, "www.example.test:443");
        for absent in [
            "process",
            "process_path",
            "pid",
            "remote_ip",
            "remote_geo",
            "route_trace",
            "redirect",
        ] {
            assert!(entry.get(absent).is_none(), "{absent}: {entry}");
        }
        assert_eq!(entry["source"], json!({ "kind": "local" }));
    });
}
