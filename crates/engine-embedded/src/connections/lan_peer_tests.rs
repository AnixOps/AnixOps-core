use super::*;
use crate::config::RuntimeConfig;
use config_core::redirect::RedirectTable;
use config_core::routing::{PolicyGroupSpec, RoutingSpec};
use serde_json::{json, Value};

/// Accepts every connection without dialing, recording the target.
struct Record {
    protocol: &'static str,
    seen: Mutex<Vec<String>>,
}

impl Record {
    fn new(protocol: &'static str) -> Arc<Self> {
        Arc::new(Self {
            protocol,
            seen: Mutex::default(),
        })
    }

    fn seen(&self) -> Vec<String> {
        lock(&self.seen).clone()
    }
}

impl TcpOutbound for Record {
    fn protocol(&self) -> &'static str {
        self.protocol
    }

    fn connect<'a>(&'a self, target: &'a TargetAddr) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            lock(&self.seen).push(target.to_string());
            let (client, _server) = tokio::io::duplex(64);
            Ok(Box::new(client) as BoxStream)
        })
    }
}

/// A `dns` section that answers from a fixed table.
struct Names;

impl DomainResolver for Names {
    fn resolve<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, io::Result<IpAddr>> {
        Box::pin(async move {
            match domain {
                // DNS rebinding: a public-looking name that answers loopback.
                "rebind.example" => Ok("127.0.0.1".parse().unwrap()),
                "docker.example" => Ok("::ffff:127.0.0.2".parse().unwrap()),
                "printer.example" => Ok("192.168.213.40".parse().unwrap()),
                "public.example" => Ok("203.0.113.50".parse().unwrap()),
                _ => Err(io::Error::new(io::ErrorKind::NotFound, "no such name")),
            }
        })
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

fn name(name: &str, port: u16) -> TargetAddr {
    TargetAddr::Domain(name.to_string(), port)
}

/// A phone at 192.168.1.23 that reached the share on 192.168.1.5.
fn phone(block_private_networks: bool) -> FlowOrigin<'static> {
    FlowOrigin {
        process: Some("LAN 192.168.1.23"),
        process_path: None,
        pid: None,
        source: FlowSource {
            address: Some("192.168.1.23".parse().unwrap()),
            in_port: Some(8899),
            port: Some(50000),
        },
        lan_peer: Some(LanPeer {
            via: "192.168.1.5".parse().unwrap(),
            share_port: 8899,
            block_private_networks,
        }),
    }
}

fn with_names(dispatcher: Dispatcher) -> Dispatcher {
    Dispatcher {
        resolver: Some(Arc::new(Names)),
        ..dispatcher
    }
}

async fn connect(
    dispatcher: &Dispatcher,
    target: &TargetAddr,
    origin: FlowOrigin<'_>,
) -> io::Result<()> {
    dispatcher
        .connect_origin_flow(target, None, origin, None)
        .await
        .map(drop)
}

#[test]
fn devices_on_the_lan_never_reach_this_computer_through_direct() {
    runtime().block_on(async {
        let direct = Record::new(direct::PROTOCOL);
        let dispatcher = with_names(Dispatcher::single(direct.clone()));
        for target in [
            ip("127.0.0.1:6379"),
            ip("127.0.0.53:53"),
            ip("[::1]:2375"),
            ip("[::ffff:127.0.0.1]:8890"),
            ip("0.0.0.0:9477"),
            ip("169.254.169.254:80"),
            ip("[fe80::1]:80"),
            name("localhost", 8890),
            name("App.Localhost.", 3000),
            name("rebind.example", 6379),
            name("docker.example", 2375),
        ] {
            let error = connect(&dispatcher, &target, phone(false))
                .await
                .expect_err(&target.to_string());
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{target}");
        }
        assert!(direct.seen().is_empty(), "{:?}", direct.seen());
        let closed = dispatcher.tracker().connections().closed;
        assert_eq!(closed.len(), 11);
        assert!(closed
            .iter()
            .all(|connection| connection.error == Some(lan_guard::REFUSED)
                && connection.outbound == "DIRECT"));

        // Other devices on the network and the internet stay reachable;
        // a name is dialed at the address that was checked.
        connect(&dispatcher, &ip("192.168.213.40:80"), phone(false))
            .await
            .unwrap();
        connect(&dispatcher, &name("printer.example", 631), phone(false))
            .await
            .unwrap();
        connect(&dispatcher, &ip("93.184.216.34:443"), phone(false))
            .await
            .unwrap();
        assert_eq!(
            direct.seen(),
            [
                "192.168.213.40:80",
                "192.168.213.40:631",
                "93.184.216.34:443"
            ]
        );
    });
}

#[test]
fn names_resolved_by_the_system_are_checked_too() {
    runtime().block_on(async {
        let direct = Record::new(direct::PROTOCOL);
        // No `dns` section: the name goes to the system resolver, as the
        // DIRECT outbound would send it.
        let dispatcher = Dispatcher::single(direct.clone());
        let error = connect(&dispatcher, &name("127.0.0.1", 6379), phone(false))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let error = connect(&dispatcher, &name("localhost", 6379), phone(false))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(direct.seen().is_empty(), "{:?}", direct.seen());
    });
}

#[test]
fn the_direct_mode_is_checked_like_a_direct_rule() {
    runtime().block_on(async {
        let node = Record::new("vless");
        let direct = Record::new(direct::PROTOCOL);
        let dispatcher = with_names(Dispatcher::single(node.clone()).with_direct(direct.clone()));
        dispatcher.set_mode(Mode::Direct);
        let error = connect(&dispatcher, &ip("127.0.0.1:6379"), phone(false))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(direct.seen().is_empty());

        // Through a node whose server is elsewhere (none is known here) the
        // far side resolves and dials: not this computer, so nothing is
        // refused.
        dispatcher.set_mode(Mode::Rule);
        connect(&dispatcher, &ip("127.0.0.1:6379"), phone(false))
            .await
            .unwrap();
        assert_eq!(node.seen(), ["127.0.0.1:6379"]);
    });
}

#[test]
fn this_computers_own_programs_keep_reaching_loopback() {
    runtime().block_on(async {
        let direct = Record::new(direct::PROTOCOL);
        let dispatcher = with_names(Dispatcher::single(direct.clone()));
        connect(&dispatcher, &ip("127.0.0.1:6379"), FlowOrigin::default())
            .await
            .unwrap();
        connect(&dispatcher, &name("localhost", 8890), FlowOrigin::default())
            .await
            .unwrap();
        assert_eq!(direct.seen(), ["127.0.0.1:6379", "localhost:8890"]);
    });
}

#[test]
fn private_networks_are_refused_when_asked() {
    runtime().block_on(async {
        let direct = Record::new(direct::PROTOCOL);
        let dispatcher = with_names(Dispatcher::single(direct.clone()));
        for target in [ip("192.168.213.40:80"), name("printer.example", 631)] {
            let error = connect(&dispatcher, &target, phone(true))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{target}");
        }
        connect(&dispatcher, &ip("93.184.216.34:443"), phone(true))
            .await
            .unwrap();
        // The share itself, where the phone reached it (the setup page),
        // but no other port of that address.
        connect(&dispatcher, &ip("192.168.1.5:8899"), phone(true))
            .await
            .unwrap();
        let error = connect(&dispatcher, &ip("192.168.1.5:3000"), phone(true))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(direct.seen(), ["93.184.216.34:443", "192.168.1.5:8899"]);
    });
}

#[test]
fn a_redirect_to_a_new_host_is_the_users_choice() {
    runtime().block_on(async {
        let direct = Record::new(direct::PROTOCOL);
        let dispatcher = with_names(
            Dispatcher::single(direct.clone()).with_redirects(
                RedirectTable::parse(&[
                    "DOMAIN,api.example.com,127.0.0.1:3000",
                    "DOMAIN,rebind.example,:8080",
                ])
                .unwrap(),
            ),
        );
        connect(&dispatcher, &name("api.example.com", 443), phone(false))
            .await
            .unwrap();
        assert_eq!(direct.seen(), ["127.0.0.1:3000"]);
        // A line that keeps the host only moves the port: still checked.
        let error = connect(&dispatcher, &name("rebind.example", 443), phone(false))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(direct.seen(), ["127.0.0.1:3000"]);
    });
}

#[test]
fn a_direct_redirect_gives_a_lan_device_nothing_more() {
    runtime().block_on(async {
        let direct = Record::new(direct::PROTOCOL);
        let node = Record::new("vless");
        let dispatcher = with_names(
            Dispatcher::single(node.clone())
                .with_direct(direct.clone())
                .with_redirects(
                    RedirectTable::parse(&["DOMAIN,rebind.example,:8080,direct"]).unwrap(),
                ),
        );
        // The line keeps the host and now dials from here: checked.
        let error = connect(&dispatcher, &name("rebind.example", 443), phone(false))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(direct.seen().is_empty());
        assert!(node.seen().is_empty());
    });
}

/// The node servers of a config that has these fields.
fn node_servers(mut config: Value) -> NodeServers {
    config["schema_version"] = json!(1);
    config["profile_id"] = json!("t");
    let config = RuntimeConfig::from_json(config.to_string().as_bytes()).unwrap();
    NodeServers::from_config(&config)
}

fn server(address: &str) -> Value {
    json!({"type": "vless", "server": address, "port": 443})
}

/// One outbound whose server is at `address`, recorded by `node`.
fn single_node(node: &Arc<Record>, address: &str) -> Dispatcher {
    with_names(
        Dispatcher::single(node.clone())
            .with_node_servers(node_servers(json!({"outbound": server(address)}))),
    )
}

#[test]
fn a_node_on_this_computer_is_checked_like_direct() {
    runtime().block_on(async {
        for address in ["127.0.0.1", "localhost", "::1"] {
            let node = Record::new("vless");
            let dispatcher = single_node(&node, address);
            for target in [
                ip("127.0.0.1:6379"),
                ip("[::1]:2375"),
                ip("169.254.169.254:80"),
                ip("[fe80::1]:80"),
                name("localhost", 8890),
                name("rebind.example", 6379),
                name("docker.example", 2375),
            ] {
                let error = connect(&dispatcher, &target, phone(false))
                    .await
                    .expect_err(&target.to_string());
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{target}");
            }
            assert!(node.seen().is_empty(), "{:?}", node.seen());

            // The node gets the checked address, not the name.
            connect(&dispatcher, &name("public.example", 443), phone(false))
                .await
                .unwrap();
            connect(&dispatcher, &ip("192.168.213.40:80"), phone(false))
                .await
                .unwrap();
            assert_eq!(node.seen(), ["203.0.113.50:443", "192.168.213.40:80"]);
            let error = connect(&dispatcher, &name("printer.example", 631), phone(true))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);

            // This computer's own programs are not checked.
            connect(&dispatcher, &name("localhost", 8890), FlowOrigin::default())
                .await
                .unwrap();
            assert_eq!(node.seen().last().unwrap(), "localhost:8890");
        }
    });
}

#[test]
fn a_node_elsewhere_keeps_getting_names() {
    runtime().block_on(async {
        let node = Record::new("vless");
        let dispatcher = single_node(&node, "203.0.113.9");
        for target in [
            name("localhost", 8890),
            name("rebind.example", 6379),
            ip("127.0.0.1:6379"),
        ] {
            connect(&dispatcher, &target, phone(true)).await.unwrap();
        }
        dispatcher
            .connect_origin_flow(
                &ip("[2001:db8::1]:443"),
                Some("site.example"),
                phone(false),
                None,
            )
            .await
            .map(drop)
            .unwrap();
        assert_eq!(
            node.seen(),
            [
                "localhost:8890",
                "rebind.example:6379",
                "127.0.0.1:6379",
                "site.example:443"
            ]
        );
    });
}

#[test]
fn a_checked_ipv6_address_is_not_swapped_for_the_sniffed_name() {
    runtime().block_on(async {
        let node = Record::new("vless");
        let dispatcher = single_node(&node, "127.0.0.1");
        dispatcher
            .connect_origin_flow(
                &ip("[2001:db8::1]:443"),
                Some("site.example"),
                phone(false),
                None,
            )
            .await
            .map(drop)
            .unwrap();
        assert_eq!(node.seen(), ["[2001:db8::1]:443"]);
    });
}

#[test]
fn a_redirect_to_a_new_host_through_a_local_node_stays_exempt() {
    runtime().block_on(async {
        let node = Record::new("vless");
        let dispatcher = single_node(&node, "127.0.0.1").with_redirects(
            RedirectTable::parse(&["DOMAIN,api.example.com,127.0.0.1:3000"]).unwrap(),
        );
        connect(&dispatcher, &name("api.example.com", 443), phone(false))
            .await
            .unwrap();
        assert_eq!(node.seen(), ["127.0.0.1:3000"]);
    });
}

#[test]
fn routed_and_global_flows_look_up_the_node_picked() {
    runtime().block_on(async {
        let local = Record::new("vless");
        let remote = Record::new("vless");
        let direct = Record::new(direct::PROTOCOL);
        let spec = RoutingSpec {
            rules: vec![
                "DOMAIN,far.example,remote".to_string(),
                "FINAL,PROXY".to_string(),
            ],
            groups: vec![PolicyGroupSpec {
                id: "PROXY".to_string(),
                kind: "select".to_string(),
                members: vec!["local".to_string(), "remote".to_string()],
                ..PolicyGroupSpec::default()
            }],
        };
        let nodes = BTreeMap::from([
            ("local".to_string(), local.clone() as Arc<dyn TcpOutbound>),
            ("remote".to_string(), remote.clone() as Arc<dyn TcpOutbound>),
        ]);
        let routed = RoutedOutbound::new(&spec, direct.clone(), nodes)
            .unwrap()
            .with_resolver(Arc::new(Names));
        let dispatcher = Dispatcher::routed(Arc::new(routed)).with_node_servers(node_servers(
            json!({"routing": {
                "outbounds": {
                    "local": server("127.0.0.1"),
                    "remote": server("203.0.113.9"),
                },
                "rules": ["FINAL,local"],
            }}),
        ));
        for mode in [Mode::Rule, Mode::Global] {
            dispatcher.set_mode(mode);
            let error = connect(&dispatcher, &name("rebind.example", 6379), phone(false))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
        assert!(local.seen().is_empty(), "{:?}", local.seen());
        dispatcher.set_mode(Mode::Rule);
        connect(&dispatcher, &name("far.example", 443), phone(false))
            .await
            .unwrap();
        assert_eq!(remote.seen(), ["far.example:443"]);
    });
}

#[cfg(feature = "socks")]
#[test]
fn configs_tell_the_dispatcher_their_node_servers() {
    let local = json!({"type": "socks", "server": "127.0.0.1", "port": 1});
    let routed = json!({"schema_version": 1, "profile_id": "t", "routing": {
        "outbounds": {"local": local.clone()},
        "rules": ["FINAL,local"],
    }});
    let single = json!({"schema_version": 1, "profile_id": "t", "outbound": local});
    // A routed config and a single outbound take different construction
    // paths in the runtime.
    for config in [routed, single] {
        let engine = crate::EmbeddedRuntime::from_json(config.to_string().as_bytes()).unwrap();
        #[allow(irrefutable_let_patterns)]
        let crate::Engine::Stack(dispatcher) = &engine.engine
        else {
            panic!("a stack engine");
        };
        runtime().block_on(async {
            let error = connect(dispatcher, &ip("127.0.0.1:6379"), phone(false))
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            let closed = dispatcher.tracker().connections().closed;
            assert_eq!(closed[0].error, Some(lan_guard::REFUSED));
        });
    }
    // `build_dispatcher`, as the desktop local proxy calls it.
    let registry = crate::protocols::default_registry();
    let config = RuntimeConfig::from_json(
        br#"{"schema_version":1,"profile_id":"t",
            "outbound":{"type":"socks","server":"127.0.0.1","port":1}}"#,
    )
    .unwrap();
    let dispatcher = config
        .build_dispatcher(None, &registry, Arc::new(TcpDialer))
        .unwrap();
    runtime().block_on(async {
        let error = connect(&dispatcher, &ip("127.0.0.1:6379"), phone(false))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    });
}
