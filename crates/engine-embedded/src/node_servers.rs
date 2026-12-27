//! Which proxy nodes hand their targets to a server on this computer (another
//! proxy program at `127.0.0.1:7890`, say).
//!
//! Such a server dials from this computer, so a flow of a device using the
//! LAN share that goes to such a node gets the target check of a DIRECT one
//! (see [`crate::lan_guard`]).
//!
//! A node is on this computer only when every server of its chain is: its own
//! `server` setting and those of its `via`s. A node reached through a remote
//! `via` names the loopback of that `via`, not ours; a loopback node through a
//! local `via` is ours. `direct` layers have no server; any other layer
//! without a `server` string (a mesh network, an outbound type of another
//! build) counts as elsewhere.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::config::{OutboundConfig, RuntimeConfig, Via};
use crate::lan_guard;

/// The most layers of a chain; config building rejects longer ones.
const MAX_VIA_CHAIN: usize = node_import::MAX_VIA_CHAIN;

/// The server hosts of a config's nodes. The default knows none.
#[derive(Default)]
pub(crate) struct NodeServers {
    /// Of the top-level `outbound`.
    single: Option<Vec<String>>,
    /// Of the `routing.outbounds`, by id.
    nodes: BTreeMap<String, Vec<String>>,
}

impl NodeServers {
    pub(crate) fn from_config(config: &RuntimeConfig) -> Self {
        let routed = config.routing.as_ref().map(|routing| &routing.outbounds);
        Self {
            single: config
                .outbound
                .as_ref()
                .and_then(|outbound| chain_hosts(outbound, None)),
            nodes: routed
                .into_iter()
                .flatten()
                .filter_map(|(id, node)| Some((id.clone(), chain_hosts(node, routed)?)))
                .collect(),
        }
    }

    /// Whether the node `node` of `routing.outbounds` (`None`: the single
    /// `outbound`) hands targets to a server on this computer. Looked up for
    /// every call, since interfaces and DNS answers change.
    pub(crate) async fn on_this_computer(&self, node: Option<&str>) -> bool {
        let hosts = match node {
            Some(id) => self.nodes.get(id),
            None => self.single.as_ref(),
        };
        let Some(hosts) = hosts.filter(|hosts| !hosts.is_empty()) else {
            return false;
        };
        for host in hosts {
            if !is_this_computer(host).await {
                return false;
            }
        }
        true
    }
}

/// The server hosts from `node` to its outermost `via`, or `None` when a
/// layer other than `direct` names no server, or the chain names a missing
/// node or does not end. `routed` holds the nodes a `via` may name.
fn chain_hosts<'a>(
    node: &'a OutboundConfig,
    routed: Option<&'a BTreeMap<String, OutboundConfig>>,
) -> Option<Vec<String>> {
    let mut hosts = Vec::new();
    let mut layer = Some(node);
    for _ in 0..MAX_VIA_CHAIN {
        let Some(current) = layer else {
            break;
        };
        if current.kind != crate::direct::PROTOCOL {
            hosts.push(current.settings.get("server")?.as_str()?.to_string());
        }
        layer = match &current.via {
            None => None,
            Some(Via::Inline(via)) => Some(via),
            Some(Via::Node(id)) => Some(routed?.get(id)?),
        };
    }
    layer.is_none().then_some(hosts)
}

/// Whether dialing `host` reaches this computer, looked up the way the
/// dialers do. A name that cannot be looked up counts as this computer: that
/// only means the target check applies.
async fn is_this_computer(host: &str) -> bool {
    if lan_guard::is_local_name(host) {
        return true;
    }
    match engine_outbound::host_resolver::lookup(host, 0).await {
        Ok(found) => found.iter().any(|address| is_local_address(address.ip())),
        Err(_) => true,
    }
}

fn is_local_address(address: IpAddr) -> bool {
    let address = address.to_canonical();
    address.is_loopback() || address.is_unspecified() || lan_guard::is_own_address(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn servers(mut config: Value) -> NodeServers {
        config["schema_version"] = json!(1);
        config["profile_id"] = json!("t");
        let config = RuntimeConfig::from_json(config.to_string().as_bytes()).unwrap();
        NodeServers::from_config(&config)
    }

    fn node(server: &str) -> Value {
        json!({"type": "vless", "server": server, "port": 443})
    }

    fn via(server: &str, via: Value) -> Value {
        let mut node = node(server);
        node["via"] = via;
        node
    }

    fn check(servers: &NodeServers, node: Option<&str>) -> bool {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(servers.on_this_computer(node))
    }

    #[test]
    fn a_server_on_loopback_is_on_this_computer() {
        for server in [
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "0.0.0.0",
            "localhost",
            "proxy.localhost",
        ] {
            let servers = servers(json!({"outbound": node(server)}));
            assert!(check(&servers, None), "{server}");
        }
        for server in ["203.0.113.7", "192.0.2.77", "2001:db8::1"] {
            let servers = servers(json!({"outbound": node(server)}));
            assert!(!check(&servers, None), "{server}");
        }
    }

    #[test]
    fn a_server_on_an_interface_address_is_on_this_computer() {
        // The source address toward a documentation address; connecting a
        // UDP socket sends nothing. A host with no such route has no
        // address to test.
        let own = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|socket| {
            socket.connect("192.0.2.1:9")?;
            socket.local_addr()
        });
        let Ok(own) = own else {
            return;
        };
        let servers = servers(json!({"outbound": node(&own.ip().to_string())}));
        assert!(check(&servers, None), "{own}");
    }

    #[test]
    fn every_server_of_a_via_chain_has_to_be_local() {
        let servers = servers(json!({"routing": {
            "outbounds": {
                "local": node("127.0.0.1"),
                "remote": node("203.0.113.7"),
                "loopback-via-remote": via("127.0.0.1", json!("remote")),
                "loopback-via-local": via("127.0.0.1", json!("local")),
                "remote-via-local": via("203.0.113.7", json!("local")),
                "local-via-direct": via("127.0.0.1", json!({"type": "direct"})),
                "inline-remote": via("127.0.0.1", node("203.0.113.7")),
                "inline-local": via("127.0.0.1", node("::1")),
                "no-server": {"type": "other"},
                "via-no-server": via("127.0.0.1", json!("no-server")),
                "direct": {"type": "direct"},
                "missing": via("127.0.0.1", json!("nowhere")),
                "loop": via("127.0.0.1", json!("loop")),
            },
            "rules": ["FINAL,local"],
        }}));
        for id in [
            "local",
            "loopback-via-local",
            "local-via-direct",
            "inline-local",
        ] {
            assert!(check(&servers, Some(id)), "{id}");
        }
        for id in [
            "remote",
            "loopback-via-remote",
            "remote-via-local",
            "inline-remote",
            "no-server",
            "via-no-server",
            "direct",
            "missing",
            "loop",
            "nowhere",
        ] {
            assert!(!check(&servers, Some(id)), "{id}");
        }
        // No single outbound in a routed config.
        assert!(!check(&servers, None));
    }
}
