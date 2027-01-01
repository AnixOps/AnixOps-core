//! Destination rewrites ([`config_core::redirect`]) applied to flows before
//! they are routed, and what the connection list says about them.

use std::net::SocketAddr;
use std::sync::Arc;

use config_core::redirect::{RedirectHost, RedirectTable, RedirectTo};
use config_core::routing::{RouteNetwork, RouteQuery};
use engine_outbound::sniff::HttpRequestHead;
use engine_outbound::TargetAddr;
use serde::Serialize;

use super::{Dispatcher, FlowOrigin};

/// A rewritten destination: the new one and the redirect line that chose it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RedirectSnapshot {
    pub destination: String,
    pub rule: String,
    /// The plugin whose approved line it is (`plugin_redirects`); absent for
    /// one of the user's `redirects`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plugin: Option<String>,
}

impl Dispatcher {
    /// Rewrites the destination of every matching flow before it is routed;
    /// see [`config_core::redirect`]. The rules then route the new
    /// destination alone: the sniffed host no longer applies to it. Managed
    /// mesh destinations retain their original address.
    pub fn with_redirects(mut self, redirects: RedirectTable) -> Self {
        self.redirects = Arc::new(redirects);
        self
    }

    /// The new destination of a flow a redirect line matches, with what the
    /// connection list shows and whether one of the user's own lines named a
    /// new host, or `None`.
    pub(super) fn redirect(
        &self,
        target: &TargetAddr,
        host: Option<&str>,
        origin: FlowOrigin<'_>,
        network: RouteNetwork,
        http: Option<&HttpRequestHead>,
    ) -> Option<(TargetAddr, RedirectSnapshot, bool)> {
        if self.redirects.is_empty() {
            return None;
        }
        let mut query = match target {
            TargetAddr::Ip(addr) => RouteQuery::ip(addr.ip()),
            TargetAddr::Domain(domain, _) => RouteQuery::domain(domain.clone()),
        }
        .with_port(target.port())
        .with_network(network)
        .with_source(origin.source.address, origin.source.in_port)
        .with_source_port(origin.source.port);
        if query.domain.is_none() {
            query.domain = host.map(str::to_string);
        }
        query.process = origin.process.map(str::to_string);
        if let Some(http) = http {
            query.user_agent.clone_from(&http.user_agent);
            query.url.clone_from(&http.url);
        }
        let rule = self.redirects.find(&query)?;
        let user_host = rule.plugin.is_none() && rule.to.host != RedirectHost::Keep;
        let new = redirected_target(target, &rule.to);
        let snapshot = RedirectSnapshot {
            destination: new.to_string(),
            rule: rule.to_string(),
            plugin: rule.plugin.clone(),
        };
        Some((new, snapshot, user_host))
    }
}

fn redirected_target(target: &TargetAddr, to: &RedirectTo) -> TargetAddr {
    let port = to.port.unwrap_or_else(|| target.port());
    match (&to.host, target) {
        (RedirectHost::Ip(ip), _) => TargetAddr::Ip(SocketAddr::new(*ip, port)),
        (RedirectHost::Domain(domain), _) => TargetAddr::Domain(domain.clone(), port),
        (RedirectHost::Keep, TargetAddr::Ip(addr)) => {
            TargetAddr::Ip(SocketAddr::new(addr.ip(), port))
        }
        (RedirectHost::Keep, TargetAddr::Domain(domain, _)) => {
            TargetAddr::Domain(domain.clone(), port)
        }
    }
}
