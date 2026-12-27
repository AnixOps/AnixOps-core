//! Staged mesh join (`mesh-status.md`, 暂存加入): a host that has to install
//! system routes before the mesh may claim them.
//!
//! `mesh_join` with `"staged": true` turns the mode on for the life of the
//! native tunnel. From then on `mesh_status` reports the confirmed scope as
//! `tunnel` and what widens it (a join, or a peer's announcement) as
//! `candidate`, until `mesh_confirm` or `mesh_abort` names its generation.
//! Flows to a candidate's ranges and intranet names are refused meanwhile.
//! Packets that never enter the tunnel are outside the engine's reach.
//!
//! The confirmed and declined scopes are the [`MeshScope`] of the adapter
//! lifecycle ([`crate::mesh_coexist`]).

use std::net::IpAddr;

use outbound_mesh::outbound::control::{Command, Request};
use outbound_mesh::IpNet;
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::{json, Value};

use super::capture::absorb;
use super::{MeshBinding, SLOT};
use crate::mesh_coexist::MeshScope;

/// What the staged mode says about an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// The mode is off, or the host confirmed the address.
    Open,
    /// The mesh routes it and the host has not confirmed it: refused.
    Awaiting,
    /// The host aborted it: it follows the rules.
    Declined,
}

/// Why `mesh_confirm` or `mesh_abort` was refused: error code and detail.
type Refused = (&'static str, &'static str);

/// What the host is asked to confirm: the whole scope its tunnel would carry.
#[derive(Clone, Debug, Default, PartialEq)]
struct Candidate {
    generation: u64,
    routes: Vec<IpNet>,
    /// The routes among them of the device managed networks, captured when
    /// confirmed.
    managed: Vec<IpNet>,
    addresses: Vec<String>,
    domains: Vec<String>,
    servers: Value,
}

/// A `tunnel` section: as last published, or as the engine has it now.
#[derive(Clone, Debug, Default)]
struct Tunnel {
    routes: Vec<IpNet>,
    domains: Vec<String>,
    addresses: Vec<String>,
    version: u64,
}

fn strings(value: Option<&Value>) -> Vec<String> {
    let items = value.and_then(Value::as_array).into_iter().flatten();
    items
        .filter_map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn texts(routes: &[IpNet]) -> Vec<String> {
    routes.iter().map(ToString::to_string).collect()
}

fn dns(servers: &Value, domains: &[String]) -> Value {
    if domains.is_empty() {
        Value::Null
    } else {
        json!({"servers": servers, "matchDomains": domains})
    }
}

fn under(name: &str, suffix: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let suffix = suffix.trim_end_matches('.').to_ascii_lowercase();
    !suffix.is_empty()
        && name
            .strip_suffix(suffix.as_str())
            .is_some_and(|head| head.is_empty() || head.ends_with('.'))
}

#[derive(Clone, Debug, Default)]
pub(super) struct Stage {
    on: bool,
    confirmed: MeshScope,
    /// Aborted: neither proposed again nor blocked until the next
    /// `mesh_join`.
    declined: MeshScope,
    candidate: Option<Candidate>,
    /// Networks the candidate's staged joins started: an abort leaves them.
    joined: Vec<String>,
    generation: u64,
    published: Tunnel,
}

impl Stage {
    pub(super) fn verdict(&self, address: IpAddr) -> Verdict {
        let covers = |scope: &MeshScope| scope.ranges.iter().any(|net| net.contains(address));
        if !self.on || covers(&self.confirmed) {
            Verdict::Open
        } else if covers(&self.declined) {
            Verdict::Declined
        } else {
            Verdict::Awaiting
        }
    }

    /// Whether the pending candidate would claim `address`.
    pub(super) fn holds(&self, address: IpAddr) -> bool {
        self.candidate.as_ref().is_some_and(|candidate| {
            candidate.routes.iter().any(|net| net.contains(address))
                && self.verdict(address) == Verdict::Awaiting
        })
    }

    /// Whether `name` is an intranet name only the candidate would answer.
    pub(super) fn holds_domain(&self, name: &str) -> bool {
        self.candidate.as_ref().is_some_and(|candidate| {
            let new = candidate.domains.iter();
            new.filter(|suffix| !self.confirmed.suffixes.contains(suffix))
                .any(|suffix| under(name, suffix))
        })
    }

    /// The `routes` a publication lets the host install.
    pub(super) fn admitted(&self, routes: &[IpNet]) -> Vec<IpNet> {
        let mut admitted = routes.to_vec();
        if self.on {
            admitted.retain(|net| self.confirms(net));
        }
        admitted
    }

    fn confirms(&self, net: &IpNet) -> bool {
        self.confirmed.ranges.iter().any(|range| range.covers(net))
    }

    /// Turns the mode on, keeping what the host was told before as confirmed;
    /// returns whether it was on already.
    fn begin(&mut self) -> bool {
        let was_on = std::mem::replace(&mut self.on, true);
        if !was_on {
            self.confirmed = MeshScope {
                ranges: self.published.routes.clone(),
                suffixes: self.published.domains.clone(),
            };
        }
        self.declined = MeshScope::default();
        was_on
    }

    /// Splits the `tunnel` of a `mesh_status` answer into the confirmed
    /// `tunnel` and the pending `candidate`. An answer without one (an error)
    /// is left alone, as is every answer while the mode is off.
    pub(super) fn publish(&mut self, answer: &mut Value, managed: &[IpNet]) {
        let Some(tunnel) = answer.get_mut("tunnel").and_then(Value::as_object_mut) else {
            return;
        };
        let routes = strings(tunnel.get("routes"));
        let live = Tunnel {
            routes: routes
                .iter()
                .filter_map(|text| IpNet::parse(text))
                .collect(),
            domains: strings(tunnel.get("dns").and_then(|dns| dns.get("matchDomains"))),
            addresses: strings(tunnel.get("addresses")),
            version: tunnel
                .get("routesVersion")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        };
        if !self.on {
            self.published = live;
            return;
        }
        let servers = tunnel.get("dns").and_then(|dns| dns.get("servers"));
        let servers = servers.cloned().unwrap_or(Value::Null);
        self.narrow(&live);
        let confirmed_dns = dns(&servers, &self.published.domains);
        self.propose(&live, managed, servers);
        tunnel.insert("routes".to_owned(), json!(texts(&self.published.routes)));
        tunnel.insert("addresses".to_owned(), json!(self.published.addresses));
        tunnel.insert("routesVersion".to_owned(), json!(self.published.version));
        tunnel.insert("dns".to_owned(), confirmed_dns);
        answer["candidate"] = self.candidate_json();
    }

    /// Replaces the candidate with what `live` would widen the scope to,
    /// under a new generation when that differs.
    fn propose(&mut self, live: &Tunnel, managed: &[IpNet], servers: Value) {
        let declined = |net: &IpNet| self.declined.ranges.iter().any(|range| range.covers(net));
        let mut routes = live.routes.clone();
        routes.retain(|net| self.confirms(net) || !declined(net));
        let mut domains = live.domains.clone();
        domains.retain(|name| !self.declined.suffixes.contains(name));
        let widens = routes.iter().any(|net| !self.confirms(net))
            || domains
                .iter()
                .any(|name| !self.confirmed.suffixes.contains(name));
        if !widens {
            self.candidate = None;
            self.joined.clear();
            return;
        }
        let mut next = Candidate {
            generation: self.generation,
            managed: managed
                .iter()
                .filter(|net| routes.contains(net))
                .copied()
                .collect(),
            routes,
            addresses: live.addresses.clone(),
            domains,
            servers,
        };
        if self.candidate.as_ref() != Some(&next) {
            self.generation += 1;
            next.generation = self.generation;
            self.candidate = Some(next);
        }
    }

    /// Publishes the confirmed part of `live`, counting `routesVersion` on
    /// from what the host saw before.
    fn narrow(&mut self, live: &Tunnel) {
        let mut next = live.clone();
        next.routes.retain(|net| self.confirms(net));
        next.domains
            .retain(|name| self.confirmed.suffixes.contains(name));
        next.addresses.retain(|text| {
            IpNet::parse(text).is_some_and(|net| {
                let address = net.address();
                self.confirmed.ranges.iter().any(|r| r.contains(address))
            })
        });
        let same = next.routes == self.published.routes
            && next.domains == self.published.domains
            && next.addresses == self.published.addresses;
        next.version = self.published.version + u64::from(!same);
        self.published = next;
    }

    fn candidate_json(&self) -> Value {
        self.candidate.as_ref().map_or(Value::Null, |candidate| {
            json!({
                "generation": candidate.generation,
                "routes": texts(&candidate.routes),
                "addresses": candidate.addresses,
                "dns": dns(&candidate.servers, &candidate.domains),
            })
        })
    }

    /// The pending candidate, when it is the one of `generation`.
    fn pending(&self, generation: u64) -> Result<Candidate, Refused> {
        match &self.candidate {
            None => Err(("not_found", "no mesh candidate is pending")),
            Some(candidate) if candidate.generation != generation => Err((
                "stale_candidate",
                "the mesh candidate changed; read mesh_status",
            )),
            Some(candidate) => Ok(candidate.clone()),
        }
    }

    /// The host installed `candidate`: `false` when the history is full.
    fn accept(&mut self, candidate: &Candidate) -> bool {
        if !absorb(&mut self.confirmed.ranges, &candidate.routes) {
            return false;
        }
        for name in &candidate.domains {
            if !self.confirmed.suffixes.contains(name) {
                self.confirmed.suffixes.push(name.clone());
            }
        }
        self.candidate = None;
        self.joined.clear();
        true
    }

    /// The host will not install `candidate`: its new parts follow the rules.
    fn decline(&mut self, candidate: &Candidate) {
        let mut new = candidate.routes.clone();
        new.retain(|net| !self.confirms(net));
        // A full history leaves them blocked, never sent the ordinary way.
        let _ = absorb(&mut self.declined.ranges, &new);
        for name in &candidate.domains {
            if !self.confirmed.suffixes.contains(name) {
                self.declined.suffixes.push(name.clone());
            }
        }
        self.candidate = None;
        self.joined.clear();
    }

    /// Drops the confirmation of what no network routes any more, after the
    /// user left or removed one.
    fn forget(&mut self, routes: &[IpNet], domains: &[String]) {
        self.confirmed.ranges.retain(|confirmed| {
            routes
                .iter()
                .any(|net| confirmed.covers(net) || net.covers(confirmed))
        });
        self.confirmed
            .suffixes
            .retain(|name| domains.contains(name));
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JoinArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    network: String,
    staged: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenerationArgs {
    #[allow(dead_code)]
    cmd: IgnoredAny,
    generation: u64,
}

fn failure((code, detail): Refused) -> Value {
    json!({"ok": false, "error": {"code": code, "detail": detail}})
}

impl MeshBinding {
    /// Answers `mesh_confirm`, `mesh_abort` and a `mesh_join` that has a
    /// `staged` field; `None` for every other request.
    pub(super) fn staged_control(
        &self,
        name: &str,
        request: &[u8],
        managed_routing: bool,
    ) -> Option<Value> {
        match name {
            "mesh_join" => {
                // Without `staged` the engine's own parser answers.
                let args = serde_json::from_slice::<JoinArgs>(request).ok()?;
                Some(if args.staged {
                    self.staged_join(args.network, managed_routing)
                } else {
                    let network = args.network;
                    let join = Request::Command(Command::Join { network });
                    let answer = self.run(name, join, managed_routing);
                    self.after_command(name, &answer);
                    answer
                })
            }
            "mesh_confirm" | "mesh_abort" => {
                let Ok(args) = serde_json::from_slice::<GenerationArgs>(request) else {
                    return Some(failure(("invalid_argument", "generation is required")));
                };
                let done = if name == "mesh_confirm" {
                    self.confirm(args.generation)
                } else {
                    self.abort(args.generation, managed_routing)
                };
                Some(done.map_or_else(failure, |()| json!({"ok": true})))
            }
            _ => None,
        }
    }

    /// Joins `network` with its scope held back as a candidate. The mode is
    /// on before the network starts, so none of it is routed meanwhile.
    fn staged_join(&self, network: String, managed_routing: bool) -> Value {
        if !managed_routing {
            return failure((
                "unsupported",
                "a staged join requires a running routed mesh tunnel",
            ));
        }
        let was_joined = SLOT.current().is_some_and(|engine| {
            let networks = engine.registry().networks();
            networks
                .iter()
                .any(|state| state.settings.network_name == network && state.joined)
        });
        let was_on = self.captured.write().stage_mut().begin();
        let join = Request::Command(Command::Join {
            network: network.clone(),
        });
        let answer = self.run("mesh_join", join, managed_routing);
        if answer["ok"] != true {
            if !was_on {
                self.captured.write().stage_mut().on = false;
            }
            return answer;
        }
        let status = Request::Command(Command::Status { network: None });
        let status = self.run("mesh_status", status, managed_routing);
        if status.get("tunnel").is_none() {
            return status;
        }
        let candidate = status["candidate"].clone();
        if !was_joined && !candidate.is_null() {
            self.captured.write().stage_mut().joined.push(network);
        }
        json!({"ok": true, "candidate": candidate})
    }

    fn confirm(&self, generation: u64) -> Result<(), Refused> {
        let full = ("resource_exhausted", "managed tunnel route history is full");
        let mut captured = self.captured.write();
        let candidate = captured.stage_mut().pending(generation)?;
        if !captured.remember(&candidate.managed) || !captured.stage_mut().accept(&candidate) {
            return Err(full);
        }
        Ok(())
    }

    fn abort(&self, generation: u64, managed_routing: bool) -> Result<(), Refused> {
        let (candidate, joined) = {
            let mut captured = self.captured.write();
            let stage = captured.stage_mut();
            (stage.pending(generation)?, stage.joined.clone())
        };
        // Still blocked while the networks of this candidate are left.
        for network in joined {
            let leave = Request::Command(Command::Leave { network });
            self.run("mesh_leave", leave, managed_routing);
        }
        self.captured.write().stage_mut().decline(&candidate);
        Ok(())
    }

    /// What a command that ran changes in the staged mode.
    pub(super) fn after_command(&self, name: &str, answer: &Value) {
        if answer["ok"] != true {
            return;
        }
        match name {
            "mesh_join" => self.captured.write().stage_mut().declined = MeshScope::default(),
            "mesh_leave" | "mesh_remove_network" => {
                let Some(engine) = SLOT.current() else {
                    return;
                };
                let routes = engine.registry().tunnel_routes();
                let domains = engine.registry().dns_domains();
                self.captured.write().stage_mut().forget(&routes, &domains);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
