//! The opt-in decision trace (`RoutingModel::decide_traced` and its
//! siblings, `docs/architecture/connection-details.md` §4): it never changes
//! a decision, caps what it keeps, and reports what the index passed over,
//! what `no-resolve` skipped and why each group picked its member.

use config_core::routing::{
    GroupReason, GroupStep, NetworkContext, NetworkRuleSpec, PolicyGroupKind, PolicyGroupSpec,
    PolicyTarget, RouteMatch, RouteOutcome, RouteQuery, RouteTrace, RoutingEnvironment,
    RoutingModel, RoutingSpec, RuleCheck, RuleCheckResult, RuleIndex, StaticRoutingEnvironment,
    MAX_TRACED_CHECKS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

fn node_ids() -> BTreeSet<String> {
    ["hk-1", "jp-1"].into_iter().map(str::to_string).collect()
}

fn group(id: &str, kind: &str, members: &[&str]) -> PolicyGroupSpec {
    PolicyGroupSpec {
        id: id.to_string(),
        kind: kind.to_string(),
        members: members.iter().map(|member| member.to_string()).collect(),
        ..PolicyGroupSpec::default()
    }
}

fn model(rules: &[&str], groups: Vec<PolicyGroupSpec>) -> RoutingModel {
    let spec = RoutingSpec {
        rules: rules.iter().map(|rule| rule.to_string()).collect(),
        groups,
    };
    RoutingModel::from_spec(&spec, &node_ids()).unwrap()
}

/// Latencies, selections and a network, all set by the test.
#[derive(Default)]
struct Env {
    latency: BTreeMap<(String, String), u32>,
    selected: BTreeMap<String, String>,
    network: Option<NetworkContext>,
    dns: BTreeMap<String, IpAddr>,
}

impl Env {
    fn up(mut self, group: &str, member: &str, ms: u32) -> Self {
        self.latency
            .insert((group.to_string(), member.to_string()), ms);
        self
    }
}

impl RoutingEnvironment for Env {
    fn selected_member(&self, group_id: &str) -> Option<String> {
        self.selected.get(group_id).cloned()
    }

    fn member_latency_ms(&self, group_id: &str, member: &PolicyTarget) -> Option<u32> {
        self.latency
            .get(&(group_id.to_string(), member.name().to_string()))
            .copied()
    }

    fn network(&self) -> Option<&NetworkContext> {
        self.network.as_ref()
    }

    fn resolve(&self, domain: &str) -> Option<IpAddr> {
        self.dns.get(domain).copied()
    }
}

fn traced(
    model: &RoutingModel,
    query: &RouteQuery,
    environment: &dyn RoutingEnvironment,
) -> (config_core::routing::RouteResolution, RouteTrace) {
    let mut trace = RouteTrace::default();
    let resolution = model.decide_traced(query, environment, Some(&mut trace));
    (resolution, trace)
}

#[test]
fn tracing_never_changes_the_decision() {
    let model = model(
        &[
            "DST-PORT,8443,REJECT",
            "DOMAIN-SUFFIX,example.com,Proxy",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "FINAL,hk-1",
        ],
        vec![group("Proxy", "select", &["hk-1", "jp-1"])],
    );
    let index = RuleIndex::new(&model);
    let env = Env::default();
    for query in [
        RouteQuery::domain("a.example.com").with_port(443),
        RouteQuery::domain("other.test").with_port(8443),
        RouteQuery::ip("10.1.1.1".parse().unwrap()),
        RouteQuery::domain("other.test"),
    ] {
        let plain = model.decide(&query, &env);
        let mut trace = RouteTrace::default();
        assert_eq!(model.decide_traced(&query, &env, Some(&mut trace)), plain);
        assert_eq!(model.decide_traced(&query, &env, None), plain);
        let mut indexed = RouteTrace::default();
        assert_eq!(
            model.decide_indexed_traced(&index, &query, &env, Some(&mut indexed)),
            plain
        );
        assert_eq!(model.decide_indexed(&index, &query, &env), plain);
    }
}

#[test]
fn checked_keeps_the_last_sixteen_and_counts_all() {
    let mut rules: Vec<String> = (0..20)
        .map(|port| format!("DST-PORT,{},REJECT", 2000 + port))
        .collect();
    rules.push("DOMAIN,x.example,hk-1".to_string());
    rules.push("FINAL,DIRECT".to_string());
    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
    let model = model(&rules, Vec::new());
    let query = RouteQuery::domain("x.example").with_port(443);

    let (resolution, trace) = traced(&model, &query, &StaticRoutingEnvironment);
    assert_eq!(resolution.matched, RouteMatch::Rule(20));
    assert_eq!(trace.checked_total, 20);
    assert_eq!(trace.checked.len(), MAX_TRACED_CHECKS);
    // The last sixteen, in order.
    let kept: Vec<usize> = trace.checked.iter().map(|check| check.index).collect();
    assert_eq!(kept, (4..20).collect::<Vec<_>>());
    assert!(trace
        .checked
        .iter()
        .all(|check| check.result == RuleCheckResult::NoMatch));
    assert_eq!(trace.skipped_by_index, 0);

    // The index tries the same unindexed rules and then takes the domain rule.
    let index = RuleIndex::new(&model);
    let mut indexed = RouteTrace::default();
    let again = model.decide_indexed_traced(
        &index,
        &query,
        &StaticRoutingEnvironment,
        Some(&mut indexed),
    );
    assert_eq!(again.matched, RouteMatch::Rule(20));
    assert_eq!(indexed.checked, trace.checked);
    assert_eq!(indexed.checked_total, trace.checked_total);
    assert_eq!(indexed.skipped_by_index, trace.skipped_by_index);
}

#[test]
fn the_index_reports_the_rules_it_passed_over() {
    let model = model(
        &[
            "DOMAIN,a.example,hk-1",
            "DOMAIN-SUFFIX,b.example,hk-1",
            "DST-PORT,80,REJECT",
            "DOMAIN-SUFFIX,c.example,jp-1",
            "DOMAIN-SUFFIX,d.example,DIRECT",
            "FINAL,DIRECT",
        ],
        Vec::new(),
    );
    let index = RuleIndex::new(&model);
    let query = RouteQuery::domain("x.c.example").with_port(443);
    let env = StaticRoutingEnvironment;

    let mut trace = RouteTrace::default();
    let resolution = model.decide_indexed_traced(&index, &query, &env, Some(&mut trace));
    assert_eq!(resolution.matched, RouteMatch::Rule(3));
    assert_eq!(
        trace.checked.iter().copied().collect::<Vec<_>>(),
        vec![RuleCheck {
            index: 2,
            result: RuleCheckResult::NoMatch
        }]
    );
    assert_eq!(trace.checked_total, 1);
    // Rules 0 and 1 never matched and were not tried.
    assert_eq!(trace.skipped_by_index, 2);

    // Without the index every earlier rule is tried one by one.
    let (plain, tried) = traced(&model, &query, &env);
    assert_eq!(plain.matched, RouteMatch::Rule(3));
    assert_eq!(tried.skipped_by_index, 0);
    assert_eq!(tried.checked_total, 3);

    // A match among the unindexed rules counts the domain rules before it.
    let query = RouteQuery::domain("nowhere.test").with_port(80);
    let mut trace = RouteTrace::default();
    let resolution = model.decide_indexed_traced(&index, &query, &env, Some(&mut trace));
    assert_eq!(resolution.matched, RouteMatch::Rule(2));
    assert_eq!(trace.checked_total, 0);
    assert_eq!(trace.skipped_by_index, 2);

    // FINAL after the index tried only the one unindexed rule: the four
    // domain rules were passed over.
    let query = RouteQuery::domain("nowhere.test").with_port(443);
    let mut trace = RouteTrace::default();
    let resolution = model.decide_indexed_traced(&index, &query, &env, Some(&mut trace));
    assert_eq!(resolution.matched, RouteMatch::Final);
    assert_eq!(trace.checked_total, 1);
    assert_eq!(trace.skipped_by_index, 4);
}

#[test]
fn no_resolve_rules_are_skipped_without_an_address() {
    let model = model(
        &[
            "IP-CIDR,10.0.0.0/8,REJECT,no-resolve",
            "DOMAIN-SUFFIX,other.test,jp-1",
            "FINAL,DIRECT",
        ],
        Vec::new(),
    );
    let index = RuleIndex::new(&model);
    let query = RouteQuery::domain("nomatch.test");
    let env = StaticRoutingEnvironment;
    let skipped = RuleCheck {
        index: 0,
        result: RuleCheckResult::SkippedNoAddress,
    };

    let mut trace = RouteTrace::default();
    let resolution = model.decide_indexed_traced(&index, &query, &env, Some(&mut trace));
    assert_eq!(resolution.matched, RouteMatch::Final);
    assert_eq!(trace.checked.iter().copied().collect::<Vec<_>>(), [skipped]);
    assert_eq!(trace.skipped_by_index, 1);

    // The same connection without the index: rule 1 is tried and missed too.
    let (_, tried) = traced(&model, &query, &env);
    assert_eq!(tried.checked.front().copied(), Some(skipped));
    assert_eq!(tried.checked_total, 2);
    assert_eq!(
        tried.checked.back().unwrap().result,
        RuleCheckResult::NoMatch
    );

    // A connection with an address tries the rule like any other.
    let (_, with_address) = traced(&model, &RouteQuery::ip("192.0.2.1".parse().unwrap()), &env);
    assert_eq!(
        with_address.checked.front().unwrap().result,
        RuleCheckResult::NoMatch
    );
}

#[test]
fn a_rule_that_resolves_the_name_is_tried_not_skipped() {
    let model = model(
        &[
            "IP-CIDR,10.0.0.0/8,hk-1",
            "IP-CIDR,192.0.2.0/24,jp-1",
            "FINAL,DIRECT",
        ],
        Vec::new(),
    );
    let env = Env {
        dns: BTreeMap::from([("host.test".to_string(), "192.0.2.7".parse().unwrap())]),
        ..Env::default()
    };
    let (resolution, trace) = traced(&model, &RouteQuery::domain("host.test"), &env);
    assert_eq!(resolution.matched, RouteMatch::Rule(1));
    assert_eq!(
        resolution.resolved_ip,
        Some("192.0.2.7".parse::<IpAddr>().unwrap())
    );
    assert_eq!(trace.checked_total, 1);
    assert_eq!(trace.checked[0].result, RuleCheckResult::NoMatch);
}

#[test]
fn final_has_no_rule_index_and_every_rule_was_tried() {
    let model = model(
        &["DST-PORT,1,REJECT", "DST-PORT,2,REJECT", "FINAL,Proxy"],
        vec![group("Proxy", "select", &["hk-1", "jp-1"])],
    );
    let (resolution, trace) = traced(
        &model,
        &RouteQuery::domain("x.test").with_port(443),
        &StaticRoutingEnvironment,
    );
    assert_eq!(resolution.matched, RouteMatch::Final);
    assert_eq!(resolution.outcome, RouteOutcome::Node("hk-1".to_string()));
    assert_eq!(trace.checked_total, 2);
    assert_eq!(trace.checked.len(), 2);
    assert_eq!(trace.skipped_by_index, 0);
    assert_eq!(
        trace.groups,
        vec![GroupStep {
            group: "Proxy".to_string(),
            kind: PolicyGroupKind::Select,
            picked: "hk-1".to_string(),
            reason: GroupReason::Selected,
        }]
    );
}

#[test]
fn a_reused_trace_holds_only_the_last_decision() {
    let model = model(&["DST-PORT,1,REJECT", "FINAL,DIRECT"], Vec::new());
    let mut trace = RouteTrace::default();
    let env = StaticRoutingEnvironment;
    model.decide_traced(&RouteQuery::domain("a.test"), &env, Some(&mut trace));
    model.decide_traced(&RouteQuery::domain("b.test"), &env, Some(&mut trace));
    assert_eq!(trace.checked_total, 1);
    assert_eq!(trace.checked.len(), 1);
}

/// The reason of the only group step of a decision to `FINAL,<group>`.
fn reason(
    model: &RoutingModel,
    env: &dyn RoutingEnvironment,
) -> Vec<(String, GroupReason, String)> {
    let (_, trace) = traced(model, &RouteQuery::domain("a.example"), env);
    trace
        .groups
        .iter()
        .map(|step| (step.group.clone(), step.reason, step.picked.clone()))
        .collect()
}

fn step(group: &str, reason: GroupReason, picked: &str) -> (String, GroupReason, String) {
    (group.to_string(), reason, picked.to_string())
}

#[test]
fn groups_report_why_they_picked_their_member() {
    // select -> url-test: the user's pick, then the fastest member.
    let nested = model(
        &["FINAL,Proxy"],
        vec![
            group("Proxy", "select", &["Auto", "hk-1"]),
            group("Auto", "url-test", &["hk-1", "jp-1"]),
        ],
    );
    let env = Env::default().up("Auto", "hk-1", 80).up("Auto", "jp-1", 10);
    assert_eq!(
        reason(&nested, &env),
        vec![
            step("Proxy", GroupReason::Selected, "Auto"),
            step("Auto", GroupReason::Fastest, "jp-1"),
        ]
    );
    // No result yet: the group falls back to its first member.
    assert_eq!(
        reason(&nested, &Env::default()),
        vec![
            step("Proxy", GroupReason::Selected, "Auto"),
            step("Auto", GroupReason::Unavailable, "hk-1"),
        ]
    );
    let chosen = Env {
        selected: BTreeMap::from([("Proxy".to_string(), "hk-1".to_string())]),
        ..Env::default()
    };
    assert_eq!(
        reason(&nested, &chosen),
        vec![step("Proxy", GroupReason::Selected, "hk-1")]
    );

    let fallback = model(
        &["FINAL,FB"],
        vec![group("FB", "fallback", &["hk-1", "jp-1"])],
    );
    assert_eq!(
        reason(&fallback, &Env::default().up("FB", "jp-1", 30)),
        vec![step("FB", GroupReason::FirstHealthy, "jp-1")]
    );
    assert_eq!(
        reason(&fallback, &Env::default()),
        vec![step("FB", GroupReason::Unavailable, "hk-1")]
    );

    for kind in ["load-balance", "round-robin"] {
        let balanced = model(&["FINAL,LB"], vec![group("LB", kind, &["hk-1", "jp-1"])]);
        let up = Env::default().up("LB", "hk-1", 5).up("LB", "jp-1", 6);
        let steps = reason(&balanced, &up);
        assert_eq!(steps.len(), 1, "{kind}");
        assert_eq!(steps[0].1, GroupReason::Balanced, "{kind}");
        let steps = reason(&balanced, &Env::default());
        assert_eq!(steps[0].1, GroupReason::Unavailable, "{kind}");
    }
}

#[test]
fn subnet_groups_report_the_network_rule_or_the_default() {
    let model = model(
        &["FINAL,ByNetwork"],
        vec![PolicyGroupSpec {
            id: "ByNetwork".to_string(),
            kind: "subnet".to_string(),
            default: Some("hk-1".to_string()),
            network_rules: vec![NetworkRuleSpec {
                when: "SSID:Home".to_string(),
                target: "DIRECT".to_string(),
            }],
            ..PolicyGroupSpec::default()
        }],
    );
    let home = Env {
        network: Some(NetworkContext {
            ssid: Some("Home".to_string()),
            ..NetworkContext::default()
        }),
        ..Env::default()
    };
    assert_eq!(
        reason(&model, &home),
        vec![step("ByNetwork", GroupReason::Subnet, "DIRECT")]
    );
    assert_eq!(
        reason(&model, &Env::default()),
        vec![step("ByNetwork", GroupReason::Selected, "hk-1")]
    );
}

#[test]
fn route_to_traces_only_the_groups() {
    let model = model(
        &["DST-PORT,1,REJECT", "FINAL,DIRECT"],
        vec![group("Proxy", "select", &["jp-1", "hk-1"])],
    );
    let mut trace = RouteTrace::default();
    let resolution = model.route_to_traced(
        &PolicyTarget::Group("Proxy".to_string()),
        &StaticRoutingEnvironment,
        Some(&mut trace),
    );
    assert_eq!(resolution.outcome, RouteOutcome::Node("jp-1".to_string()));
    assert_eq!(trace.checked_total, 0);
    assert!(trace.checked.is_empty());
    assert_eq!(trace.groups.len(), 1);
}
