use std::collections::BTreeMap;
use std::sync::Arc;

use engine_outbound::{TargetAddr, TcpDialer};
use serde_json::{json, Value};

use super::super::{choose_route, TunnelRouteCapture};
use super::*;
use crate::connections::Dispatcher;
use crate::direct::DirectOutbound;
use crate::routing::MeshRoute;

/// A `mesh_status` answer whose tunnel carries `routes` and `domains`.
fn status(routes: &[&str], domains: &[&str], version: u64) -> Value {
    let dns = if domains.is_empty() {
        Value::Null
    } else {
        json!({"servers": ["198.18.0.2"], "matchDomains": domains})
    };
    json!({"tunnel": {"routes": routes, "addresses": [], "routesVersion": version, "dns": dns}})
}

fn publish(capture: &TunnelRouteCapture, routes: &[&str], domains: &[&str]) -> Value {
    let mut answer = status(routes, domains, 1);
    capture.write().stage_mut().publish(&mut answer, &[]);
    answer
}

fn begin(capture: &TunnelRouteCapture) {
    capture.write().stage_mut().begin();
}

fn generation(answer: &Value) -> u64 {
    answer["candidate"]["generation"].as_u64().unwrap()
}

fn accept(capture: &TunnelRouteCapture, generation: u64) -> Result<(), Refused> {
    let mut captured = capture.write();
    let candidate = captured.stage_mut().pending(generation)?;
    assert!(captured.stage_mut().accept(&candidate));
    Ok(())
}

fn decline(capture: &TunnelRouteCapture, generation: u64) {
    let mut captured = capture.write();
    let candidate = captured.stage_mut().pending(generation).unwrap();
    captured.stage_mut().decline(&candidate);
}

fn flow(dispatcher: &Dispatcher, target: &str) -> Option<String> {
    let target = match target.parse() {
        Ok(address) => TargetAddr::Ip(address),
        Err(_) => {
            let (name, port) = target.rsplit_once(':').unwrap();
            TargetAddr::Domain(name.into(), port.parse().unwrap())
        }
    };
    let flow = dispatcher.managed_mesh_flow(&target);
    flow.map(|(route, _)| route.outbound)
}

fn dispatcher(capture: &TunnelRouteCapture) -> Dispatcher {
    Dispatcher::single(Arc::new(DirectOutbound::new(Arc::new(TcpDialer))))
        .with_mesh_route_capture(capture.clone())
}

#[test]
fn a_candidate_is_published_only_once_confirmed() {
    let capture = TunnelRouteCapture::default();
    begin(&capture);
    let staged = publish(&capture, &["10.1.0.0/24"], &["mesh.internal"]);
    assert_eq!(staged["tunnel"]["routes"], json!([]));
    assert_eq!(staged["tunnel"]["dns"], Value::Null);
    assert_eq!(
        staged["candidate"],
        json!({
            "generation": 1,
            "routes": ["10.1.0.0/24"],
            "addresses": [],
            "dns": {"servers": ["198.18.0.2"], "matchDomains": ["mesh.internal"]},
        })
    );
    // Reading again proposes the same candidate.
    assert_eq!(
        generation(&publish(&capture, &["10.1.0.0/24"], &["mesh.internal"])),
        1
    );
    assert_eq!(accept(&capture, 7).unwrap_err().0, "stale_candidate");
    accept(&capture, 1).unwrap();
    assert_eq!(accept(&capture, 1).unwrap_err().0, "not_found");
    let confirmed = publish(&capture, &["10.1.0.0/24"], &["mesh.internal"]);
    assert_eq!(confirmed["tunnel"]["routes"], json!(["10.1.0.0/24"]));
    assert_eq!(
        confirmed["tunnel"]["dns"]["matchDomains"],
        json!(["mesh.internal"])
    );
    assert_eq!(confirmed["tunnel"]["routesVersion"], 1);
    assert_eq!(confirmed["candidate"], Value::Null);

    // A peer's announcement widens the scope: a new candidate, the
    // confirmed tunnel unchanged.
    let wider = publish(
        &capture,
        &["10.1.0.0/24", "172.16.5.0/24"],
        &["mesh.internal"],
    );
    assert_eq!(wider["tunnel"]["routes"], json!(["10.1.0.0/24"]));
    assert_eq!(wider["tunnel"]["routesVersion"], 1);
    assert_eq!(generation(&wider), 2);
    // Narrowing needs no confirmation.
    let narrower = publish(&capture, &[], &[]);
    assert_eq!(narrower["tunnel"]["routes"], json!([]));
    assert_eq!(narrower["tunnel"]["routesVersion"], 2);
    assert_eq!(narrower["candidate"], Value::Null);
}

#[test]
fn a_candidate_blocks_proxy_flows_until_aborted() {
    let capture = TunnelRouteCapture::default();
    let dispatcher = dispatcher(&capture);
    begin(&capture);
    let first = generation(&publish(&capture, &["10.1.0.0/24"], &[]));
    accept(&capture, first).unwrap();
    assert_eq!(flow(&dispatcher, "10.1.0.9:80"), None);

    let wider = publish(
        &capture,
        &["10.1.0.0/24", "10.2.0.0/24"],
        &["mesh.internal"],
    );
    let candidate = Some("mesh-candidate".to_owned());
    assert_eq!(flow(&dispatcher, "10.2.0.9:80"), candidate);
    assert_eq!(flow(&dispatcher, "[::ffff:10.2.0.9]:80"), candidate);
    assert_eq!(flow(&dispatcher, "wiki.mesh.internal:443"), candidate);
    assert_eq!(flow(&dispatcher, "10.1.0.9:80"), None);
    assert_eq!(flow(&dispatcher, "notmesh.internal:443"), None);
    assert!(dispatcher.capture_has("10.2.0.9".parse().unwrap()));

    decline(&capture, generation(&wider));
    for target in ["10.2.0.9:80", "wiki.mesh.internal:443", "10.1.0.9:80"] {
        assert_eq!(flow(&dispatcher, target), None, "{target}");
    }
    // What was aborted is not proposed again; the confirmed scope stays.
    let after = publish(
        &capture,
        &["10.1.0.0/24", "10.2.0.0/24"],
        &["mesh.internal"],
    );
    assert_eq!(after["candidate"], Value::Null);
    assert_eq!(after["tunnel"]["routes"], json!(["10.1.0.0/24"]));
    // The next join asks again.
    begin(&capture);
    let again = publish(&capture, &["10.1.0.0/24", "10.2.0.0/24"], &[]);
    assert_eq!(again["candidate"]["routes"][1], "10.2.0.0/24");
}

#[test]
fn the_mesh_engines_route_waits_for_confirmation() {
    let capture = TunnelRouteCapture::default();
    let tags = BTreeMap::from([("office".to_owned(), "mesh-office".to_owned())]);
    let route = |address: &str| {
        let engine = Some(("office".to_owned(), None));
        match choose_route(engine, &capture, address.parse().unwrap(), &tags) {
            Some(MeshRoute::Profile(id)) => Some(id),
            Some(MeshRoute::Managed(id, _)) => Some(id),
            None => None,
        }
    };
    assert_eq!(route("10.1.0.9").as_deref(), Some("mesh-office"));
    begin(&capture);
    // Refused even before a `mesh_status` proposed it.
    assert_eq!(route("10.1.0.9").as_deref(), Some("mesh-candidate"));
    let first = generation(&publish(&capture, &["10.1.0.0/24"], &[]));
    decline(&capture, first);
    assert_eq!(route("10.1.0.9"), None);
    begin(&capture);
    let second = generation(&publish(&capture, &["10.1.0.0/24"], &[]));
    accept(&capture, second).unwrap();
    assert_eq!(route("10.1.0.9").as_deref(), Some("mesh-office"));
}

#[test]
fn without_staged_mode_the_status_is_unchanged_and_then_stays_confirmed() {
    let capture = TunnelRouteCapture::default();
    let answer = status(&["10.1.0.0/24"], &["mesh.internal"], 3);
    let mut published = answer.clone();
    capture.write().stage_mut().publish(&mut published, &[]);
    assert_eq!(published, answer);
    assert!(!capture.protects("10.1.0.9".parse().unwrap()));
    // What the host already installed is not taken back.
    begin(&capture);
    let staged = publish(
        &capture,
        &["10.1.0.0/24", "10.2.0.0/24"],
        &["mesh.internal"],
    );
    assert_eq!(staged["tunnel"]["routes"], json!(["10.1.0.0/24"]));
    assert_eq!(staged["tunnel"]["routesVersion"], 3);
    assert_eq!(
        staged["candidate"]["routes"],
        json!(["10.1.0.0/24", "10.2.0.0/24"])
    );
}
