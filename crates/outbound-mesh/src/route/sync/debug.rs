//! Route synchronisation diagnostics (`mesh: debug: sync:` lines on stderr).
//!
//! Written only when the environment variable `ANIXOPS_MESH_DEBUG` names
//! `sync` or `punch` (the latter so that every node a harness starts with
//! hole punching diagnostics also gets these), so a node without it pays one
//! cached flag read. Only IDs, counts and codes are written, never keys.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use crate::route::messages::{sync_error, SyncRouteRequest, SyncRouteResponse};

/// Longest list of node IDs written on one line.
const MAX_IDS: usize = 16;

/// Whether the route synchronisation diagnostics are on.
pub(crate) fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var("ANIXOPS_MESH_DEBUG").is_ok_and(|value| {
            value
                .split(',')
                .any(|word| matches!(word.trim(), "sync" | "punch"))
        })
    })
}

macro_rules! sync_trace {
    ($($arg:tt)*) => {
        eprintln!("mesh: debug: sync: {}", format_args!($($arg)*))
    };
}

/// What a request carries: `infos=N [ids] graph=none|rows/edges`.
fn describe(request: &SyncRouteRequest) -> String {
    let ids: Vec<String> = request
        .peer_infos
        .iter()
        .take(MAX_IDS)
        .map(|info| info.peer_id.to_string())
        .collect();
    let more = request.peer_infos.len().saturating_sub(MAX_IDS);
    let graph = match &request.conn_graph {
        Some(graph) => format!("{} rows/{} edges", graph.peers.len(), graph.edges.len()),
        None => "none".to_string(),
    };
    format!(
        "infos={} [{}{}] graph={} skipped_infos={} graph_dropped={}",
        request.peer_infos.len(),
        ids.join(","),
        if more > 0 {
            format!(",+{more}")
        } else {
            String::new()
        },
        graph,
        request.skipped_infos,
        request.graph_dropped,
    )
}

/// Writes a line when `initiates` towards `peer` differs from the last one
/// written for it.
fn flip(peer: u32, initiates: bool) {
    static LAST: Mutex<BTreeMap<u32, bool>> = Mutex::new(BTreeMap::new());
    let Ok(mut last) = LAST.lock() else { return };
    if let Some(before) = last.insert(peer, initiates) {
        if before != initiates {
            sync_trace!("neighbour {peer}: initiates {before} -> {initiates}");
        }
    }
}

/// A request is about to be sent to `peer`.
pub(crate) fn request_sent(peer: u32, batch: u64, request: &SyncRouteRequest) {
    sync_trace!(
        "send to {peer}: batch {batch} session_id={} is_initiator={} {}",
        request.my_session_id,
        request.is_initiator,
        describe(request)
    );
    flip(peer, request.is_initiator);
}

/// The outcome of batch `batch` sent to `peer`; `None` when it did not
/// decode.
pub(crate) fn response_received(peer: u32, batch: u64, response: Option<&SyncRouteResponse>) {
    match response {
        Some(response) => sync_trace!(
            "response from {peer}: batch {batch} session_id={} is_initiator={} error={}",
            response.session_id,
            response.is_initiator,
            response
                .error
                .map_or_else(|| "none".to_string(), |code| code.to_string())
        ),
        None => sync_trace!("response from {peer}: batch {batch} failed (error or undecodable)"),
    }
}

/// A request from `from` was decoded; returns its description for
/// [`request_handled`].
pub(crate) fn request_received(from: u32, request: &SyncRouteRequest) -> String {
    format!(
        "from {from}: my_peer_id={} session_id={} is_initiator={} {}",
        request.my_peer_id,
        request.my_session_id,
        request.is_initiator,
        describe(request)
    )
}

/// What this node did with the request described by `received`.
pub(crate) fn request_handled(
    from: u32,
    received: &str,
    claimed_id: u32,
    response: &SyncRouteResponse,
) {
    let outcome = match response.error {
        None => "accepted".to_string(),
        Some(sync_error::STOPPED) if claimed_id != from => {
            "rejected: STOPPED (my_peer_id differs from the connection's peer)".to_string()
        }
        Some(sync_error::STOPPED) => {
            "rejected: STOPPED (no session with the neighbour, or stale initial)".to_string()
        }
        Some(sync_error::DUPLICATE_PEER_ID) => "rejected: DUPLICATE_PEER_ID".to_string(),
        Some(code) => format!("rejected: error {code}"),
    };
    sync_trace!(
        "recv {received} -> {outcome}, answered session_id={} is_initiator={}",
        response.session_id,
        response.is_initiator
    );
    if response.error.is_none() {
        flip(from, response.is_initiator);
    }
}

/// A request or answer that was dropped before the synchronisation saw it.
pub(crate) fn dropped(from: u32, what: &str) {
    sync_trace!("dropped {what} from {from}");
}
