//! PathError reports of a waypoint or relay (§6.5): signed, and at most one a
//! second to each originator.

use std::collections::BTreeMap;

use mesh_native_core::MonoMs;

use super::{ErrorReason, PathError, ReportSigner, PATH_ERROR_LEN};
use crate::Frame;

const INTERVAL_MS: u64 = 1_000;
/// Originators remembered before old ones are cleared out.
const MAX_TARGETS: usize = 1_024;

/// What a report needs of a source-routed frame.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Failure {
    pub originator: u32,
    dst_node: u32,
    /// The node that was to be reached.
    next: u32,
}

impl Failure {
    /// `None` for a frame without a source route, which is not reported.
    pub fn of(frame: &[u8], own: u32) -> Option<Self> {
        let frame = Frame::parse(frame)?;
        if frame.route_len() == 0 || frame.src_node == own {
            return None;
        }
        let mut next = frame.target();
        if next == own {
            let after = usize::from(frame.route_pos) + 1;
            next = frame.route().nth(after).unwrap_or(frame.dst_node);
        }
        Some(Self {
            originator: frame.src_node,
            dst_node: frame.dst_node,
            next,
        })
    }
}

/// Signs the reports of one node in one network.
pub struct Reporter {
    own: u32,
    network_id: [u8; 16],
    signer: Box<dyn ReportSigner + Send>,
    sent: BTreeMap<u32, MonoMs>,
}

impl Reporter {
    pub fn new(own: u32, network_id: [u8; 16], signer: Box<dyn ReportSigner + Send>) -> Self {
        Self {
            own,
            network_id,
            signer,
            sent: BTreeMap::new(),
        }
    }

    /// The packet to send, or `None` within a second of the last one to the
    /// same originator.
    pub(crate) fn report(
        &mut self,
        (now, unix): (MonoMs, u64),
        reason: ErrorReason,
        failure: &Failure,
    ) -> Option<[u8; PATH_ERROR_LEN]> {
        let recent = |at: &MonoMs| now.0.saturating_sub(at.0) < INTERVAL_MS;
        if self.sent.get(&failure.originator).is_some_and(recent) {
            return None;
        }
        if self.sent.len() >= MAX_TARGETS {
            self.sent.retain(|_, at| recent(at));
            if self.sent.len() >= MAX_TARGETS {
                return None;
            }
        }
        self.sent.insert(failure.originator, now);
        // A node that cannot reach the next one names it; otherwise itself.
        let failed_node = match reason {
            ErrorReason::NoRoute | ErrorReason::Other => failure.next,
            _ => self.own,
        };
        let report = PathError {
            reason,
            target_node: failure.originator,
            reporter: self.own,
            failed_node,
            dst_node: failure.dst_node,
            ts: u32::try_from(unix).unwrap_or(u32::MAX),
            signature: [0; 64],
        }
        .sign(&self.network_id, self.signer.as_ref());
        Some(report.encode())
    }
}
