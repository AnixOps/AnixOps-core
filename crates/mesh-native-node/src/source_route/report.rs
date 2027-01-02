//! PathError reports of a waypoint or relay (§6.5): signed, and at most one a
//! second to each originator.

use std::collections::VecDeque;

use mesh_native_core::MonoMs;

use super::{ErrorReason, PathError, ReportSigner, PATH_ERROR_LEN};
use crate::Frame;

const INTERVAL_MS: u64 = 1_000;
/// Signatures per interval. A refused frame is not charged to any quota and its
/// originator is only claimed, so without these one link peer could keep the
/// node signing.
const MAX_REPORTS: usize = 20;
const MAX_PER_LINK: usize = 5;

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
    /// The reports of the last interval: when, for a frame of which link peer,
    /// and to which originator.
    sent: VecDeque<(MonoMs, u32, u32)>,
}

impl Reporter {
    pub fn new(own: u32, network_id: [u8; 16], signer: Box<dyn ReportSigner + Send>) -> Self {
        Self {
            own,
            network_id,
            signer,
            sent: VecDeque::new(),
        }
    }

    /// The packet to send about a frame that came from the link peer `from`, or
    /// `None` over the limits.
    pub(crate) fn report(
        &mut self,
        (now, unix): (MonoMs, u64),
        from: u32,
        reason: ErrorReason,
        failure: &Failure,
    ) -> Option<[u8; PATH_ERROR_LEN]> {
        while self
            .sent
            .front()
            .is_some_and(|(at, ..)| now.0.saturating_sub(at.0) >= INTERVAL_MS)
        {
            self.sent.pop_front();
        }
        let told = self.sent.iter().any(|&(_, _, to)| to == failure.originator);
        let of_link = self.sent.iter().filter(|&&(_, by, _)| by == from).count();
        if told || of_link >= MAX_PER_LINK || self.sent.len() >= MAX_REPORTS {
            return None;
        }
        self.sent.push_back((now, from, failure.originator));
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

#[cfg(test)]
mod tests {
    use super::*;

    struct Blank;

    impl ReportSigner for Blank {
        fn sign(&self, _message: &[u8]) -> [u8; 64] {
            [0; 64]
        }
    }

    #[test]
    fn reports_are_limited_by_originator_link_and_node() {
        let mut reporter = Reporter::new(2, [7; 16], Box::new(Blank));
        let mut sent = |now, from, originator| {
            let failure = Failure {
                originator,
                dst_node: 3,
                next: 3,
            };
            reporter
                .report((MonoMs(now), 1), from, ErrorReason::NoRoute, &failure)
                .is_some()
        };
        assert!(sent(0, 1, 100));
        assert!(!sent(999, 9, 100));
        assert!(sent(1_000, 1, 100));
        // One link peer claims many originators.
        let granted = (200..300).filter(|&node| sent(1_000, 1, node)).count();
        assert_eq!(granted, MAX_PER_LINK - 1);
        // Many link peers do.
        let granted = (300..400).filter(|&node| sent(1_000, node, node)).count();
        assert_eq!(granted, MAX_REPORTS - MAX_PER_LINK);
        assert!(sent(2_000, 1, 100));
    }
}
