//! What a relay does for source routes (§§6.3 and 6.5): it serves as a waypoint
//! where it may and reports the frames it cannot forward. Without the feature
//! `source-route` it does neither.

use mesh_native_graph::Role;

use super::service::RelayDrop;
#[cfg(feature = "source-route")]
use super::service::RelayService;
use crate::{Env, Frame, Manager, PeerDirectory};

#[cfg(feature = "source-route")]
use crate::source_route::{ErrorReason, Failure, Reporter};

#[cfg(not(feature = "source-route"))]
pub(super) type Failure = std::convert::Infallible;

#[cfg(feature = "source-route")]
pub(super) struct SourceRouting {
    access: bool,
    waypoint: bool,
    reporter: Option<Reporter>,
}

#[cfg(feature = "source-route")]
impl SourceRouting {
    pub fn new(role: Role) -> Self {
        Self {
            access: role == Role::Access,
            waypoint: false,
            reporter: None,
        }
    }

    pub fn waypoint(&self) -> bool {
        self.waypoint
    }

    /// What follows this node in the frame, if it may serve as its waypoint.
    pub fn next_after(&self, frame: &Frame<'_>) -> Option<u32> {
        if !self.waypoint || frame.route_pos >= frame.route_len() {
            return None;
        }
        let after = usize::from(frame.route_pos) + 1;
        Some(frame.route().nth(after).unwrap_or(frame.dst_node))
    }

    pub fn failure(own: u32, frame: &[u8]) -> Option<Failure> {
        Failure::of(frame, own)
    }

    /// Reports a refused source-routed frame back the way it came. The
    /// originator is only claimed: it has to be a member, and a link peer that
    /// may not forward (§9.1) has to be the originator itself, or an access
    /// node could have others' paths reported down.
    pub fn report<D: PeerDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        from: u32,
        failure: Option<Failure>,
        drop: RelayDrop,
    ) {
        let reason = match drop {
            RelayDrop::Waypoint => ErrorReason::NotAuthorized,
            RelayDrop::Disabled => ErrorReason::NotRelay,
            RelayDrop::NoRoute | RelayDrop::Unreachable => ErrorReason::NoRoute,
            RelayDrop::Loop => ErrorReason::Other,
            RelayDrop::Ttl => ErrorReason::Ttl,
            RelayDrop::SourceRate
            | RelayDrop::TotalRate
            | RelayDrop::SourcesFull
            | RelayDrop::QueueFull => ErrorReason::Quota,
            // A stranger gets nothing, and neither does noise.
            RelayDrop::Ineligible | RelayDrop::Malformed | RelayDrop::Stale => return,
        };
        let (Some(failure), Some(reporter)) = (failure, &mut self.reporter) else {
            return;
        };
        let originator = failure.originator;
        let directory = manager.directory();
        let plausible = from == originator || directory.may_relay(from);
        if !plausible || directory.peer(originator).is_none() {
            return;
        }
        let unix = directory.now(env.wall, env.now).0.as_secs();
        if let Some(packet) = reporter.report((env.now, unix), from, reason, &failure) {
            manager.send_path_error(env, from, originator, &packet);
        }
    }
}

#[cfg(feature = "source-route")]
impl RelayService {
    /// Signs and sends PathError for frames this node cannot forward.
    pub fn set_reporter(&mut self, reporter: Reporter) {
        self.source.reporter = Some(reporter);
    }

    /// Serves as a waypoint (§6.3) if `caps`, those of this node's own
    /// certificate, allow it and `enabled`, the local switch, is on. A waypoint
    /// forwards, so this also relays plain frames, under the same quotas. An
    /// access node never does either. The manager hands frames over only with
    /// [`crate::NodeConfig::relay_handoff`].
    pub fn set_waypoint(&mut self, caps: mesh_native_graph::Capabilities, enabled: bool) {
        let certified = caps.contains(mesh_native_graph::Capabilities::WAYPOINT);
        self.source.waypoint = enabled && certified && !self.source.access;
    }
}

#[cfg(not(feature = "source-route"))]
pub(super) struct SourceRouting;

#[cfg(not(feature = "source-route"))]
impl SourceRouting {
    pub fn new(_role: Role) -> Self {
        Self
    }

    pub fn waypoint(&self) -> bool {
        false
    }

    pub fn next_after(&self, _frame: &Frame<'_>) -> Option<u32> {
        None
    }

    pub fn failure(_own: u32, _frame: &[u8]) -> Option<Failure> {
        None
    }

    pub fn report<D: PeerDirectory>(
        &mut self,
        _manager: &mut Manager<'_, D>,
        _env: &mut Env<'_>,
        _from: u32,
        _failure: Option<Failure>,
        _drop: RelayDrop,
    ) {
    }
}
