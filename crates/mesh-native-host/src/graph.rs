//! The adopted network graph: adoption, persistence and what it changes in the
//! parts (§§2.7, 11.3, 11.4 and 11.7).

use std::collections::BTreeMap;

use mesh_native_core::WallTime;
use mesh_native_graph::{
    adopt, Capabilities, Clock, Enrollment, Snapshot, TransitionKind, TrustState, VerifiedGraph,
};
use mesh_native_node::nat::{graph_exclusions, Exclusions};
use mesh_native_node::routing::RouteEnv;
use mesh_native_node::{Env, GraphDirectory, Manager, PeerDirectory, SpreadEnv};

use crate::{Host, HostError, Kept, Store, Stored};

/// What graphs are adopted under.
pub(crate) struct Trust {
    pub(crate) enrollment: Enrollment,
    pub(crate) state: TrustState,
    /// The wall clock was synchronized within the last 24 hours.
    pub(crate) clock_reliable: bool,
}

impl Trust {
    fn clock(&self, wall: WallTime, elapsed: u64) -> Clock {
        Clock {
            wall: wall.0.as_secs(),
            elapsed,
            reliable: self.clock_reliable,
        }
    }
}

/// Adopts a graph without a usable cached one and stores it: after enrollment,
/// with the default `kept`, or when only the cached graph was lost. What the
/// node had accepted before then still counts, so an older graph is refused
/// (§11.4 point 2). Pass the result to [`Host::open`].
pub fn first_graph<S: Store>(
    enrollment: &Enrollment,
    kept: Kept,
    wall: WallTime,
    clock_reliable: bool,
    manifest: &[u8],
    pages: &[&[u8]],
    store: &mut S,
) -> Result<Stored, HostError> {
    let clock = Clock {
        wall: wall.0.as_secs(),
        elapsed: 0,
        reliable: clock_reliable,
    };
    let (_, state) =
        adopt(enrollment, &kept.state, clock, manifest, pages).map_err(HostError::Graph)?;
    store
        .save_graph(&state, manifest, pages)
        .map_err(HostError::Store)?;
    Ok(Stored {
        state,
        manifest: manifest.to_vec(),
        pages: pages.iter().map(|page| page.to_vec()).collect(),
        pending: kept.pending,
        replay: kept.replay,
    })
}

pub(crate) fn spread_env<'a>(
    trust: &'a Trust,
    directory: &'a GraphDirectory,
    env: &'a mut Env<'_>,
) -> SpreadEnv<'a> {
    SpreadEnv {
        now: env.now,
        clock: trust.clock(env.wall, directory.elapsed_secs(env.now)),
        entropy: &mut *env.entropy,
        enrollment: &trust.enrollment,
        state: &trust.state,
        graph: directory.snapshot(),
    }
}

pub(crate) fn route_env<'a>(
    manager: &'a Manager<'_, GraphDirectory>,
    env: &Env<'_>,
) -> RouteEnv<'a> {
    let directory = manager.directory();
    RouteEnv {
        now: env.now,
        unix: directory.now(env.wall, env.now).0.as_secs(),
        directory,
    }
}

/// The signing keys of every loaded active member, the previous one included
/// during a rotation.
fn sign_keys(snapshot: &Snapshot) -> BTreeMap<u32, Vec<[u8; 32]>> {
    snapshot
        .active_members()
        .filter_map(|record| {
            let current = record.native.as_ref()?.sign_pub;
            let previous = snapshot
                .transitions(record.node_id)
                .iter()
                .filter_map(|transition| match transition.kind {
                    TransitionKind::Rotation { prev_sign_pub, .. } => Some(prev_sign_pub),
                    TransitionKind::Renewal => None,
                });
            let keys = std::iter::once(current).chain(previous).collect();
            Some((record.node_id, keys))
        })
        .collect()
}

/// The members other than `own` with the `reflect` capability (§8.3).
fn reflectors(snapshot: &Snapshot, own: u32) -> Vec<u32> {
    snapshot
        .active_members()
        .filter(|record| record.node_id != own)
        .filter(|record| {
            record
                .native
                .as_ref()
                .is_some_and(|native| native.caps.contains(Capabilities::REFLECT))
        })
        .map(|record| record.node_id)
        .collect()
}

impl<S: Store> Host<'_, S> {
    /// Adopts a newly delivered graph. `pages` holds every page this node
    /// keeps, members included. The graph is stored before anything uses it; on
    /// an error nothing changes.
    pub fn apply_graph(
        &mut self,
        env: &mut Env<'_>,
        manifest: &[u8],
        pages: &[&[u8]],
    ) -> Result<(), HostError> {
        let elapsed = self.manager.directory().elapsed_secs(env.now);
        let clock = self.trust.clock(env.wall, elapsed);
        let (snapshot, state) = adopt(
            &self.trust.enrollment,
            &self.trust.state,
            clock,
            manifest,
            pages,
        )
        .map_err(HostError::Graph)?;
        self.store
            .save_graph(&state, manifest, pages)
            .map_err(HostError::Store)?;
        self.trust.state = state;
        self.manager.directory_mut().replace(snapshot, env.now);
        self.directory_changed(env);
        let mut spreading = spread_env(&self.trust, self.manager.directory(), env);
        self.spread.adopted(&mut spreading, manifest, pages);
        self.drive(env);
        Ok(())
    }

    /// Stores and installs the pending revocations of §11.7. They are applied
    /// even when storing fails: they only restrict.
    pub(crate) fn apply_pending(&mut self, env: &mut Env<'_>) {
        self.save_pending();
        self.manager
            .directory_mut()
            .set_pending(self.spread.pending());
        self.directory_changed(env);
    }

    /// Tells every part that the directory's content changed.
    pub(crate) fn directory_changed(&mut self, env: &mut Env<'_>) {
        self.revision = self.revision.wrapping_add(1);
        self.load_directory();
        self.manager.directory_changed(env);
        self.relay.directory_changed(self.manager.directory());
        self.nat.directory_changed(&self.manager);
        self.router
            .directory_changed(&route_env(&self.manager, env));
        self.observe_rotation(env);
    }

    /// What the parts read out of the graph ahead of time.
    pub(crate) fn load_directory(&mut self) {
        let snapshot = self.manager.directory().snapshot();
        self.keys.set_members(sign_keys(snapshot));
        let mut excluded = graph_exclusions(snapshot);
        excluded.extend_from_slice(&self.excluded);
        self.nat
            .set_reflectors(reflectors(snapshot, self.manager.node_id()));
        self.nat
            .set_filter(Exclusions(excluded), self.on_link.clone());
    }
}
