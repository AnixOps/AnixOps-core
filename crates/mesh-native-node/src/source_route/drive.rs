//! Source routing on top of a [`Manager`].

use super::{PathDirectory, PathEnv, PathOutput, PathTopology, SourceRouter};
use crate::control::PATH_PROBE_ACK;
use crate::{Env, Event, Manager, PeerDirectory};

/// Runs `operation` with the view source routing has at this instant.
fn with_view<D: PeerDirectory + PathDirectory, T>(
    manager: &Manager<'_, D>,
    env: &mut Env<'_>,
    topology: &dyn PathTopology,
    operation: impl FnOnce(&mut PathEnv<'_>) -> T,
) -> T {
    let directory = manager.directory();
    let unix = directory.now(env.wall, env.now).0.as_secs();
    operation(&mut PathEnv {
        now: env.now,
        unix,
        directory,
        topology,
        entropy: &mut *env.entropy,
    })
}

impl SourceRouter {
    /// Takes an event of the manager. True if it was source routing's alone.
    /// Call [`Self::pump`] afterwards.
    pub fn on_event<D: PeerDirectory + PathDirectory>(
        &mut self,
        manager: &Manager<'_, D>,
        env: &mut Env<'_>,
        topology: &dyn PathTopology,
        event: &Event,
    ) -> bool {
        match event {
            Event::PathError { packet, .. } => {
                with_view(manager, env, topology, |view| {
                    self.on_path_error(view, packet);
                });
                true
            }
            Event::Control { peer, body, .. } if body.first() == Some(&PATH_PROBE_ACK) => {
                with_view(manager, env, topology, |view| {
                    self.on_probe_ack(view, *peer, body);
                });
                true
            }
            _ => false,
        }
    }

    /// Runs due timers and hands routes and probes to the manager. Returns what
    /// is left for the host: [`PathOutput::Status`] and
    /// [`PathOutput::Suspect`]. Call it after events and at
    /// [`Self::next_deadline`].
    pub fn pump<D: PeerDirectory + PathDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        topology: &dyn PathTopology,
    ) -> Vec<PathOutput> {
        if self.next_deadline().is_some_and(|at| env.now >= at) {
            with_view(manager, env, topology, |view| self.tick(view));
        }
        let mut rest = Vec::new();
        while let Some(output) = self.poll_output() {
            match output {
                PathOutput::Install { route_id, entry } => {
                    manager.set_source_path(route_id, entry);
                }
                PathOutput::Probe {
                    route_id,
                    nonce,
                    node,
                    first_hop,
                    via,
                    body,
                } => {
                    if manager
                        .send_probe(env, node, (first_hop, &via), &body)
                        .is_err()
                    {
                        self.probe_unsent(env.now, route_id, nonce);
                    }
                }
                other => rest.push(other),
            }
        }
        rest
    }
}
