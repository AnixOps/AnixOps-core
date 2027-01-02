//! Moving events and messages between the parts, and their timers.

use mesh_native_core::MonoMs;
use mesh_native_node::routing::RouteOutput;
use mesh_native_node::{Env, Event, Output, SpreadOutput};

use crate::graph::spread_env;
use crate::rotation::Staged;
use crate::{Host, HostOutput, Store};

/// The control message types of §§11.6 and 11.7.
fn is_spreading(body: &[u8]) -> bool {
    matches!(body.first(), Some(0x60..=0x65))
}

impl<S: Store> Host<'_, S> {
    /// Runs every due timer.
    pub fn tick(&mut self, env: &mut Env<'_>) {
        self.manager.tick(env);
        self.nat.tick(&mut self.manager, env);
        self.relay.tick(env.now);
        let mut spreading = spread_env(&self.trust, self.manager.directory(), env);
        self.spread.tick(&mut spreading);
        self.switch_if_due(env);
        self.keep_links(env);
        self.persist(env, false);
        self.drive(env);
    }

    /// The earliest instant at which [`Self::tick`] has work.
    pub fn next_deadline(&self, now: MonoMs) -> Option<MonoMs> {
        self.manager
            .next_deadline()
            .into_iter()
            .chain(self.nat.next_deadline(&self.manager, now))
            .chain(Some(self.router.next_deadline()))
            .chain(Some(self.peering.next_deadline()))
            .chain(self.spread.next_deadline(now))
            .chain(self.relay.next_deadline())
            .chain(self.staged.as_ref().and_then(Staged::due))
            .min()
    }

    /// Stores the replay state that is due (§3.7), every initiator timestamp
    /// when shutting down, and pending revocations that could not be stored
    /// before. [`Self::tick`] does it while running.
    pub fn persist(&mut self, env: &mut Env<'_>, shutting_down: bool) {
        if self.pending_unsaved {
            self.save_pending();
        }
        if let Some(snapshot) = self.manager.responder_snapshot(env) {
            if self.store.save_replay(snapshot).is_err() {
                self.store_failed();
            }
        }
        let timestamps = self.manager.timestamp_snapshots(env, shutting_down);
        if !timestamps.is_empty() && self.store.save_initiators(&timestamps).is_err() {
            self.store_failed();
        }
    }

    /// Runs the parts until none has anything left for another.
    pub(crate) fn drive(&mut self, env: &mut Env<'_>) {
        loop {
            self.sync_links(env);
            self.pump_routes(env);
            while let Some(output) = self.spread.poll_output() {
                self.on_spread(env, output);
            }
            let mut handled = false;
            while let Some(output) = self.manager.poll_output() {
                handled = true;
                match output {
                    Output::Event(event) => self.on_event(env, event),
                    other => self.outputs.push_back(HostOutput::Carrier(other)),
                }
            }
            if !handled {
                return;
            }
        }
    }

    /// Offers an event to each part in turn; what none takes is the host's.
    fn on_event(&mut self, env: &mut Env<'_>, event: Event) {
        let Some(event) = self.nat.handle_event(&mut self.manager, env, event) else {
            return;
        };
        let router = &self.router;
        let route = |target| router.next_hop(target);
        let Some(event) = self
            .relay
            .handle_event(&mut self.manager, env, event, route)
        else {
            return;
        };
        if self.router.on_event(&mut self.manager, env, &event) {
            return;
        }
        match &event {
            Event::SessionUp { peer } | Event::PathChanged { peer, .. } => {
                self.link_up(env, *peer);
            }
            Event::Control {
                peer,
                relayed: false,
                body,
            } if is_spreading(body) => {
                self.link_up(env, *peer);
                let mut spreading = spread_env(&self.trust, self.manager.directory(), env);
                self.spread.handle(&mut spreading, *peer, body);
                return;
            }
            _ => {}
        }
        let event = match event {
            Event::Packet { peer, packet } => match self.arriving(env, peer, packet) {
                Some(packet) => Event::Packet { peer, packet },
                None => return,
            },
            other => other,
        };
        self.outputs.push_back(HostOutput::Event(event));
    }

    fn link_up(&mut self, env: &mut Env<'_>, peer: u32) {
        if self.manager.link_carrier(env.now, peer).is_none() || !self.links.insert(peer) {
            return;
        }
        let mut spreading = spread_env(&self.trust, self.manager.directory(), env);
        self.spread.link_up(&mut spreading, peer);
    }

    /// Tells the spreading layer of links that are gone.
    fn sync_links(&mut self, env: &mut Env<'_>) {
        let now = env.now;
        let gone: Vec<u32> = self
            .links
            .iter()
            .copied()
            .filter(|&node| self.manager.link_carrier(now, node).is_none())
            .collect();
        for node in gone {
            self.links.remove(&node);
            let mut spreading = spread_env(&self.trust, self.manager.directory(), env);
            self.spread.link_down(&mut spreading, node);
        }
    }

    fn pump_routes(&mut self, env: &mut Env<'_>) {
        for output in self.router.pump(&mut self.manager, env) {
            // Traces are not asked for yet.
            if let RouteOutput::Refresh { node } = output {
                self.outputs.push_back(HostOutput::RefreshPage { node });
            }
        }
    }

    fn on_spread(&mut self, env: &mut Env<'_>, output: SpreadOutput) {
        let output = match output {
            SpreadOutput::Send { peer, body } => {
                // A message that cannot leave is a lost datagram.
                let _ = self.manager.send_control(env, peer, &body);
                return;
            }
            SpreadOutput::PendingChanged => return self.apply_pending(env),
            SpreadOutput::Refresh => HostOutput::RefreshGraph,
            SpreadOutput::PageRefresh { node } => HostOutput::RefreshPage { node },
            SpreadOutput::Report(report) => HostOutput::Report(report),
        };
        self.outputs.push_back(output);
    }
}
