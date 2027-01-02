//! Routing on top of a [`Manager`]: link sessions become neighbors, routing
//! control messages go both ways and next hops follow the route table.

use super::{LinkCarrier, RouteEnv, RouteOutput, RouteSigner, Router, RoutingDirectory};
use crate::{Env, Event, Frame, Manager, PeerDirectory};

/// The routing message types of §5.4.
fn is_routing(body: &[u8]) -> bool {
    matches!(body.first(), Some(0x01 | 0x02 | 0x10..=0x12 | 0x25 | 0x26))
}

/// The routing view of the manager's directory at this instant.
fn view<'m, D: PeerDirectory + RoutingDirectory>(
    manager: &'m Manager<'_, D>,
    env: &Env<'_>,
) -> RouteEnv<'m> {
    let directory = manager.directory();
    RouteEnv {
        now: env.now,
        unix: directory.now(env.wall, env.now).0.as_secs(),
        directory,
    }
}

impl<S: RouteSigner> Router<S> {
    /// Takes an event of the manager. True if it was routing's alone. Call
    /// [`Self::pump`] afterwards.
    pub fn on_event<D: PeerDirectory + RoutingDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
        event: &Event,
    ) -> bool {
        match event {
            Event::SessionUp { peer } => {
                let carrier: Option<LinkCarrier> = manager.link_carrier(env.now, *peer);
                if let Some(carrier) = carrier {
                    self.neighbor_up(&view(manager, env), *peer, carrier);
                }
                // A link came up under a route already given: say it again, so
                // that the manager knows the next hop was chosen over it.
                if let (Some(LinkCarrier::Udp), Some(&hop)) = (carrier, self.applied.get(peer)) {
                    let _ = manager.set_next_hop(env, *peer, Some(hop));
                }
                false
            }
            // Another carrier has another cost (§10.5).
            Event::PathChanged { peer, .. } => {
                if let Some(carrier) = manager.link_carrier(env.now, *peer) {
                    self.neighbor_up(&view(manager, env), *peer, carrier);
                }
                false
            }
            Event::Control {
                peer,
                relayed: false,
                body,
            } if is_routing(body) => {
                self.handle_control(&view(manager, env), *peer, body);
                true
            }
            _ => false,
        }
    }

    /// Runs due timers and hands messages and next hops to the manager. Returns
    /// what is left for the host. Call it after events and at
    /// [`Self::next_deadline`].
    pub fn pump<D: PeerDirectory + RoutingDirectory>(
        &mut self,
        manager: &mut Manager<'_, D>,
        env: &mut Env<'_>,
    ) -> Vec<RouteOutput> {
        let gone: Vec<u32> = self
            .neighbors
            .keys()
            .copied()
            .filter(|&node| manager.link_carrier(env.now, node).is_none())
            .collect();
        for node in gone {
            self.neighbor_down(&view(manager, env), node);
        }
        // Path switching may have given a routed node a link without a new
        // session (§8.7): measure it like any other.
        let linked: Vec<(u32, LinkCarrier)> = self
            .applied
            .keys()
            .filter(|&node| !self.neighbors.contains_key(node))
            .filter_map(|&node| Some((node, manager.link_carrier(env.now, node)?)))
            .collect();
        for (node, carrier) in linked {
            self.neighbor_up(&view(manager, env), node, carrier);
        }
        if env.now >= self.next_deadline() {
            self.tick(&view(manager, env));
        }
        let mut rest = Vec::new();
        while let Some(output) = self.poll_output() {
            match output {
                // A message that cannot leave is a lost datagram.
                RouteOutput::Send { to, body } => {
                    let _ = manager.send_control(env, to, &body);
                }
                RouteOutput::NextHop { node, hop } => {
                    // A refused route is offered again at the next change.
                    if !manager.set_next_hop(env, node, hop) {
                        self.applied.remove(&node);
                    }
                }
                other => rest.push(other),
            }
        }
        rest
    }

    /// The next hop for a frame of [`Event::Transit`] from `from`, to pass to
    /// [`Manager::relay`] once the node is allowed to forward it (§9).
    pub fn frame_hop(&self, from: u32, frame: &[u8]) -> Option<u32> {
        let target = Frame::parse(frame)?.target();
        self.next_hop(target).filter(|&hop| hop != from)
    }
}
