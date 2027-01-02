//! The `native` status of a network (agent contract §7.8).

use std::net::IpAddr;

use mesh_native_graph::{Certificate, Lookup};
use mesh_native_node::{PathKind, PeerDirectory};
use outbound_mesh::control_device::{
    NativeCertificate, NativeFailure, NativeGraph, NativePath, NativePeer, NativeState,
    NativeStatus, MAX_NATIVE_PEERS,
};

use super::{wall, Engine, Tunnel};

impl<T: Tunnel> Engine<'_, T> {
    pub(super) fn status(&mut self) -> NativeStatus {
        let now = self.clock.now();
        let certificate = self.state.identity().ok().flatten().and_then(|identity| {
            let certificate = Certificate::decode(&identity.current.certificate).ok()?;
            let fields = certificate.fields();
            Some(NativeCertificate {
                generation: u64::from(fields.generation),
                not_after: fields.not_after,
            })
        });
        let graph = self.host.as_ref().map(|host| {
            let directory = host.manager().directory();
            let header = directory.snapshot().manifest().header();
            NativeGraph {
                version: header.version,
                valid_until: header.valid_until,
                expired: directory.now(wall(), now).0.as_secs() > header.valid_until,
            }
        });
        let mut peers = Vec::new();
        if let Some(host) = self.host.as_mut() {
            let known = &self.peers;
            self.clock.run(|env| {
                host.with_manager(env, |manager, env| {
                    for &node in known.iter().take(MAX_NATIVE_PEERS) {
                        let path = manager.session_path(env.now, node);
                        let snapshot = manager.directory().snapshot();
                        let Lookup::Present(record) = snapshot.lookup(node) else {
                            continue;
                        };
                        let address = match record.vaddr4 {
                            [0, 0, 0, 0] => IpAddr::from(record.vaddr6),
                            v4 => IpAddr::from(v4),
                        };
                        peers.push(NativePeer {
                            address,
                            session: path.is_some(),
                            path: path.map(|path| match path {
                                PathKind::Udp => NativePath::Udp,
                                PathKind::Tcp => NativePath::Tcp,
                                PathKind::Relay => NativePath::Relay,
                            }),
                        });
                    }
                });
            });
        }
        let expired = certificate.is_some_and(|held| held.not_after < wall().0.as_secs());
        let code = match self.failure {
            None if expired => Some("certificate_expired"),
            None if graph.is_some_and(|graph| graph.expired) => Some("graph_expired"),
            code => code,
        };
        NativeStatus {
            // Only an active network has an engine.
            state: if self.host.is_some() {
                NativeState::Active
            } else {
                NativeState::Failed
            },
            failure: code.map(|code| NativeFailure {
                code: code.to_owned(),
                detail: String::new(),
            }),
            certificate,
            graph,
            peers,
        }
    }
}
