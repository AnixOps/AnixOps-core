//! Driver entry points and the embedded path query channel.

use std::io;
use std::net::IpAddr;
use std::time::Instant;

use tokio::sync::{mpsc, oneshot};

use super::{run_inner, Channels, LegacyWitnessServer, Listeners, MigrationRoutes};
use crate::node::Node;
use crate::secure::noise::KeyPair;
use crate::{MeshSettings, ResolvedProbe};

pub(crate) struct PathQuery {
    pub destination: IpAddr,
    pub packet_len: usize,
    /// For an active sample, the expected path, one-based hop and deadline.
    pub sample: Option<(ResolvedProbe, usize, Instant)>,
    /// A gateway Echo to send on the route selected for `destination`, with
    /// the path the caller measured (spec §14.1, advertised subnets).
    pub echo: Option<(Vec<u8>, ResolvedProbe)>,
    pub reply: oneshot::Sender<Option<ResolvedProbe>>,
}

impl PathQuery {
    pub(super) fn handle(self, node: &mut Node, now: Instant) {
        if self.echo.is_some() {
            node.send_route_echo(self, now);
        } else if self.sample.is_some() {
            node.sample_waypoint(self, now);
        } else {
            let path = node.resolved_probe_path(self.destination, self.packet_len, now);
            let _ = self.reply.send(path);
        }
    }
}

pub(super) async fn next_path_query(
    receiver: &mut Option<mpsc::Receiver<PathQuery>>,
) -> Option<PathQuery> {
    match receiver {
        Some(receiver) => receiver.recv().await,
        None => std::future::pending().await,
    }
}

/// Runs one network until `shutdown` turns true.
pub async fn run(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    channels: Channels,
) -> io::Result<()> {
    run_with_migration(settings, static_key, listeners, channels, None).await
}

/// Runs a network with an optional local channel for installed migration routes.
pub async fn run_with_migration(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    channels: Channels,
    migration: Option<mpsc::Receiver<MigrationRoutes>>,
) -> io::Result<()> {
    run_with_migration_and_witness(settings, static_key, listeners, channels, migration, None).await
}

/// The witness channel is optional and never changes routing or transport.
pub async fn run_with_migration_and_witness(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    channels: Channels,
    migration: Option<mpsc::Receiver<MigrationRoutes>>,
    witness: Option<LegacyWitnessServer>,
) -> io::Result<()> {
    run_inner(
        settings, static_key, listeners, channels, migration, witness, None,
    )
    .await
}

#[cfg(feature = "outbound")]
pub(crate) async fn run_with_path_queries(
    settings: MeshSettings,
    static_key: KeyPair,
    listeners: Listeners,
    channels: Channels,
    path_queries: mpsc::Receiver<PathQuery>,
) -> io::Result<()> {
    run_inner(
        settings,
        static_key,
        listeners,
        channels,
        None,
        None,
        Some(path_queries),
    )
    .await
}
