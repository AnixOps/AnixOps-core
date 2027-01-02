//! The lifetime of an open virtual interface, as legacy forwarding names it.

use crate::tun::Tun;

/// An R30 observer may use the open device's exact lifetime, never the
/// interface name alone. Failing to observe the identity leaves ordinary
/// networking available but cannot authorize a migration route.
pub(super) fn forwarding_interface(
    device: &Tun,
) -> Option<outbound_mesh::legacy_forwarding::Interface> {
    use std::num::NonZeroU64;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
    let namespace = NonZeroU64::new(std::fs::metadata("/proc/thread-self/ns/net").ok()?.ino())?;
    let ifindex = device.forwarding_ifindex()?;
    let mut current = NEXT_GENERATION.load(Ordering::Relaxed);
    let generation = loop {
        let next = current.checked_add(1)?;
        match NEXT_GENERATION.compare_exchange_weak(
            current,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(value) => break NonZeroU64::new(value)?,
            Err(actual) => current = actual,
        }
    };
    Some(outbound_mesh::legacy_forwarding::Interface {
        namespace,
        ifindex,
        generation,
    })
}
