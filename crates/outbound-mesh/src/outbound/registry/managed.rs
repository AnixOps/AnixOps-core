//! Whether a managed inventory may be taken, decided before anything changes.

use super::{different_instance_id, overlapping_virtual, Inner, ManagedApply, RegistryError};

/// Where a request that is not refused stands.
pub(super) enum Standing {
    /// The last one again: the revision it made.
    Repeated(u64),
    /// The next one: the revision it makes.
    Next(u64),
}

/// Checks a valid request against the current registry.
pub(super) fn standing(inner: &Inner, apply: &ManagedApply) -> Result<Standing, RegistryError> {
    if inner.closed {
        return Err(RegistryError::Closed);
    }
    let managed = &inner.managed;
    if let Some(last) = &managed.receipt {
        if last.epoch == apply.epoch
            && last.owner == apply.owner
            && last.request_id == apply.request_id
        {
            let same = last.expected_revision == apply.expected_revision
                && last.retire == apply.retire
                && inner
                    .networks
                    .values()
                    .filter(|row| row.managed_id.is_some())
                    .count()
                    == apply.networks.len()
                && apply.networks.iter().all(|(id, settings)| {
                    inner
                        .networks
                        .get(&settings.network_name)
                        .is_some_and(|row| {
                            row.managed_id.as_ref() == Some(id) && row.settings == *settings
                        })
                });
            return same
                .then_some(Standing::Repeated(managed.revision))
                .ok_or(RegistryError::ManagedRevisionConflict);
        }
    }
    if managed.epoch.as_ref() != Some(&apply.epoch) || managed.revision != apply.expected_revision {
        return Err(RegistryError::ManagedRevisionConflict);
    }
    if managed
        .owner
        .as_ref()
        .is_some_and(|owner| owner != &apply.owner)
    {
        return Err(RegistryError::ManagedOwnerConflict);
    }
    let revision = managed
        .revision
        .checked_add(1)
        .ok_or(RegistryError::ManagedRevisionConflict)?;
    for (id, settings) in &apply.networks {
        if inner
            .networks
            .get(&settings.network_name)
            .is_some_and(|row| row.managed_id.as_ref() != Some(id))
        {
            return Err(RegistryError::ManagedOwnerConflict);
        }
        if inner
            .networks
            .values()
            .any(|row| row.managed_id.is_none() && overlapping_virtual(settings, row))
        {
            return Err(RegistryError::ManagedOwnerConflict);
        }
    }
    if let Some((_, first)) = apply.networks.first() {
        if inner
            .networks
            .values()
            .any(|row| row.managed_id.is_none() && different_instance_id(first, row))
        {
            return Err(RegistryError::InstanceIdMismatch);
        }
    }
    Ok(Standing::Next(revision))
}

#[cfg(feature = "mesh-native")]
impl super::Registry {
    /// Whether the valid request `apply` would be taken now; changes nothing.
    pub(in crate::outbound) fn vet_managed(
        &self,
        apply: &ManagedApply,
    ) -> Result<(), RegistryError> {
        standing(&self.lock(), apply).map(|_| ())
    }
}
