//! Uniqueness and address rules across loaded member pages (§11.2).

use std::collections::{BTreeMap, BTreeSet};

use crate::{GraphError, MemberRecord, Prefix};

#[derive(Clone, Default)]
pub(crate) struct MemberIndex {
    /// Current and previous static keys.
    statics: BTreeMap<[u8; 32], u32>,
    signing: BTreeMap<[u8; 32], u32>,
    addresses4: BTreeMap<[u8; 4], u32>,
    addresses6: BTreeMap<[u8; 16], u32>,
    advertised: BTreeSet<(Prefix, u32)>,
}

/// Records a key for a node. A key held by another node is a contradiction.
fn claim<K: Ord>(map: &mut BTreeMap<K, u32>, key: K, node_id: u32) -> Result<(), GraphError> {
    if *map.entry(key).or_insert(node_id) != node_id {
        return Err(GraphError::Consistency);
    }
    Ok(())
}

impl MemberIndex {
    pub(crate) fn reserve_previous(
        &mut self,
        node_id: u32,
        static_pub: [u8; 32],
        sign_pub: [u8; 32],
    ) -> Result<(), GraphError> {
        claim(&mut self.statics, static_pub, node_id)?;
        claim(&mut self.signing, sign_pub, node_id)
    }

    pub(crate) fn node_by_static(&self, static_pub: &[u8; 32]) -> Option<u32> {
        self.statics.get(static_pub).copied()
    }

    pub(crate) fn add(
        &mut self,
        records: &[MemberRecord],
        local_subnets: &[Prefix],
    ) -> Result<(), GraphError> {
        for record in records {
            self.add_one(record, local_subnets)?;
        }
        // Both directions, so pages may arrive in any order.
        for record in records {
            self.check_coverage(record)?;
        }
        Ok(())
    }

    fn add_one(
        &mut self,
        record: &MemberRecord,
        local_subnets: &[Prefix],
    ) -> Result<(), GraphError> {
        let node_id = record.node_id;
        if let Some(member) = &record.native {
            claim(&mut self.statics, member.static_pub, node_id)?;
            claim(&mut self.signing, member.sign_pub, node_id)?;
        }
        let has4 = record.vaddr4 != [0; 4];
        let has6 = record.vaddr6 != [0; 16];
        if record.native.is_some() && !has4 && !has6 {
            return Err(GraphError::Record);
        }
        if has4 {
            if !local_subnets.iter().any(|s| s.covers_ipv4(&record.vaddr4)) {
                return Err(GraphError::Consistency);
            }
            claim(&mut self.addresses4, record.vaddr4, node_id)?;
        }
        if has6 {
            if !local_subnets.iter().any(|s| s.covers_ipv6(&record.vaddr6)) {
                return Err(GraphError::Consistency);
            }
            claim(&mut self.addresses6, record.vaddr6, node_id)?;
        }
        for prefix in &record.advertise {
            self.advertised.insert((*prefix, node_id));
        }
        Ok(())
    }

    /// No advertised prefix may cover another member's virtual address.
    fn check_coverage(&self, record: &MemberRecord) -> Result<(), GraphError> {
        let node_id = record.node_id;
        for prefix in &record.advertise {
            let (first, last) = bounds(prefix);
            let other = if prefix.family() == 4 {
                let mut low = [0; 4];
                let mut high = [0; 4];
                low.copy_from_slice(&first[..4]);
                high.copy_from_slice(&last[..4]);
                self.addresses4
                    .range(low..=high)
                    .any(|(_, &owner)| owner != node_id)
            } else {
                self.addresses6
                    .range(first..=last)
                    .any(|(_, &owner)| owner != node_id)
            };
            if other {
                return Err(GraphError::Consistency);
            }
        }
        let mut address4 = [0; 16];
        address4[..4].copy_from_slice(&record.vaddr4);
        if record.vaddr4 != [0; 4] {
            self.check_covered(4, address4, node_id)?;
        }
        if record.vaddr6 != [0; 16] {
            self.check_covered(6, record.vaddr6, node_id)?;
        }
        Ok(())
    }

    fn check_covered(&self, family: u8, address: [u8; 16], node_id: u32) -> Result<(), GraphError> {
        let width: u8 = if family == 4 { 32 } else { 128 };
        for length in 1..=width {
            let masked = mask(address, length);
            let Ok(prefix) = Prefix::new(family, length, masked) else {
                continue;
            };
            if self
                .advertised
                .range((prefix, 0)..=(prefix, u32::MAX))
                .any(|&(_, owner)| owner != node_id)
            {
                return Err(GraphError::Consistency);
            }
        }
        Ok(())
    }
}

fn mask(mut address: [u8; 16], length: u8) -> [u8; 16] {
    for (index, byte) in address.iter_mut().enumerate() {
        let bits = usize::from(length).saturating_sub(index * 8).min(8);
        *byte &= !(0xff_u8.checked_shr(bits as u32).unwrap_or(0));
    }
    address
}

/// First and last address of a prefix, in the 16-byte layout.
fn bounds(prefix: &Prefix) -> ([u8; 16], [u8; 16]) {
    let first = *prefix.address();
    let mut last = first;
    for (index, byte) in last.iter_mut().enumerate() {
        let bits = usize::from(prefix.prefix_len())
            .saturating_sub(index * 8)
            .min(8);
        *byte |= 0xff_u8.checked_shr(bits as u32).unwrap_or(0);
    }
    (first, last)
}
