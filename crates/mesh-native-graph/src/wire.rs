//! Bounds-checked little-endian reading and the graph hash (§0.5).

use blake2::{Blake2s256, Digest};

use crate::{GraphError, Prefix};

pub(crate) fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

#[derive(Clone, Copy)]
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub(crate) fn remaining(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn finish(&self) -> Result<(), GraphError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(GraphError::Encoding)
        }
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8], GraphError> {
        let (field, rest) = self.0.split_at_checked(count).ok_or(GraphError::Encoding)?;
        self.0 = rest;
        Ok(field)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], GraphError> {
        self.take(N)?.try_into().map_err(|_| GraphError::Encoding)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, GraphError> {
        let [byte] = self.array()?;
        Ok(byte)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, GraphError> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u32(&mut self) -> Result<u32, GraphError> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, GraphError> {
        self.array().map(u64::from_le_bytes)
    }

    /// A one-byte count bounded by `max`.
    pub(crate) fn count(&mut self, max: usize) -> Result<usize, GraphError> {
        let count = usize::from(self.u8()?);
        if count > max {
            return Err(GraphError::Record);
        }
        Ok(count)
    }

    pub(crate) fn prefix(&mut self) -> Result<Prefix, GraphError> {
        Prefix::decode(&self.array()?).map_err(|_| GraphError::Record)
    }

    /// A counted prefix list, strictly ascending in the certificate order.
    pub(crate) fn prefixes(&mut self, max: usize) -> Result<Vec<Prefix>, GraphError> {
        let count = self.count(max)?;
        let mut list = Vec::with_capacity(count);
        for _ in 0..count {
            let prefix = self.prefix()?;
            ascending(&list, &prefix)?;
            list.push(prefix);
        }
        Ok(list)
    }

    /// A region code (§2.2): 1 to 16 bytes of `[a-z0-9-]`.
    pub(crate) fn region(&mut self) -> Result<String, GraphError> {
        let count = self.count(16)?;
        let bytes = self.take(count)?;
        if bytes.is_empty() || !bytes.iter().all(|&byte| label_byte(byte)) {
            return Err(GraphError::Record);
        }
        Ok(bytes.iter().map(|&byte| char::from(byte)).collect())
    }

    /// A host label in normalized form (0 to 63 bytes, no edge hyphen).
    pub(crate) fn label(&mut self) -> Result<String, GraphError> {
        let count = self.count(63)?;
        let bytes = self.take(count)?;
        let edge_hyphen = bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-');
        if edge_hyphen || !bytes.iter().all(|&byte| label_byte(byte)) {
            return Err(GraphError::Record);
        }
        Ok(bytes.iter().map(|&byte| char::from(byte)).collect())
    }
}

/// A set-like list is encoded strictly ascending, so it has one byte form.
pub(crate) fn ascending<T: Ord>(list: &[T], next: &T) -> Result<(), GraphError> {
    if list.last().is_some_and(|last| last >= next) {
        return Err(GraphError::Order);
    }
    Ok(())
}

fn label_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
}
