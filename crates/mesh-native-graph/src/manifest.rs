//! Manifest encoding and the digests defined over it (§11.2).

use crate::wire::{hash, Reader};
use crate::GraphError;

pub const MAX_MANIFEST_LEN: usize = 40 * 1024;
pub const MAX_PAGE_LEN: usize = 8192;
pub const MAX_PAGES: usize = 512;
pub const MAX_TOTAL_PAGE_BYTES: u64 = 4 << 20;
const PAGE_HEADER_LEN: usize = 5;
const MAX_VERSION: u64 = 1 << 62;
const MAX_VALIDITY: u64 = 7 * 24 * 60 * 60;
const FLAG_NATIVE_ONLY: u8 = 1;

const MANIFEST_DOMAIN: &[u8] = b"mesh-native/1 manifest\0";
const SIGNATURE_DOMAIN: &[u8] = b"mesh-native/1 graph\0";
const ROOT_DOMAIN: &[u8] = b"mesh-native/1 graph-root\0";
const RC_DIGEST_DOMAIN: &[u8] = b"mesh-native/1 rcdigest\0";

/// The ten page kinds of version 1.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum PageKind {
    Members = 1,
    Directory = 2,
    Relays = 3,
    AccessList = 4,
    Revocations = 5,
    CaKeys = 6,
    Rotations = 7,
    Names = 8,
    Renewals = 9,
    Suspensions = 10,
}

impl PageKind {
    fn decode(value: u8) -> Result<Self, GraphError> {
        Ok(match value {
            1 => Self::Members,
            2 => Self::Directory,
            3 => Self::Relays,
            4 => Self::AccessList,
            5 => Self::Revocations,
            6 => Self::CaKeys,
            7 => Self::Rotations,
            8 => Self::Names,
            9 => Self::Renewals,
            10 => Self::Suspensions,
            _ => return Err(GraphError::UnknownPageKind),
        })
    }

    /// Whether every node must hold all pages of this kind. The other kinds may
    /// be loaded on demand.
    pub fn always_loaded(self) -> bool {
        !matches!(self, Self::Members | Self::Relays | Self::Names)
    }

    fn has_first_id(self) -> bool {
        matches!(self, Self::Members | Self::Rotations | Self::Renewals)
    }

    fn has_rc_hash(self) -> bool {
        matches!(self, Self::Members | Self::Directory)
    }

    fn root_controlled(self) -> bool {
        matches!(
            self,
            Self::Members
                | Self::Directory
                | Self::AccessList
                | Self::CaKeys
                | Self::Rotations
                | Self::Names
        )
    }
}

/// One page reference. `first_id` and `len` are addressing hints checked on load.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageItem {
    pub kind: PageKind,
    pub index: u16,
    pub first_id: u32,
    pub len: u32,
    pub hash: [u8; 32],
    /// Present for member and directory pages only.
    pub rc_hash: Option<[u8; 32]>,
}

/// Fixed manifest fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManifestHeader {
    pub flags: u8,
    pub network_id: [u8; 16],
    pub version: u64,
    pub issued_at: u64,
    pub valid_until: u64,
    pub rc_version: u64,
    pub rc_digest: [u8; 32],
    pub rs_digest: [u8; 32],
    pub rc_signed_at: u64,
}

impl ManifestHeader {
    pub fn native_only_network(&self) -> bool {
        self.flags & FLAG_NATIVE_ONLY != 0
    }
}

/// A canonically encoded manifest. Decoding does not verify any signature.
#[derive(Clone, Debug)]
pub struct Manifest {
    header: ManifestHeader,
    pages: Vec<PageItem>,
    signed: Vec<u8>,
    ca_key_id: u8,
    ca_signature: [u8; 64],
    root_signature: Option<[u8; 64]>,
}

impl Manifest {
    pub fn decode(bytes: &[u8]) -> Result<Self, GraphError> {
        if bytes.len() > MAX_MANIFEST_LEN {
            return Err(GraphError::SizeLimit);
        }
        let mut reader = Reader::new(bytes);
        let header = decode_header(&mut reader)?;
        let pages = decode_pages(&mut reader)?;
        check_page_list(&pages)?;
        let signed_len = bytes.len() - reader.remaining();
        let sig_count = reader.u8()?;
        if !(1..=2).contains(&sig_count) {
            return Err(GraphError::Header);
        }
        let (ca_key_id, ca_signature) = decode_signature(&mut reader, 0)?;
        let root_signature = if sig_count == 2 {
            let (key_id, signature) = decode_signature(&mut reader, 1)?;
            if key_id != 0 {
                return Err(GraphError::Header);
            }
            Some(signature)
        } else {
            None
        };
        reader.finish()?;
        Ok(Self {
            header,
            pages,
            signed: bytes[..signed_len].to_vec(),
            ca_key_id,
            ca_signature,
            root_signature,
        })
    }

    pub fn header(&self) -> &ManifestHeader {
        &self.header
    }

    pub fn pages(&self) -> &[PageItem] {
        &self.pages
    }

    pub fn ca_key_id(&self) -> u8 {
        self.ca_key_id
    }

    pub(crate) fn ca_signature(&self) -> &[u8; 64] {
        &self.ca_signature
    }

    pub(crate) fn root_signature(&self) -> Option<&[u8; 64]> {
        self.root_signature.as_ref()
    }

    /// `manifest_hash`: covers the signed content, never the signatures.
    pub fn hash(&self) -> [u8; 32] {
        hash(&[MANIFEST_DOMAIN, &self.signed])
    }

    /// The message the network CA signs.
    pub fn signing_message(&self) -> Vec<u8> {
        [SIGNATURE_DOMAIN, self.signed.as_slice()].concat()
    }

    /// The message the offline root signs.
    pub fn root_signing_message(&self) -> Vec<u8> {
        let h = &self.header;
        [
            ROOT_DOMAIN,
            &h.network_id,
            &h.rc_version.to_le_bytes(),
            &h.rc_signed_at.to_le_bytes(),
            &h.rc_digest,
            &h.rs_digest,
        ]
        .concat()
    }

    /// Recomputes `rc_digest` from the manifest alone.
    pub fn root_content_digest(&self) -> [u8; 32] {
        let items: Vec<&PageItem> = self
            .pages
            .iter()
            .filter(|item| item.kind.root_controlled())
            .collect();
        let mut body = Vec::with_capacity(items.len() * 35);
        for item in &items {
            body.push(item.kind as u8);
            body.extend_from_slice(&item.index.to_le_bytes());
            body.extend_from_slice(&item.rc_hash.unwrap_or(item.hash));
        }
        // At most MAX_PAGES items, so the count fits.
        let count = (items.len() as u16).to_le_bytes();
        hash(&[
            RC_DIGEST_DOMAIN,
            &self.header.network_id,
            &[self.header.flags],
            &count,
            &body,
        ])
    }
}

fn decode_header(reader: &mut Reader<'_>) -> Result<ManifestHeader, GraphError> {
    if reader.array::<4>()? != *b"MNG1" || reader.u8()? != 1 {
        return Err(GraphError::Header);
    }
    let flags = reader.u8()?;
    if flags & !FLAG_NATIVE_ONLY != 0 || reader.u16()? != 0 {
        return Err(GraphError::Header);
    }
    let header = ManifestHeader {
        flags,
        network_id: reader.array()?,
        version: reader.u64()?,
        issued_at: reader.u64()?,
        valid_until: reader.u64()?,
        rc_version: reader.u64()?,
        rc_digest: reader.array()?,
        rs_digest: reader.array()?,
        rc_signed_at: reader.u64()?,
    };
    if header.version == 0 || header.version > MAX_VERSION {
        return Err(GraphError::VersionRange);
    }
    let lifetime = header.valid_until.checked_sub(header.issued_at);
    if !matches!(lifetime, Some(1..=MAX_VALIDITY)) {
        return Err(GraphError::Window);
    }
    Ok(header)
}

fn decode_pages(reader: &mut Reader<'_>) -> Result<Vec<PageItem>, GraphError> {
    let count = usize::from(reader.u16()?);
    if count > MAX_PAGES {
        return Err(GraphError::SizeLimit);
    }
    let mut pages = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = PageKind::decode(reader.u8()?)?;
        pages.push(PageItem {
            kind,
            index: reader.u16()?,
            first_id: reader.u32()?,
            len: reader.u32()?,
            hash: reader.array()?,
            rc_hash: if kind.has_rc_hash() {
                Some(reader.array()?)
            } else {
                None
            },
        });
    }
    Ok(pages)
}

fn check_page_list(pages: &[PageItem]) -> Result<(), GraphError> {
    let mut total = 0_u64;
    for item in pages {
        let len = item.len as usize;
        if !(PAGE_HEADER_LEN..=MAX_PAGE_LEN).contains(&len) {
            return Err(GraphError::SizeLimit);
        }
        total += u64::from(item.len);
        if item.kind.has_first_id() == (item.first_id == 0) {
            return Err(GraphError::PageList);
        }
    }
    if total > MAX_TOTAL_PAGE_BYTES {
        return Err(GraphError::SizeLimit);
    }
    for pair in pages.windows(2) {
        let (a, b) = (&pair[0], &pair[1]);
        let ordered = (a.kind, a.index) < (b.kind, b.index);
        let ids = a.kind != b.kind || !a.kind.has_first_id() || a.first_id < b.first_id;
        if !ordered || !ids {
            return Err(GraphError::PageList);
        }
    }
    Ok(())
}

fn decode_signature(reader: &mut Reader<'_>, role: u8) -> Result<(u8, [u8; 64]), GraphError> {
    if reader.u8()? != role {
        return Err(GraphError::Header);
    }
    Ok((reader.u8()?, reader.array()?))
}
