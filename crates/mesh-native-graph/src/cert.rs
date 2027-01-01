//! Mesh-native v1 certificate codec and hashes (§§2.2–2.4).

use blake2::{Blake2s256, Digest};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::prefixes::{Prefix, PrefixError};
use crate::signatures::{valid_x25519_key, Ed25519PublicKey, SignatureError};

const HEADER_LEN: usize = 4;
const SIGNATURE_LEN: usize = 64;
const PUBLIC_KEY_LEN: usize = 32;
const MIN_WIRE_LEN: usize = 204;
const MAX_WIRE_LEN: usize = 746;
const MAX_INSTANCE_LEN: usize = 64;
const MAX_REGION_LEN: usize = 16;
const MAX_GROUPS: usize = 16;
const MAX_PREFIXES: usize = 12;
const VERSION: u8 = 1;
const SIGNATURE_DOMAIN: &[u8] = b"mesh-native/1 cert\0";

/// Local rejection reason for malformed certificate bytes or fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateError {
    Length,
    Version,
    NodeId,
    InstanceId,
    Region,
    StaticKey,
    SigningKey,
    Role,
    Capabilities,
    GroupCount,
    GroupOrder,
    GroupReserved,
    PrefixCount,
    Prefix(PrefixError),
    PrefixOrder,
    AccessAuthorization,
    FullRoleRequired,
    AdvertiseOutsideAllowedSource,
    SharedIpv4Advertise,
    VirtualAddress,
    Lifetime,
}

/// One of the six legal role bitmaps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Role {
    Access = 0x01,
    Full = 0x02,
    FullBorder = 0x06,
    Relay = 0x08,
    FullRelay = 0x0a,
    FullBorderRelay = 0x0e,
}

impl Role {
    pub fn bits(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for Role {
    type Error = CertificateError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Access),
            0x02 => Ok(Self::Full),
            0x06 => Ok(Self::FullBorder),
            0x08 => Ok(Self::Relay),
            0x0a => Ok(Self::FullRelay),
            0x0e => Ok(Self::FullBorderRelay),
            _ => Err(CertificateError::Role),
        }
    }
}

/// The six known capability bits. Certificate validation enforces their role constraints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capabilities(u32);

impl Capabilities {
    pub const NATIVE_ONLY: Self = Self(1 << 0);
    pub const WAYPOINT: Self = Self(1 << 1);
    pub const EXT_BRIDGE: Self = Self(1 << 2);
    pub const HOST_GATEWAY: Self = Self(1 << 3);
    pub const REFLECT: Self = Self(1 << 4);
    pub const LOW_POWER: Self = Self(1 << 5);

    pub fn bits(self) -> u32 {
        self.0
    }

    pub fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}

impl TryFrom<u32> for Capabilities {
    type Error = CertificateError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if value & !0x3f != 0 {
            return Err(CertificateError::Capabilities);
        }
        Ok(Self(value))
    }
}

/// Certificate fields in wire order following the version and body length header.
#[derive(Clone)]
pub struct CertificateFields {
    pub ca_key_id: u8,
    pub network_id: [u8; 16],
    pub node_id: u32,
    pub instance_id: String,
    pub static_pub: [u8; 32],
    pub sign_pub: [u8; 32],
    pub region: String,
    pub role: Role,
    pub groups: Vec<u16>,
    pub allowed_src: Vec<Prefix>,
    pub advertise: Vec<Prefix>,
    pub caps: Capabilities,
    pub vaddr4: [u8; 4],
    pub vaddr6: [u8; 16],
    pub not_before: u64,
    pub not_after: u64,
    pub generation: u32,
}

/// Locally computed hashes of a canonical certificate.
#[derive(Clone, Copy)]
pub struct CertificateHashes {
    pub cert_hash: [u8; 32],
    pub core_hash: [u8; 32],
    pub auth_hash: [u8; 32],
}

/// A structurally valid certificate with its exact canonical bytes.
///
/// Callers verify the signature and graph authorization before trusting the fields.
pub struct Certificate {
    bytes: Vec<u8>,
    fields: CertificateFields,
    public_keys_offset: usize,
    signing_key: Ed25519PublicKey,
}

impl Certificate {
    /// Decodes and checks canonical fields and embedded public keys.
    pub fn decode(bytes: &[u8]) -> Result<Self, CertificateError> {
        Self::decode_with_signing_key(bytes, Ed25519PublicKey::from_bytes)
    }

    pub(crate) fn decode_with_signing_key(
        bytes: &[u8],
        admit_key: impl FnOnce(&[u8; 32]) -> Result<Ed25519PublicKey, SignatureError>,
    ) -> Result<Self, CertificateError> {
        if !(MIN_WIRE_LEN..=MAX_WIRE_LEN).contains(&bytes.len()) {
            return Err(CertificateError::Length);
        }
        if bytes[0] != VERSION {
            return Err(CertificateError::Version);
        }
        let body_len = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
        let signed_len = bytes.len() - SIGNATURE_LEN;
        if HEADER_LEN + body_len != signed_len {
            return Err(CertificateError::Length);
        }

        let mut body = Reader(&bytes[HEADER_LEN..signed_len]);
        let network_id = body.array()?;
        let node_id = u32::from_le_bytes(body.array()?);
        let instance_id = body.text(MAX_INSTANCE_LEN, CertificateError::InstanceId)?;
        let public_keys_offset = signed_len - body.0.len();
        let fields = CertificateFields {
            ca_key_id: bytes[1],
            network_id,
            node_id,
            instance_id,
            static_pub: body.array()?,
            sign_pub: body.array()?,
            region: body.text(MAX_REGION_LEN, CertificateError::Region)?,
            role: Role::try_from(body.byte()?)?,
            groups: body.groups()?,
            allowed_src: body.prefixes()?,
            advertise: body.prefixes()?,
            caps: Capabilities::try_from(u32::from_le_bytes(body.array()?))?,
            vaddr4: body.array()?,
            vaddr6: body.array()?,
            not_before: u64::from_le_bytes(body.array()?),
            not_after: u64::from_le_bytes(body.array()?),
            generation: u32::from_le_bytes(body.array()?),
        };
        if !body.0.is_empty() {
            return Err(CertificateError::Length);
        }
        validate_fields(&fields)?;
        if !valid_x25519_key(&fields.static_pub) {
            return Err(CertificateError::StaticKey);
        }
        let signing_key = admit_key(&fields.sign_pub).map_err(|_| CertificateError::SigningKey)?;
        Ok(Self {
            bytes: bytes.to_vec(),
            fields,
            public_keys_offset,
            signing_key,
        })
    }

    /// Encodes fields in wire order and applies the same canonical checks as decoding.
    pub fn from_fields(
        fields: &CertificateFields,
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<Self, CertificateError> {
        validate_encoded_counts(fields)?;
        let mut bytes = Vec::with_capacity(MAX_WIRE_LEN);
        bytes.extend_from_slice(&[VERSION, fields.ca_key_id, 0, 0]);
        bytes.extend_from_slice(&fields.network_id);
        bytes.extend_from_slice(&fields.node_id.to_le_bytes());
        bytes.push(fields.instance_id.len() as u8);
        bytes.extend_from_slice(fields.instance_id.as_bytes());
        bytes.extend_from_slice(&fields.static_pub);
        bytes.extend_from_slice(&fields.sign_pub);
        bytes.push(fields.region.len() as u8);
        bytes.extend_from_slice(fields.region.as_bytes());
        bytes.push(fields.role.bits());
        bytes.push(fields.groups.len() as u8);
        for group in &fields.groups {
            bytes.extend_from_slice(&group.to_le_bytes());
        }
        for prefixes in [&fields.allowed_src, &fields.advertise] {
            bytes.push(prefixes.len() as u8);
            for prefix in prefixes {
                bytes.extend_from_slice(&prefix.encode());
            }
        }
        bytes.extend_from_slice(&fields.caps.bits().to_le_bytes());
        bytes.extend_from_slice(&fields.vaddr4);
        bytes.extend_from_slice(&fields.vaddr6);
        bytes.extend_from_slice(&fields.not_before.to_le_bytes());
        bytes.extend_from_slice(&fields.not_after.to_le_bytes());
        bytes.extend_from_slice(&fields.generation.to_le_bytes());
        let body_len = (bytes.len() - HEADER_LEN) as u16;
        bytes[2..HEADER_LEN].copy_from_slice(&body_len.to_le_bytes());
        bytes.extend_from_slice(signature);
        Self::decode(&bytes)
    }

    pub fn fields(&self) -> &CertificateFields {
        &self.fields
    }

    pub fn signing_key(&self) -> &Ed25519PublicKey {
        &self.signing_key
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn encode(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Builds the Ed25519 message with the signature domain and original signed bytes.
    pub fn signing_message(&self) -> Vec<u8> {
        let signed_len = self.bytes.len() - SIGNATURE_LEN;
        let mut message = Vec::with_capacity(SIGNATURE_DOMAIN.len() + signed_len);
        message.extend_from_slice(SIGNATURE_DOMAIN);
        message.extend_from_slice(&self.bytes[..signed_len]);
        message
    }

    /// Selects the CA key by its wire ID. The lookup must supply only eligible pinned keys.
    pub fn verify_signature<'a>(
        &self,
        lookup: impl FnOnce(u8) -> Option<&'a Ed25519PublicKey>,
    ) -> Result<(), SignatureError> {
        let key = lookup(self.fields.ca_key_id).ok_or(SignatureError::UnknownCaKey)?;
        let signed_len = self.bytes.len() - SIGNATURE_LEN;
        let signature = self.bytes[signed_len..]
            .try_into()
            .map_err(|_| SignatureError::InvalidSignature)?;
        let message = Zeroizing::new(self.signing_message());
        key.verify(&message, signature)
    }

    /// Computes the three domain-separated hashes from the original certificate bytes.
    pub fn hashes(&self) -> CertificateHashes {
        let cert_hash = domain_hash(b"mesh-native/1 certhash\0", &self.bytes);
        let mut masked = Zeroizing::new(self.bytes.clone());
        masked[1] = 0;
        let validity_offset =
            masked.len() - SIGNATURE_LEN - 2 * size_of::<u64>() - size_of::<u32>();
        masked[validity_offset..].fill(0);
        let core_hash = domain_hash(b"mesh-native/1 corehash\0", &masked);
        masked[self.public_keys_offset..self.public_keys_offset + 2 * PUBLIC_KEY_LEN].fill(0);
        let auth_hash = domain_hash(b"mesh-native/1 authhash\0", &masked);
        CertificateHashes {
            cert_hash,
            core_hash,
            auth_hash,
        }
    }

    /// Computes the undomained static public key revocation identifier (§2.7).
    pub fn static_key_hash(&self) -> [u8; 16] {
        let span = self.public_keys_offset..self.public_keys_offset + PUBLIC_KEY_LEN;
        static_key_hash(&self.bytes[span])
    }
}

pub(crate) fn static_key_hash(public_key: &[u8]) -> [u8; 16] {
    let digest = Blake2s256::digest(public_key);
    let mut prefix = [0; 16];
    prefix.copy_from_slice(&digest[..16]);
    prefix
}

fn domain_hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}

fn validate_encoded_counts(fields: &CertificateFields) -> Result<(), CertificateError> {
    if fields.instance_id.len() > MAX_INSTANCE_LEN {
        return Err(CertificateError::InstanceId);
    }
    if fields.region.len() > MAX_REGION_LEN {
        return Err(CertificateError::Region);
    }
    if fields.groups.len() > MAX_GROUPS {
        return Err(CertificateError::GroupCount);
    }
    if fields.allowed_src.len() > MAX_PREFIXES || fields.advertise.len() > MAX_PREFIXES {
        return Err(CertificateError::PrefixCount);
    }
    Ok(())
}

fn validate_fields(fields: &CertificateFields) -> Result<(), CertificateError> {
    if fields.node_id == 0 {
        return Err(CertificateError::NodeId);
    }
    if !valid_instance(&fields.instance_id) {
        return Err(CertificateError::InstanceId);
    }
    if fields.region.is_empty()
        || !fields
            .region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(CertificateError::Region);
    }
    if fields.groups.contains(&u16::MAX) {
        return Err(CertificateError::GroupReserved);
    }
    if fields.groups.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(CertificateError::GroupOrder);
    }
    for prefixes in [&fields.allowed_src, &fields.advertise] {
        if prefixes.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(CertificateError::PrefixOrder);
        }
    }
    if !(3600..=2_592_000).contains(&fields.not_after.saturating_sub(fields.not_before)) {
        return Err(CertificateError::Lifetime);
    }
    validate_authorization(fields)
}

fn valid_instance(value: &str) -> bool {
    match value.as_bytes().split_first() {
        Some((first, rest)) => {
            first.is_ascii_alphanumeric()
                && rest
                    .iter()
                    .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }
        None => false,
    }
}

fn validate_authorization(fields: &CertificateFields) -> Result<(), CertificateError> {
    let caps = fields.caps;
    let access_caps = Capabilities::NATIVE_ONLY.bits() | Capabilities::LOW_POWER.bits();
    if fields.role == Role::Access
        && (!fields.advertise.is_empty()
            || !caps.contains(Capabilities::NATIVE_ONLY)
            || caps.bits() & !access_caps != 0)
    {
        return Err(CertificateError::AccessAuthorization);
    }
    // The access rule also excludes waypoint and reflect on the only role without
    // full, border or relay. All full-required bits are checked below.
    let full_caps = Capabilities::EXT_BRIDGE.bits() | Capabilities::HOST_GATEWAY.bits();
    if caps.bits() & full_caps != 0 && fields.role.bits() & Role::Full.bits() == 0 {
        return Err(CertificateError::FullRoleRequired);
    }
    for advertised in &fields.advertise {
        if advertised.is_shared_ipv4()
            && (!caps.contains(Capabilities::EXT_BRIDGE) || advertised.prefix_len() != 32)
        {
            return Err(CertificateError::SharedIpv4Advertise);
        }
        if !fields
            .allowed_src
            .iter()
            .any(|src| src.contains(advertised))
        {
            return Err(CertificateError::AdvertiseOutsideAllowedSource);
        }
    }
    validate_virtual_addresses(fields)
}

fn validate_virtual_addresses(fields: &CertificateFields) -> Result<(), CertificateError> {
    let absent4 = bool::from(fields.vaddr4.ct_eq(&[0; 4]));
    let absent6 = bool::from(fields.vaddr6.ct_eq(&[0; 16]));
    if absent4 && absent6 {
        return Err(CertificateError::VirtualAddress);
    }
    let allowed = &fields.allowed_src;
    if (!absent4 && !allowed.iter().any(|src| src.covers_ipv4(&fields.vaddr4)))
        || (!absent6 && !allowed.iter().any(|src| src.covers_ipv6(&fields.vaddr6)))
    {
        // Prefix admission guarantees coverage is inside the private allowlist.
        return Err(CertificateError::VirtualAddress);
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], CertificateError> {
        let (field, rest) = self
            .0
            .split_at_checked(count)
            .ok_or(CertificateError::Length)?;
        self.0 = rest;
        Ok(field)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CertificateError> {
        self.take(N)?
            .try_into()
            .map_err(|_| CertificateError::Length)
    }

    fn byte(&mut self) -> Result<u8, CertificateError> {
        let [byte] = self.array()?;
        Ok(byte)
    }

    fn count(&mut self, max: usize, error: CertificateError) -> Result<usize, CertificateError> {
        let count = usize::from(self.byte()?);
        if count > max {
            return Err(error);
        }
        Ok(count)
    }

    fn text(&mut self, max: usize, error: CertificateError) -> Result<String, CertificateError> {
        let count = self.count(max, error)?;
        let bytes = self.take(count)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| error)
    }

    fn groups(&mut self) -> Result<Vec<u16>, CertificateError> {
        let count = self.count(MAX_GROUPS, CertificateError::GroupCount)?;
        (0..count)
            .map(|_| Ok(u16::from_le_bytes(self.array()?)))
            .collect()
    }

    fn prefixes(&mut self) -> Result<Vec<Prefix>, CertificateError> {
        let count = self.count(MAX_PREFIXES, CertificateError::PrefixCount)?;
        (0..count)
            .map(|_| Prefix::decode(&self.array()?).map_err(CertificateError::Prefix))
            .collect()
    }
}
