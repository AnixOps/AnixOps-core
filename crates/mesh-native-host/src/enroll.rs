//! The signed enrollment or renewal request a node sends to the control plane
//! (§2.9). The integration fetches fresh parameters before each request,
//! stores the keys it uses before sending, and carries the bytes unchanged.

/// Domain separation of both signatures.
const DOMAIN: &[u8] = b"mesh-native/1 enroll\0";
const MAX_INSTANCE_ID: usize = 64;

/// What of the control plane's answer goes into the request.
#[derive(Clone, Copy, Debug)]
pub struct EnrollParameters {
    pub network_id: [u8; 16],
    /// All zero in a renewal.
    pub credential_id: [u8; 16],
    pub panel_nonce: [u8; 16],
}

#[derive(Clone, Copy, Debug)]
pub struct EnrollRequest<'a> {
    pub instance_id: &'a str,
    pub static_pub: [u8; 32],
    pub sign_pub: [u8; 32],
    /// The generation of the held certificate plus one, or 1 without one.
    pub requested_generation: u32,
    /// `ref_time` plus the monotonic seconds since the parameters arrived.
    pub ts: u64,
}

/// An Ed25519 signature by one of this node's keys.
pub type Signer<'a> = &'a dyn Fn(&[u8]) -> [u8; 64];

fn valid_instance_id(id: &str) -> bool {
    id.len() <= MAX_INSTANCE_ID
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The request bytes, signed with `sign`, the private key of
/// `request.sign_pub`. `previous` is the old signing key in a renewal that
/// rotates it, and only then. `None` for an instance ID outside §2.2.
pub fn enroll_request(
    parameters: &EnrollParameters,
    request: &EnrollRequest<'_>,
    sign: Signer<'_>,
    previous: Option<Signer<'_>>,
) -> Option<Vec<u8>> {
    if !valid_instance_id(request.instance_id) {
        return None;
    }
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&parameters.network_id);
    message.push(u8::try_from(request.instance_id.len()).ok()?);
    message.extend_from_slice(request.instance_id.as_bytes());
    message.extend_from_slice(&request.static_pub);
    message.extend_from_slice(&request.sign_pub);
    message.extend_from_slice(&request.requested_generation.to_le_bytes());
    message.extend_from_slice(&parameters.credential_id);
    message.extend_from_slice(&parameters.panel_nonce);
    message.extend_from_slice(&request.ts.to_le_bytes());
    let signature = sign(&message);
    // Both signatures cover the same message.
    let authorization = previous.map(|previous| previous(&message));
    let mut bytes = message.split_off(DOMAIN.len());
    bytes.extend_from_slice(&signature);
    if let Some(authorization) = authorization {
        bytes.extend_from_slice(&authorization);
    }
    Some(bytes)
}
