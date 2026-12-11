//! The fixed Noise IKhfs v1 handshake over complete Noise messages (§3.1–§3.4).
//!
//! Callers supply an entropy source and local identity material. The state
//! machine performs no I/O. Responder handshakes run through the admission
//! stages (§3.6–§3.8).

use core::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::asymmetric::{
    AsymmetricError, MlKemDecapsulationKey, MlKemEncapsulationKey, X25519Secret,
    ML_KEM_CIPHERTEXT_LEN, ML_KEM_PUBLIC_KEY_LEN, X25519_LEN,
};
use crate::data::DataSession;
use crate::session::{IndexReservation, Role};
use crate::symmetric::{blake2s_hash, chachapoly_open, chachapoly_seal, noise_hkdf, noise_nonce};
use crate::SecretBytes;

const PROTOCOL_NAME: &[u8] = b"Noise_IKhfs_25519+MLKEM768_ChaChaPoly_BLAKE2s";
const SUITE_ID: u16 = 1;
const TAG_LEN: usize = 16;
const CERT_MIN: usize = 204;
const CERT_MAX: usize = 746;
const INITIATION_HEADER_LEN: usize = 30;
const RESPONSE_HEADER_LEN: usize = 22;
const INITIATION_STATIC_OFFSET: usize = X25519_LEN + ML_KEM_PUBLIC_KEY_LEN + TAG_LEN;
const INITIATION_PAYLOAD_OFFSET: usize = INITIATION_STATIC_OFFSET + X25519_LEN + TAG_LEN;
const RESPONSE_PAYLOAD_OFFSET: usize = X25519_LEN + ML_KEM_CIPHERTEXT_LEN + TAG_LEN;

/// A local rejection. Receiving a rejected handshake produces no reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandshakeError(Reason);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reason {
    Length,
    Index,
    Payload,
    DiffieHellman,
    Kem,
    Authentication,
    CipherState,
    AlreadyCompleted,
}

impl HandshakeError {
    /// A fixed label for local rejection counters.
    pub fn counter_label(&self) -> &'static str {
        match self.0 {
            Reason::Length => "length",
            Reason::Index => "index",
            Reason::Payload => "payload",
            Reason::DiffieHellman => "diffie_hellman",
            Reason::Kem => "kem",
            Reason::Authentication => "authentication",
            Reason::CipherState => "cipher_state",
            Reason::AlreadyCompleted => "already_completed",
        }
    }
}

impl From<AsymmetricError> for HandshakeError {
    fn from(error: AsymmetricError) -> Self {
        Self(match error {
            AsymmetricError::AllZeroDh => Reason::DiffieHellman,
            AsymmetricError::InvalidLength => Reason::Length,
            AsymmetricError::NonCanonicalKemKey | AsymmetricError::KemFailure => Reason::Kem,
        })
    }
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Noise IKhfs handshake")
    }
}

impl std::error::Error for HandshakeError {}

/// Time carried in the initiation. The caller applies the freshness and replay policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timestamp {
    pub seconds: u64,
    pub nanoseconds: u32,
}

/// The authenticated initiation payload.
pub struct Initiation<'a> {
    pub sender_index: u32,
    pub timestamp: Timestamp,
    pub graph_version: u64,
    pub certificate: &'a [u8],
}

/// The authenticated response payload.
pub struct Response<'a> {
    pub sender_index: u32,
    pub receiver_index: u32,
    pub graph_version: u64,
    pub certificate: &'a [u8],
}

/// Directional keys in Noise Split order. The keys are cleared when dropped.
pub struct SessionKeys {
    pub initiator_to_responder: SecretBytes,
    pub responder_to_initiator: SecretBytes,
}

/// An initiator awaiting message 2.
pub struct Initiator<'key> {
    pending: Option<PendingResponse>,
    static_secret: &'key X25519Secret,
    responder_static: [u8; X25519_LEN],
    sender_index: u32,
}

struct PendingResponse {
    noise: SymmetricState,
    ephemeral: X25519Secret,
    kem: MlKemDecapsulationKey,
    reservation: Arc<u32>,
}

impl<'key> Initiator<'key> {
    /// Produce message 1 and the state needed to authenticate its response.
    ///
    /// The entropy callback must fill each requested buffer with fresh CSPRNG
    /// bytes. Keep the reservation until the handshake or resulting session
    /// ends. `responder_static` comes from the verified network graph.
    pub fn start(
        network_id: &[u8; 16],
        static_secret: &'key X25519Secret,
        responder_static: &[u8; X25519_LEN],
        reservation: &IndexReservation,
        entropy: &mut dyn FnMut(&mut [u8]),
        payload: Initiation<'_>,
    ) -> Result<(Vec<u8>, Self), HandshakeError> {
        if payload.sender_index != reservation.index().get() {
            return Err(HandshakeError(Reason::Index));
        }
        let plaintext = payload.encode()?;
        let ephemeral = X25519Secret::generate(entropy);
        let mut noise = SymmetricState::new(network_id, responder_static);
        let mut message = Vec::with_capacity(INITIATION_PAYLOAD_OFFSET + plaintext.len() + TAG_LEN);

        noise.write_ephemeral(&mut message, &ephemeral);
        noise.mix_dh(&ephemeral, responder_static)?; // es
        let (kem, encapsulation_key) = MlKemDecapsulationKey::generate(entropy);
        noise.encrypt_and_hash(&mut message, &encapsulation_key.to_bytes())?; // e1
        noise.encrypt_and_hash(&mut message, &static_secret.public_key())?; // s
        noise.mix_dh(static_secret, responder_static)?; // ss
        noise.encrypt_and_hash(&mut message, &plaintext)?;

        Ok((
            message,
            Self {
                pending: Some(PendingResponse {
                    noise,
                    ephemeral,
                    kem,
                    reservation: reservation.hold(),
                }),
                static_secret,
                responder_static: *responder_static,
                sender_index: payload.sender_index,
            },
        ))
    }

    /// Authenticate the reassembled message 2. Only success consumes the
    /// pending state, so a rejected response leaves the attempt live.
    ///
    /// Pass the received header indices. The receiver index must also match
    /// the sender index in the initiation.
    pub fn finish(
        &mut self,
        expected_sender_index: u32,
        expected_receiver_index: u32,
        message: &[u8],
    ) -> Result<CompletedInitiator, HandshakeError> {
        let pending = self
            .pending
            .as_ref()
            .ok_or(HandshakeError(Reason::AlreadyCompleted))?;
        check_message_length(message, RESPONSE_PAYLOAD_OFFSET + RESPONSE_HEADER_LEN)?;
        if expected_receiver_index != self.sender_index || expected_sender_index == 0 {
            return Err(HandshakeError(Reason::Index));
        }

        let mut noise = pending.noise.fork();
        let peer_ephemeral = &message[..X25519_LEN];
        noise.mix_hash(peer_ephemeral); // e
        noise.mix_dh(&pending.ephemeral, peer_ephemeral)?; // ee
        let ciphertext = noise.decrypt_and_hash(&message[X25519_LEN..RESPONSE_PAYLOAD_OFFSET])?;
        let kem_shared = pending.kem.decapsulate(&ciphertext)?;
        noise.mix_key(kem_shared); // ekem1
        noise.mix_dh(self.static_secret, peer_ephemeral)?; // se
        let payload = noise.decrypt_and_hash(&message[RESPONSE_PAYLOAD_OFFSET..])?;
        let decoded = Response::decode(&payload)?;
        if decoded.sender_index != expected_sender_index
            || decoded.receiver_index != expected_receiver_index
        {
            return Err(HandshakeError(Reason::Index));
        }

        let reservation = Arc::clone(&pending.reservation);
        self.pending = None;
        Ok(CompletedInitiator {
            split: noise.split(),
            reservation,
            responder_static: self.responder_static,
            sender_index: decoded.sender_index,
            receiver_index: decoded.receiver_index,
            graph_version: decoded.graph_version,
            payload,
        })
    }
}

/// An authenticated Noise initiation, awaiting the caller's authorization
/// and generation of message 2.
pub(crate) struct Responder {
    noise: SymmetricState,
    peer_static: [u8; X25519_LEN],
    peer_ephemeral: [u8; X25519_LEN],
    encapsulation_key: MlKemEncapsulationKey,
    sender_index: u32,
    timestamp: Timestamp,
    graph_version: u64,
    payload: Zeroizing<Vec<u8>>,
}

/// A decrypted initiator static key awaiting the caller's admission decision.
/// The peer has yet to prove possession of that key via the message 1 payload.
pub(crate) struct PendingAdmission<'key, 'message> {
    noise: SymmetricState,
    static_secret: &'key X25519Secret,
    peer_static: [u8; X25519_LEN],
    peer_ephemeral: [u8; X25519_LEN],
    encapsulation_key: MlKemEncapsulationKey,
    expected_sender_index: u32,
    sealed_payload: &'message [u8],
}

impl Responder {
    /// Process the first part of message 1 after outer packet checks and the
    /// caller's stage B rate limit (§3.6 step 7.1).
    ///
    /// The caller passes the local static key selected by the outer packet
    /// checks. This step validates the encapsulation key and decrypts the
    /// claimed peer static key for admission before a second DH operation.
    pub(crate) fn receive<'key, 'message>(
        network_id: &[u8; 16],
        static_secret: &'key X25519Secret,
        expected_sender_index: u32,
        message: &'message [u8],
    ) -> Result<PendingAdmission<'key, 'message>, HandshakeError> {
        check_message_length(message, INITIATION_PAYLOAD_OFFSET + INITIATION_HEADER_LEN)?;
        if expected_sender_index == 0 {
            return Err(HandshakeError(Reason::Index));
        }
        let mut noise = SymmetricState::new(network_id, &static_secret.public_key());
        let peer_ephemeral = read::<X25519_LEN>(message, 0)?;
        noise.mix_hash(&peer_ephemeral); // e
        noise.mix_dh(static_secret, &peer_ephemeral)?; // es
        let key_bytes = noise.decrypt_and_hash(&message[X25519_LEN..INITIATION_STATIC_OFFSET])?;
        let encapsulation_key = MlKemEncapsulationKey::from_bytes(&key_bytes)?; // e1
        let static_bytes = noise
            .decrypt_and_hash(&message[INITIATION_STATIC_OFFSET..INITIATION_PAYLOAD_OFFSET])?;
        let peer_static = read::<X25519_LEN>(&static_bytes, 0)?; // s

        Ok(PendingAdmission {
            noise,
            static_secret,
            peer_static,
            peer_ephemeral,
            encapsulation_key,
            expected_sender_index,
            sealed_payload: &message[INITIATION_PAYLOAD_OFFSET..],
        })
    }

    /// The initiator's authenticated Noise static key.
    #[cfg(test)]
    fn peer_static(&self) -> &[u8; X25519_LEN] {
        &self.peer_static
    }

    /// The verified Noise payload for use in the caller's authorization checks.
    pub(crate) fn initiation(&self) -> Initiation<'_> {
        Initiation {
            sender_index: self.sender_index,
            timestamp: self.timestamp,
            graph_version: self.graph_version,
            certificate: &self.payload[INITIATION_HEADER_LEN..],
        }
    }

    /// Generate message 2 after the caller validates the timestamp and peer
    /// certificate, updates replay state, and passes the stage D rate limit
    /// (§3.6 step 7.5–7.7, §3.7).
    ///
    /// Use the local certificate corresponding to the selected static key.
    pub(crate) fn respond(
        self,
        reservation: &IndexReservation,
        entropy: &mut dyn FnMut(&mut [u8]),
        payload: Response<'_>,
    ) -> Result<(Vec<u8>, CompletedResponder), HandshakeError> {
        if payload.receiver_index != self.sender_index
            || payload.sender_index != reservation.index().get()
        {
            return Err(HandshakeError(Reason::Index));
        }
        let plaintext = payload.encode()?;
        let ephemeral = X25519Secret::generate(entropy);
        let mut message = Vec::with_capacity(RESPONSE_PAYLOAD_OFFSET + plaintext.len() + TAG_LEN);
        let Self {
            mut noise,
            peer_static,
            peer_ephemeral,
            encapsulation_key,
            ..
        } = self;

        noise.write_ephemeral(&mut message, &ephemeral);
        noise.mix_dh(&ephemeral, &peer_ephemeral)?; // ee
        let (ciphertext, kem_shared) = encapsulation_key.encapsulate(entropy)?;
        noise.encrypt_and_hash(&mut message, &ciphertext)?;
        noise.mix_key(kem_shared); // ekem1
        noise.mix_dh(&ephemeral, &peer_static)?; // se
        drop(ephemeral);
        noise.encrypt_and_hash(&mut message, &plaintext)?;

        let split = noise.split();
        Ok((
            message,
            CompletedResponder {
                split,
                reservation: reservation.hold(),
                local_index: payload.sender_index,
                remote_index: payload.receiver_index,
            },
        ))
    }
}

impl PendingAdmission<'_, '_> {
    /// The claimed initiator static key for member lookup, revocation and
    /// transport identity binding (§3.6 step 7.2).
    pub(crate) fn peer_static(&self) -> &[u8; X25519_LEN] {
        &self.peer_static
    }

    /// Authenticate the payload after stage C (§3.6 step 7.3–7.4).
    pub(crate) fn open_payload(self) -> Result<Responder, HandshakeError> {
        let Self {
            mut noise,
            static_secret,
            peer_static,
            peer_ephemeral,
            encapsulation_key,
            expected_sender_index,
            sealed_payload,
        } = self;
        noise.mix_dh(static_secret, &peer_static)?; // ss
        let payload = noise.decrypt_and_hash(sealed_payload)?;
        let decoded = Initiation::decode(&payload)?;
        if decoded.sender_index != expected_sender_index {
            return Err(HandshakeError(Reason::Index));
        }
        Ok(Responder {
            noise,
            peer_static,
            peer_ephemeral,
            encapsulation_key,
            sender_index: decoded.sender_index,
            timestamp: decoded.timestamp,
            graph_version: decoded.graph_version,
            payload,
        })
    }
}

/// The initiator's completed Noise exchange, pending caller authorization.
pub struct CompletedInitiator {
    split: Split,
    reservation: Arc<u32>,
    responder_static: [u8; X25519_LEN],
    sender_index: u32,
    receiver_index: u32,
    graph_version: u64,
    payload: Zeroizing<Vec<u8>>,
}

impl CompletedInitiator {
    /// The responder static key bound by the Noise pre-message.
    pub fn peer_static(&self) -> &[u8; X25519_LEN] {
        &self.responder_static
    }

    /// The verified Noise payload for use in the caller's authorization checks.
    pub fn response(&self) -> Response<'_> {
        Response {
            sender_index: self.sender_index,
            receiver_index: self.receiver_index,
            graph_version: self.graph_version,
            certificate: &self.payload[RESPONSE_HEADER_LEN..],
        }
    }

    /// Create the transport codec after the caller authorizes the peer.
    pub fn into_data_session(self) -> DataSession {
        DataSession::from_handshake(
            self.receiver_index,
            self.sender_index,
            Role::Initiator,
            self.split.keys,
            self.reservation,
        )
    }

    #[cfg(test)]
    fn into_keys(self) -> SessionKeys {
        self.split.keys
    }
}

/// The responder's completed Noise exchange. Data transmission is gated on
/// receipt of the initiator's first valid transport packet (§3.10).
pub(crate) struct CompletedResponder {
    split: Split,
    reservation: Arc<u32>,
    local_index: u32,
    remote_index: u32,
}

impl CompletedResponder {
    /// Create the transport codec for the pending responder session.
    pub(crate) fn into_data_session(self) -> DataSession {
        DataSession::from_handshake(
            self.local_index,
            self.remote_index,
            Role::Responder,
            self.split.keys,
            self.reservation,
        )
    }

    #[cfg(test)]
    fn into_keys(self) -> SessionKeys {
        self.split.keys
    }
}

struct SymmetricState {
    hash: SecretBytes,
    chaining_key: SecretBytes,
    cipher: Option<CipherState>,
    #[cfg(test)]
    chaining_keys: Vec<SecretBytes>,
    #[cfg(test)]
    dh_outputs: Vec<SecretBytes>,
}

struct CipherState {
    key: SecretBytes,
    counter: u64,
}

struct Split {
    keys: SessionKeys,
    #[cfg(test)]
    trace: HandshakeTrace,
}

#[cfg(test)]
struct HandshakeTrace {
    chaining_keys: Vec<SecretBytes>,
    dh_outputs: Vec<SecretBytes>,
    handshake_hash: SecretBytes,
}

impl SymmetricState {
    fn new(network_id: &[u8; 16], responder_static: &[u8; X25519_LEN]) -> Self {
        let chaining_key = blake2s_hash(&[PROTOCOL_NAME]);
        let mut noise = Self {
            hash: SecretBytes::from_ref(chaining_key.as_array()),
            #[cfg(test)]
            chaining_keys: {
                let mut checkpoints = Vec::with_capacity(6);
                checkpoints.push(SecretBytes::from_ref(chaining_key.as_array()));
                checkpoints
            },
            #[cfg(test)]
            dh_outputs: Vec::with_capacity(4),
            chaining_key,
            cipher: None,
        };
        noise.mix_hash(&prologue(network_id));
        noise.mix_hash(responder_static);
        noise
    }

    fn fork(&self) -> Self {
        fn copy(secret: &SecretBytes) -> SecretBytes {
            SecretBytes::from_ref(secret.as_array())
        }

        Self {
            hash: copy(&self.hash),
            chaining_key: copy(&self.chaining_key),
            cipher: self.cipher.as_ref().map(|cipher| CipherState {
                key: copy(&cipher.key),
                counter: cipher.counter,
            }),
            #[cfg(test)]
            chaining_keys: self.chaining_keys.iter().map(copy).collect(),
            #[cfg(test)]
            dh_outputs: self.dh_outputs.iter().map(copy).collect(),
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.hash = blake2s_hash(&[self.hash.as_ref(), data]);
    }

    fn mix_key(&mut self, material: SecretBytes) {
        let (chaining_key, key) = noise_hkdf(self.chaining_key.as_array(), material.as_ref());
        #[cfg(test)]
        self.chaining_keys
            .push(SecretBytes::from_ref(chaining_key.as_array()));
        self.chaining_key = chaining_key;
        self.cipher = Some(CipherState { key, counter: 0 });
    }

    fn mix_dh(&mut self, local: &X25519Secret, peer: &[u8]) -> Result<(), HandshakeError> {
        let shared = local.diffie_hellman(peer)?;
        #[cfg(test)]
        self.dh_outputs
            .push(SecretBytes::from_ref(shared.as_array()));
        self.mix_key(shared);
        Ok(())
    }

    fn write_ephemeral(&mut self, message: &mut Vec<u8>, key: &X25519Secret) {
        let public = key.public_key();
        message.extend_from_slice(&public);
        self.mix_hash(&public);
    }

    fn encrypt_and_hash(
        &mut self,
        message: &mut Vec<u8>,
        plaintext: &[u8],
    ) -> Result<(), HandshakeError> {
        let cipher = self
            .cipher
            .as_mut()
            .ok_or(HandshakeError(Reason::CipherState))?;
        let nonce = noise_nonce(cipher.counter);
        let mut ciphertext = Zeroizing::new(plaintext.to_vec());
        let tag = chachapoly_seal(
            cipher.key.as_array(),
            &nonce,
            self.hash.as_ref(),
            &mut ciphertext,
        )
        .map_err(|_| HandshakeError(Reason::Authentication))?;
        let offset = message.len();
        message.extend_from_slice(&ciphertext);
        message.extend_from_slice(&tag);
        cipher.counter += 1;
        self.mix_hash(&message[offset..]);
        Ok(())
    }

    fn decrypt_and_hash(&mut self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
        let (ciphertext, tag) = sealed
            .split_last_chunk::<TAG_LEN>()
            .ok_or(HandshakeError(Reason::Length))?;
        let cipher = self
            .cipher
            .as_mut()
            .ok_or(HandshakeError(Reason::CipherState))?;
        let nonce = noise_nonce(cipher.counter);
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        chachapoly_open(
            cipher.key.as_array(),
            &nonce,
            self.hash.as_ref(),
            &mut plaintext,
            tag,
        )
        .map_err(|_| HandshakeError(Reason::Authentication))?;
        cipher.counter += 1;
        self.mix_hash(sealed);
        Ok(plaintext)
    }

    fn split(self) -> Split {
        let (initiator_to_responder, responder_to_initiator) =
            noise_hkdf(self.chaining_key.as_array(), &[]);
        Split {
            keys: SessionKeys {
                initiator_to_responder,
                responder_to_initiator,
            },
            #[cfg(test)]
            trace: HandshakeTrace {
                chaining_keys: self.chaining_keys,
                dh_outputs: self.dh_outputs,
                handshake_hash: SecretBytes::from_ref(self.hash.as_array()),
            },
        }
    }
}

fn prologue(network_id: &[u8; 16]) -> [u8; 30] {
    let mut bytes = [0; 30];
    bytes[..11].copy_from_slice(b"mesh-native");
    bytes[11] = 1;
    bytes[12..14].copy_from_slice(&SUITE_ID.to_le_bytes());
    bytes[14..].copy_from_slice(network_id);
    bytes
}

fn check_message_length(message: &[u8], prefix_len: usize) -> Result<(), HandshakeError> {
    let overhead = prefix_len + TAG_LEN;
    if (overhead + CERT_MIN..=overhead + CERT_MAX).contains(&message.len()) {
        Ok(())
    } else {
        Err(HandshakeError(Reason::Length))
    }
}

fn read<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], HandshakeError> {
    bytes
        .get(offset..offset + N)
        .and_then(|field| field.try_into().ok())
        .ok_or(HandshakeError(Reason::Length))
}

fn check_payload_fields(plaintext: &[u8], header_len: usize) -> Result<&[u8], HandshakeError> {
    if u16::from_le_bytes(read(plaintext, 0)?) != SUITE_ID
        || u16::from_le_bytes(read(plaintext, header_len - 4)?) != 0
    {
        return Err(HandshakeError(Reason::Payload));
    }
    let length = usize::from(u16::from_le_bytes(read(plaintext, header_len - 2)?));
    let certificate = plaintext
        .get(header_len..)
        .ok_or(HandshakeError(Reason::Length))?;
    if !(CERT_MIN..=CERT_MAX).contains(&length) || length != certificate.len() {
        return Err(HandshakeError(Reason::Payload));
    }
    Ok(certificate)
}

fn start_payload(
    sender_index: u32,
    certificate: &[u8],
    header_len: usize,
) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
    if sender_index == 0 || !(CERT_MIN..=CERT_MAX).contains(&certificate.len()) {
        return Err(HandshakeError(Reason::Payload));
    }

    let mut plaintext = Zeroizing::new(Vec::with_capacity(header_len + certificate.len()));
    plaintext.extend_from_slice(&SUITE_ID.to_le_bytes());
    plaintext.extend_from_slice(&sender_index.to_le_bytes());
    Ok(plaintext)
}

fn append_payload_tail(plaintext: &mut Vec<u8>, graph_version: u64, certificate: &[u8]) {
    plaintext.extend_from_slice(&graph_version.to_le_bytes());
    plaintext.extend_from_slice(&0u16.to_le_bytes()); // flags
    plaintext.extend_from_slice(&(certificate.len() as u16).to_le_bytes());
    plaintext.extend_from_slice(certificate);
}

impl<'a> Initiation<'a> {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
        if self.timestamp.nanoseconds >= 1_000_000_000 {
            return Err(HandshakeError(Reason::Payload));
        }
        let mut plaintext =
            start_payload(self.sender_index, self.certificate, INITIATION_HEADER_LEN)?;
        plaintext.extend_from_slice(&self.timestamp.seconds.to_be_bytes());
        plaintext.extend_from_slice(&self.timestamp.nanoseconds.to_be_bytes());
        append_payload_tail(&mut plaintext, self.graph_version, self.certificate);
        Ok(plaintext)
    }

    fn decode(plaintext: &'a [u8]) -> Result<Self, HandshakeError> {
        let certificate = check_payload_fields(plaintext, INITIATION_HEADER_LEN)?;
        let sender_index = u32::from_le_bytes(read(plaintext, 2)?);
        let nanoseconds = u32::from_be_bytes(read(plaintext, 14)?);
        if sender_index == 0 || nanoseconds >= 1_000_000_000 {
            return Err(HandshakeError(Reason::Payload));
        }
        Ok(Self {
            sender_index,
            timestamp: Timestamp {
                seconds: u64::from_be_bytes(read(plaintext, 6)?),
                nanoseconds,
            },
            graph_version: u64::from_le_bytes(read(plaintext, 18)?),
            certificate,
        })
    }
}

impl<'a> Response<'a> {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, HandshakeError> {
        let mut plaintext =
            start_payload(self.sender_index, self.certificate, RESPONSE_HEADER_LEN)?;
        if self.receiver_index == 0 {
            return Err(HandshakeError(Reason::Payload));
        }
        plaintext.extend_from_slice(&self.receiver_index.to_le_bytes());
        append_payload_tail(&mut plaintext, self.graph_version, self.certificate);
        Ok(plaintext)
    }

    fn decode(plaintext: &'a [u8]) -> Result<Self, HandshakeError> {
        let certificate = check_payload_fields(plaintext, RESPONSE_HEADER_LEN)?;
        let sender_index = u32::from_le_bytes(read(plaintext, 2)?);
        let receiver_index = u32::from_le_bytes(read(plaintext, 6)?);
        if sender_index == 0 || receiver_index == 0 {
            return Err(HandshakeError(Reason::Payload));
        }
        Ok(Self {
            sender_index,
            receiver_index,
            graph_version: u64::from_le_bytes(read(plaintext, 10)?),
            certificate,
        })
    }
}

#[cfg(test)]
#[path = "../tests/handshake/vectors.rs"]
mod tests;
