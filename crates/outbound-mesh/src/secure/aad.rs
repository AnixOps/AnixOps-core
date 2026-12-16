//! Sealing and opening a payload that travels inside another encrypted
//! packet, with a purpose label as associated data (spec §17.2.9, wire
//! format: `mesh-bidir-v1`). It uses the session's own next sender number
//! and replay window, never the ones of the outer packet.

use std::time::Instant;

use super::session::{SessionError, SessionKey, Sessions};

/// Associated data of the inner layer of a bidirectional-path packet.
pub const BIDIRECTIONAL_PURPOSE: &[u8] = b"mesh-bidir-v1";

/// Encrypts `payload` in place for `key`'s peer with `aad`.
pub fn seal(
    sessions: &mut Sessions,
    key: &SessionKey,
    payload: &mut Vec<u8>,
    aad: &[u8],
    now: Instant,
) -> Result<(), SessionError> {
    let session = sessions.get_mut(key).ok_or(SessionError::NoSession)?;
    session
        .sender
        .seal_aad(payload, aad, now)
        .map_err(SessionError::from)
}

/// Decrypts `payload` in place on `key`'s current session. The sequence
/// number is consumed only when the packet authenticates with `aad`; a
/// failure that counts against the session is counted.
pub fn open(
    sessions: &mut Sessions,
    key: &SessionKey,
    payload: &mut Vec<u8>,
    aad: &[u8],
) -> Result<(), SessionError> {
    let session = sessions.get_mut(key).ok_or(SessionError::NoSession)?;
    match session.receiver.open_uncounted_aad(payload, aad) {
        Ok(()) => Ok(()),
        Err((error, true)) => Err(session.receiver.count_failure(error).into()),
        Err((error, false)) => Err(SessionError::Traffic(error)),
    }
}
