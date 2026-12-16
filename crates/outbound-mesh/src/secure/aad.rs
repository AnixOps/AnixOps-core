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
/// number is consumed only when the packet authenticates with `aad`.
///
/// No failure of this layer counts towards the session's failure limit
/// (spec §8.6): an intermediate waypoint, which is the authenticated sender
/// of the outer packet, can forge inner ciphertext, and counting it would
/// let that waypoint end the session between its two ends. Failures are
/// counted separately, see `Receiver::inner_drops`.
pub fn open(
    sessions: &mut Sessions,
    key: &SessionKey,
    payload: &mut Vec<u8>,
    aad: &[u8],
) -> Result<(), SessionError> {
    let session = sessions.get_mut(key).ok_or(SessionError::NoSession)?;
    session
        .receiver
        .open_uncounted_aad(payload, aad)
        .map_err(|(error, _)| {
            session.receiver.count_inner_drop();
            SessionError::Traffic(error)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Cipher;
    use crate::secure::messages::Action;
    use crate::secure::session::{Agreement, Ciphers, Namespace, Side};
    use crate::secure::traffic::{Sender, MAX_FAILURES, ROOT_KEY_LEN};

    const AES: Cipher = Cipher::Aes128Gcm;
    const ROOT: [u8; ROOT_KEY_LEN] = [5; ROOT_KEY_LEN];

    fn setup(now: Instant) -> (Sessions, SessionKey, Sender) {
        let key = SessionKey {
            namespace: Namespace::Direct,
            network: "office".into(),
            peer_id: 7,
        };
        let agreement = Agreement {
            action: Action::Create,
            generation: 1,
            root_key: ROOT,
            initial_epoch: 0,
        };
        let mut sessions = Sessions::new();
        sessions
            .install(
                key.clone(),
                &agreement,
                1,
                Ciphers {
                    local: AES,
                    peer: AES,
                },
                [7; 32],
                Side::Server,
                now,
            )
            .unwrap();
        (sessions, key, Sender::new(AES, ROOT, 7, 1, 0, now).unwrap())
    }

    #[test]
    fn inner_failures_never_end_the_session_but_outer_ones_do() {
        let now = Instant::now();
        let (mut sessions, key, mut peer) = setup(now);
        // Forged or mislabelled inner ciphertext, far past the limit.
        for round in 0..(MAX_FAILURES * 3) {
            let mut forged = vec![round as u8; 48];
            assert!(open(&mut sessions, &key, &mut forged, BIDIRECTIONAL_PURPOSE).is_err());
        }
        let mut mislabelled = b"inner".to_vec();
        peer.seal_aad(&mut mislabelled, b"other", now).unwrap();
        assert!(open(&mut sessions, &key, &mut mislabelled, BIDIRECTIONAL_PURPOSE).is_err());
        let drops = sessions.get(&key).unwrap().receiver.inner_drops();
        assert_eq!(drops, u64::from(MAX_FAILURES) * 3 + 1);
        // The session still works for both layers.
        let mut inner = b"inner".to_vec();
        peer.seal_aad(&mut inner, BIDIRECTIONAL_PURPOSE, now)
            .unwrap();
        open(&mut sessions, &key, &mut inner, BIDIRECTIONAL_PURPOSE).unwrap();
        assert_eq!(inner, b"inner");
        let mut outer = b"outer".to_vec();
        peer.seal(&mut outer, now).unwrap();
        sessions.open(&key, &mut outer, now).unwrap();
        assert_eq!(outer, b"outer");

        // Outer failures still end it.
        for _ in 0..MAX_FAILURES {
            let mut forged = vec![1u8; 48];
            assert!(sessions.open(&key, &mut forged, now).is_err());
        }
        let mut late = b"inner".to_vec();
        peer.seal_aad(&mut late, BIDIRECTIONAL_PURPOSE, now)
            .unwrap();
        assert!(open(&mut sessions, &key, &mut late, BIDIRECTIONAL_PURPOSE).is_err());
    }
}
