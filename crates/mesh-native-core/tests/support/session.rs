use std::num::NonZeroU32;

use mesh_native_core::{
    data::{DataRole, DataSession},
    handshake::SessionKeys,
    session::{
        Carrier, IndexReservation, PacketKind, PeerSessions, ReceiveDrop, Role, Session, Traffic,
    },
    symmetric::{chachapoly_seal, noise_nonce},
    MonoMs, SecretBytes,
};

pub const MTU: usize = 1200;

pub fn session(
    reservation: IndexReservation,
    id: NonZeroU32,
    role: Role,
    carrier: Carrier,
    born: MonoMs,
) -> Option<Session> {
    let state = DataSession::new(
        SessionKeys {
            initiator_to_responder: SecretBytes::from_ref(&packet_key(id, Role::Responder)),
            responder_to_initiator: SecretBytes::from_ref(&packet_key(id, Role::Initiator)),
        },
        match role {
            Role::Initiator => DataRole::Initiator,
            Role::Responder => DataRole::Responder,
        },
        id,
        NonZeroU32::MIN,
    );
    Session::new(reservation, carrier, born, state)
}

fn packet_key(id: NonZeroU32, role: Role) -> [u8; 32] {
    let mut key = [role as u8; 32];
    key[..4].copy_from_slice(&id.get().to_le_bytes());
    key
}

pub fn receive(
    peer: &mut PeerSessions,
    now: MonoMs,
    id: NonZeroU32,
    receiving_role: Role,
    counter: u64,
    kind: PacketKind,
) -> Result<Traffic, ReceiveDrop> {
    let mut header = [0; 16];
    header[0] = 4;
    header[4..8].copy_from_slice(&id.get().to_le_bytes());
    header[8..].copy_from_slice(&counter.to_le_bytes());
    let mut plaintext = match kind {
        PacketKind::Keepalive => Vec::new(),
        PacketKind::Data => vec![1, 1, 0, 1],
    };
    let tag = chachapoly_seal(
        &packet_key(id, receiving_role),
        &noise_nonce(counter),
        &header,
        &mut plaintext,
    )
    .unwrap();
    let wire = [header.as_slice(), &plaintext, &tag].concat();
    peer.receive(now, &wire, MTU, None)
        .map(|(traffic, _)| traffic)
}
