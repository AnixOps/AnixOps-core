use std::{cell::Cell, collections::BTreeSet, num::NonZeroU32, rc::Rc, time::Duration};

use mesh_native_core::{
    admission::{
        replay::{ReplayPeer, ResponderReplay},
        Action, Admission, AdmissionConfig, AdmissionTime, AdmittedSlot, CookieSecrets,
        Disposition, HandshakeMac, IngressKey, Known, Source, StageB, StageState,
    },
    asymmetric::X25519Secret,
    authorization::{
        authorize_peer, AuthorizationDecision, HandshakeDrop, PeerAuthorization, PeerIdentity,
    },
    data::{DataHeader, DataPayload, DataRole, DataSession, Padding},
    fragment::{
        Carrier as FragmentCarrier, Fragment, Fragments, MessageKind, Platform, ReassemblyPool,
        Receive,
    },
    handshake::{Initiation, Initiator, Responder, Response, SessionKeys, Timestamp},
    session::{
        Carrier, IndexTable, PacketKind, PeerSessions, Retry, RetryAction, Role, Session, Slot,
    },
    SecretBytes,
};
use zeroize::ZeroizeOnDrop;

const NETWORK: [u8; 16] = [42; 16];
const MTU: usize = 1200;
const CARRIER: FragmentCarrier = FragmentCarrier::Datagram { mtu: MTU };

#[derive(Clone, Copy)]
struct Clock(Duration);

impl Clock {
    fn wall(self) -> Duration {
        Duration::from_secs(1_800_000_000) + self.0
    }

    fn admission(self) -> AdmissionTime {
        AdmissionTime {
            monotonic_ms: self.0.as_millis().try_into().unwrap(),
            wall: self.wall(),
        }
    }

    fn after(self, seconds: u64) -> Self {
        Self(self.0 + Duration::from_secs(seconds))
    }
}

// Deterministic fixture material, distinct across attempts and purposes.
// The network PRNG controls delivery only.
fn material(attempt: u32, purpose: u8) -> SecretBytes {
    let mut bytes = [purpose; 32];
    bytes[4..8].copy_from_slice(&attempt.to_le_bytes());
    SecretBytes::new(bytes)
}

fn ephemeral(attempt: u32, purpose: u8) -> X25519Secret {
    X25519Secret::from_bytes(&material(attempt, purpose))
}

#[derive(Clone, Copy, Default)]
struct Faults {
    lost: usize,
    duplicated: usize,
    reordered: usize,
    retried: usize,
}

struct Link {
    random: u64,
    faults: Faults,
}

impl Link {
    fn next(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random
    }

    fn flight(&mut self, frames: &[Vec<u8>], reliable: bool) -> Vec<usize> {
        let mut order = Vec::new();
        for index in 0..frames.len() {
            match if reliable { 3 } else { self.next() % 4 } {
                0 => self.faults.lost += 1,
                1 => {
                    self.faults.duplicated += 1;
                    order.extend([index, index]);
                }
                _ => order.push(index),
            }
        }
        if reliable {
            return order;
        }
        for end in (1..order.len()).rev() {
            order.swap(end, (self.next() % (end as u64 + 1)) as usize);
        }
        self.faults.reordered += usize::from(order.windows(2).any(|pair| pair[0] > pair[1]));
        order
    }
}

// A safe observation of dropping the codec that owns the two ZeroizeOnDrop keys.
struct Codec {
    data: DataSession,
    destroyed: Rc<Cell<usize>>,
}

impl Drop for Codec {
    fn drop(&mut self) {
        self.destroyed.set(self.destroyed.get() + 1);
    }
}

impl ZeroizeOnDrop for Codec {}

struct Identity {
    node_id: NonZeroU32,
    public: [u8; 32],
    certificate: [u8; 204],
    source: Source,
}

impl Identity {
    fn authorize(&self, role: PeerIdentity, public: &[u8; 32], certificate: &[u8]) -> Option<()> {
        authorize_peer(
            PeerAuthorization {
                network_id: &NETWORK,
                static_public: public,
                identity: role,
                certificate,
            },
            |request| {
                let expected = match role {
                    PeerIdentity::Initiator { .. } => PeerIdentity::Initiator {
                        node_id: self.node_id,
                    },
                    PeerIdentity::Responder { .. } => PeerIdentity::Responder {
                        node_id: self.node_id,
                    },
                };
                Ok::<_, ()>(
                    if request.identity == expected
                        && request.static_public == &self.public
                        && request.certificate == self.certificate
                    {
                        AuthorizationDecision::Accept(())
                    } else {
                        AuthorizationDecision::Reject
                    },
                )
            },
            Ok::<_, HandshakeDrop>,
        )
        .ok()
    }
}

struct Node {
    identity: Identity,
    secret: X25519Secret,
    admission: Admission,
    replay: ResponderReplay,
    init_pool: ReassemblyPool<IngressKey, AdmittedSlot>,
    response_pool: ReassemblyPool<Source, ()>,
    indices: IndexTable,
    sessions: PeerSessions<Codec>,
    destroyed: Rc<Cell<usize>>,
    delivered: BTreeSet<u32>,
}

fn index(id: u32) -> NonZeroU32 {
    NonZeroU32::new(id).unwrap()
}

impl Node {
    fn new(id: u8, now: Clock) -> Self {
        let secret = ephemeral(0, id);
        let public = secret.public_key();
        Self {
            identity: Identity {
                node_id: index(u32::from(id)),
                public,
                certificate: [id; 204],
                source: Source::Udp(([192, 0, 2, id], 4242).into()),
            },
            secret,
            admission: Admission::new(
                AdmissionConfig::DESKTOP,
                vec![HandshakeMac::new(&NETWORK, &public)],
                CookieSecrets::new(0, material(0, id + 2)),
            ),
            replay: ResponderReplay::volatile(now.wall()),
            init_pool: ReassemblyPool::new(Platform::Desktop),
            response_pool: ReassemblyPool::new(Platform::Desktop),
            indices: IndexTable::default(),
            sessions: PeerSessions::default(),
            destroyed: Rc::new(Cell::new(0)),
            delivered: BTreeSet::new(),
        }
    }

    fn session(
        &mut self,
        clock: Clock,
        peer: &Identity,
        ids: [u32; 2],
        role: Role,
        keys: SessionKeys,
    ) -> Session<Codec> {
        let [local, remote] = ids.map(index);
        let data_role = match role {
            Role::Initiator => DataRole::Initiator,
            Role::Responder => DataRole::Responder,
        };
        Session::new(
            self.indices
                .reserve(local.get(), peer.node_id.get())
                .unwrap(),
            role,
            Carrier::Udp,
            clock.0,
            Codec {
                data: DataSession::new(keys, data_role, local, remote),
                destroyed: Rc::clone(&self.destroyed),
            },
            |codec| codec.data.send_counter(),
        )
    }

    fn receive(&mut self, clock: Clock, wire: &[u8]) -> Option<PacketKind> {
        let header = DataHeader::parse(wire)?;
        let mut accepted = None;
        self.sessions
            .receive(clock.0, header.receiver_index, header.counter, |codec| {
                let packet = codec.data.receive(wire, MTU)?;
                let kind = match packet.payload() {
                    DataPayload::Keepalive => PacketKind::Keepalive,
                    DataPayload::Forward(body) => {
                        accepted = Some(u32::from_le_bytes(body.try_into().unwrap()));
                        PacketKind::Data
                    }
                    _ => panic!("unexpected payload in fixture"),
                };
                Some(kind)
            })?;
        if let Some(id) = accepted {
            assert!(self.delivered.insert(id), "duplicate plaintext {id}");
            Some(PacketKind::Data)
        } else {
            Some(PacketKind::Keepalive)
        }
    }

    fn send(&mut self, clock: Clock, id: u32) -> (Vec<u8>, bool) {
        let mut wire = None;
        let traffic = self
            .sessions
            .send(clock.0, PacketKind::Data, |codec| {
                wire = codec.data.send(
                    DataPayload::Forward(&id.to_le_bytes()),
                    Padding::MultipleOf16,
                    MTU,
                );
                wire.is_some()
            })
            .unwrap();
        (wire.unwrap(), traffic.rekey)
    }
}

fn fragments(
    kind: MessageKind,
    sender: u32,
    receiver: u32,
    peer: &Identity,
    body: &[u8],
) -> Vec<Vec<u8>> {
    let mac = HandshakeMac::new(&NETWORK, &peer.public);
    Fragments::new(kind, sender, receiver, body, CARRIER)
        .unwrap()
        .map(|fragment| {
            fragment
                .write(&mut [0; MTU], |bytes| mac.mac1(bytes), |_| [0; 16])
                .unwrap()
                .to_vec()
        })
        .collect()
}

fn admit_fragment(
    admission: &mut Admission,
    pool: &mut ReassemblyPool<IngressKey, AdmittedSlot>,
    at: u64,
    source: Source,
    wire: &[u8],
) -> Option<(StageB, Vec<u8>)> {
    let ingress = source.ingress_key(at, None)?;
    pool.expire(at);
    admission.refresh_load(at);
    let fragment = Fragment::parse(wire, CARRIER)?;
    let result = if fragment.frag_idx() == 0 {
        let mut permit = None;
        let authenticated = fragment.authenticate(|fragment| {
            match admission.inspect_first(at, &ingress, &|_| Known::Unknown, fragment, || [0; 16]) {
                Disposition::Proceed(first) => {
                    permit = Some(first);
                    true
                }
                Disposition::Drop => false,
                Disposition::Cookie(_) => panic!("fixture exceeds unloaded admission budget"),
            }
        })?;
        pool.receive(ingress, authenticated, at, |_, _, _| permit, |_, _| false)
    } else {
        admission.receive_tail(pool, at, &ingress, fragment)
    };
    let Receive::Complete(message) = result else {
        return None;
    };
    let Action::StageB(stage) = admission.stage_a(at, message.context, None) else {
        return None;
    };
    Some((stage, message.data.to_vec()))
}

fn respond(
    node: &mut Node,
    peer: &Identity,
    clock: Clock,
    stage: StageB,
    message: &[u8],
    local_index: u32,
) -> Option<Vec<Vec<u8>>> {
    let mut state = StageState {
        at: clock.admission(),
        admission: &mut node.admission,
        replay: &mut node.replay,
        connection: None,
    };
    let opened = stage.start(&mut state).ok()?;
    let (local_key, sender_index) = opened.indices();
    assert_eq!(local_key, 0);
    let pending = Responder::receive(&NETWORK, &node.secret, sender_index, message).ok()?;
    let payload = opened
        .identify(
            &mut state,
            *pending.peer_static(),
            Some(ReplayPeer {
                node_id: peer.node_id,
                static_public: peer.public,
            }),
        )
        .ok()?;
    let responder = pending.admit(|_| true).ok()?;
    let init = responder.initiation();
    let authorization = payload.precheck(
        &state,
        Duration::new(init.timestamp.seconds, init.timestamp.nanoseconds),
    )?;
    let verdict = peer.authorize(
        PeerIdentity::Initiator {
            node_id: authorization.peer().node_id,
        },
        responder.peer_static(),
        init.certificate,
    );
    let (finish, ()) = authorization.admit(&mut state, verdict).ok()?;
    let result = responder.respond(
        ephemeral(local_index, 8),
        material(local_index, 9),
        Response {
            sender_index: local_index,
            receiver_index: sender_index,
            graph_version: 1,
            certificate: &node.identity.certificate,
        },
    );
    let ((body, completed), ticket) = finish.complete(&mut state, result.ok()).ok()?;
    assert!(ticket.is_none(), "UDP has no connected confirmation ticket");
    let session = node.session(
        clock,
        peer,
        [local_index, sender_index],
        Role::Responder,
        completed.into_keys(),
    );
    assert!(node.sessions.install_responder(clock.0, session));
    assert_eq!(
        node.sessions.slot(clock.0, index(local_index)),
        Some(Slot::Next)
    );
    Some(fragments(
        MessageKind::Response,
        local_index,
        sender_index,
        peer,
        &body,
    ))
}

fn receive_response(
    pool: &mut ReassemblyPool<Source, ()>,
    local: &Identity,
    peer: &Identity,
    clock: Clock,
    initiation: Initiator<'_>,
    frames: &[Vec<u8>],
    order: Vec<usize>,
) -> Option<SessionKeys> {
    let mac = HandshakeMac::new(&NETWORK, &local.public);
    for offset in order {
        let fragment = Fragment::parse(&frames[offset], CARRIER).unwrap();
        let authenticated =
            fragment.authenticate(|f| mac.verifies_mac1(f.mac1_input(), f.mac1()))?;
        if let Receive::Complete(message) = pool.receive(
            peer.source,
            authenticated,
            clock.admission().monotonic_ms,
            |_, _, _| Some(()),
            |_, ()| true,
        ) {
            let completed = initiation
                .finish(message.sender_index, message.receiver_index, message.data)
                .ok()?;
            peer.authorize(
                PeerIdentity::Responder {
                    node_id: peer.node_id,
                },
                completed.peer_static(),
                completed.response().certificate,
            )?;
            return Some(completed.into_keys());
        }
    }
    None
}

fn attempt(
    nodes: (&mut Node, &mut Node),
    clock: Clock,
    ids: [u32; 2],
    link: &mut Link,
    reliable: bool,
) -> Option<SessionKeys> {
    let (left, right) = nodes;
    let [sender_index, receiver_index] = ids;
    let (body, initiation) = Initiator::start(
        &NETWORK,
        &left.secret,
        &right.identity.public,
        ephemeral(sender_index, 5),
        material(sender_index, 6),
        material(sender_index, 7),
        Initiation {
            sender_index,
            timestamp: Timestamp {
                seconds: clock.wall().as_secs(),
                nanoseconds: 0,
            },
            graph_version: 1,
            certificate: &left.identity.certificate,
        },
    )
    .unwrap();
    let frames = fragments(MessageKind::Init, sender_index, 0, &right.identity, &body);
    let mut response = None;
    for offset in link.flight(&frames, reliable) {
        if let Some((stage, message)) = admit_fragment(
            &mut right.admission,
            &mut right.init_pool,
            clock.admission().monotonic_ms,
            left.identity.source,
            &frames[offset],
        ) {
            assert!(response.is_none(), "duplicate authenticated initiation");
            response = respond(
                right,
                &left.identity,
                clock,
                stage,
                &message,
                receiver_index,
            );
            assert!(response.is_some());
        }
    }
    let response = response?;
    let order = link.flight(&response, reliable);
    receive_response(
        &mut left.response_pool,
        &left.identity,
        &right.identity,
        clock,
        initiation,
        &response,
        order,
    )
}

fn establish(
    left: &mut Node,
    right: &mut Node,
    mut clock: Clock,
    round: u32,
    link: &mut Link,
) -> (Clock, [u32; 2]) {
    let mut retry = Retry::default();
    assert!(retry.start(clock.0, 0));
    for attempt_no in 0..=2 {
        let ids = [round * 10 + attempt_no + 1, round * 10 + attempt_no + 101];
        // Two lossy attempts followed by an ordered flight on a recovered link.
        if let Some(keys) = attempt((left, right), clock, ids, link, attempt_no == 2) {
            assert!(retry.complete(clock.0));
            let session = left.session(clock, &right.identity, ids, Role::Initiator, keys);
            let mut confirmation = None;
            assert!(left
                .sessions
                .install_initiator(clock.0, session, u64::from(round), |codec| {
                    confirmation = codec.data.send(DataPayload::Keepalive, Padding::None, MTU);
                    confirmation.is_some()
                }));
            let confirmation = confirmation.unwrap();
            for offset in link.flight(std::slice::from_ref(&confirmation), false) {
                assert_eq!(offset, 0);
                let _ = right.receive(clock, &confirmation);
            }
            // Data on the same session also confirms if the keepalive was lost.
            return (clock, ids);
        }
        link.faults.retried += 1;
        clock = Clock(retry.deadline().unwrap());
        assert_eq!(retry.tick(clock.0, 0), RetryAction::Send);
    }
    panic!("handshake failed after the link recovered");
}

fn exchange(sender: &mut Node, receiver: &mut Node, clock: Clock, id: u32, link: &mut Link) {
    const BURST: usize = 8;
    let mut ids = id..id + BURST as u32;
    let frames: Vec<_> = ids.clone().map(|id| sender.send(clock, id).0).collect();
    let expected = receiver.delivered.len() + frames.len();
    let mut seen = [false; BURST];
    for offset in link.flight(&frames, false) {
        assert_eq!(
            receiver.receive(clock, &frames[offset]),
            (!seen[offset]).then_some(PacketKind::Data),
            "arrival of packet {offset} in lossy flight",
        );
        seen[offset] = true;
    }
    // Deliver each original once after recovery, including any already seen copies.
    for (offset, (frame, seen)) in frames.iter().zip(seen).enumerate() {
        assert_eq!(
            receiver.receive(clock, frame),
            (!seen).then_some(PacketKind::Data),
            "arrival of packet {offset} after recovery",
        );
    }
    assert_eq!(receiver.delivered.len(), expected);
    assert!(ids.all(|id| receiver.delivered.contains(&id)));
}

fn assert_current(nodes: (&mut Node, &mut Node), clock: Clock, ids: [u32; 2]) {
    let (left, right) = nodes;
    assert_eq!(
        left.sessions.slot(clock.0, index(ids[0])),
        Some(Slot::Current)
    );
    assert_eq!(
        right.sessions.slot(clock.0, index(ids[1])),
        Some(Slot::Current)
    );
}

fn expire_current(left: &mut Node, right: &mut Node, born: Clock, ids: [u32; 2]) {
    let before_expiry = born.after(179);
    let left_wire = left.send(before_expiry, 28).0;
    let right_wire = right.send(before_expiry, 28).0;
    let expired = born.after(180);
    let destroyed = (left.destroyed.get(), right.destroyed.get());

    assert!(left.receive(expired, &right_wire).is_none());
    assert!(right.receive(expired, &left_wire).is_none());
    for (node, id) in [(&mut *left, ids[0]), (&mut *right, ids[1])] {
        assert!(!node.delivered.contains(&28));
        assert_eq!(node.indices.peer(index(id)), None);
        assert_eq!(node.sessions.slot(expired.0, index(id)), None);
        assert!(node
            .sessions
            .send(expired.0, PacketKind::Data, |_| panic!(
                "expired session sealed"
            ))
            .is_none());
    }
    assert_eq!(left.destroyed.get(), destroyed.0 + 1);
    assert_eq!(right.destroyed.get(), destroyed.1 + 1);
}

fn scenario(seed: u64) -> Faults {
    let mut link = Link {
        random: seed,
        faults: Faults::default(),
    };
    let start = Clock(Duration::ZERO);
    let (mut left, mut right) = (Node::new(1, start), Node::new(2, start));
    let (born, old) = establish(&mut left, &mut right, start, 0, &mut link);
    exchange(&mut left, &mut right, born.after(1), 0, &mut link);
    exchange(&mut right, &mut left, born.after(2), 0, &mut link);
    assert_current((&mut left, &mut right), born.after(2), old);

    let (before_boundary, rekey) = left.send(born.after(119), 8);
    assert!(!rekey);
    let (after_boundary, rekey) = left.send(born.after(120), 9);
    assert!(rekey);
    let (rekeyed, current) = establish(&mut left, &mut right, born.after(120), 1, &mut link);
    exchange(&mut left, &mut right, rekeyed.after(1), 10, &mut link);
    exchange(&mut right, &mut left, rekeyed.after(2), 10, &mut link);
    assert_current((&mut left, &mut right), rekeyed.after(2), current);

    let before_expiry = born.after(179);
    assert_eq!(
        right.sessions.slot(before_expiry.0, index(old[1])),
        Some(Slot::Previous)
    );
    assert_eq!(
        right.receive(before_expiry, &before_boundary),
        Some(PacketKind::Data)
    );
    assert!(right.receive(before_expiry, &before_boundary).is_none());
    assert!(!right.delivered.contains(&9));

    let destroyed = (left.destroyed.get(), right.destroyed.get());
    let expired = born.after(180);
    let _ = left.sessions.tick(expired.0);
    assert!(right.receive(expired, &after_boundary).is_none());
    assert_eq!(left.indices.peer(index(old[0])), None);
    assert_eq!(right.indices.peer(index(old[1])), None);
    assert_eq!(left.destroyed.get(), destroyed.0 + 1);
    assert_eq!(right.destroyed.get(), destroyed.1 + 1);
    assert!(!right.delivered.contains(&9));
    assert_current((&mut left, &mut right), expired, current);
    exchange(&mut left, &mut right, expired, 20, &mut link);
    exchange(&mut right, &mut left, expired, 20, &mut link);
    expire_current(&mut left, &mut right, rekeyed, current);
    link.faults
}

#[test]
fn sessions_converge_under_seeded_loss_duplication_and_reordering() {
    let mut total = Faults::default();
    for seed in [1, 2, 7, 23, 101, 0x0123_4567_89ab_cdef] {
        eprintln!("lossy mesh session seed {seed:#018x}");
        let faults = scenario(seed);
        total.lost += faults.lost;
        total.duplicated += faults.duplicated;
        total.reordered += faults.reordered;
        total.retried += faults.retried;
    }
    assert!(total.lost > 0 && total.duplicated > 0 && total.reordered > 0 && total.retried > 0);
}
