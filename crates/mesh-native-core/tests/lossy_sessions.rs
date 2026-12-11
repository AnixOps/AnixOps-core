#[path = "support/index_entropy.rs"]
mod index_entropy;
use index_entropy::fixed_index;

use std::{collections::BTreeSet, num::NonZeroU32, time::Duration};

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
    data::{DataPayload, DataSession, Padding},
    fragment::{
        Carrier as FragmentCarrier, Fragment, Fragments, MessageKind, ReassemblyPool, Receive,
    },
    handshake::{Initiation, Initiator, Response, Timestamp},
    session::{
        Carrier, IndexReservation, IndexTable, PacketKind, PeerSessions, Retry, RetryAction,
        Session, Slot,
    },
    MonoMs, SecretBytes, WallTime,
};

const NETWORK: [u8; 16] = [42; 16];
const MTU: usize = 1200;
const CARRIER: FragmentCarrier = FragmentCarrier::Datagram { mtu: MTU };

#[derive(Clone, Copy)]
struct Clock {
    monotonic: MonoMs,
}

impl Clock {
    fn wall(self) -> WallTime {
        WallTime(Duration::from_secs(1_800_000_000) + Duration::from_millis(self.monotonic.0))
    }

    fn admission(self) -> AdmissionTime {
        AdmissionTime {
            monotonic_ms: self.monotonic,
            wall: self.wall(),
        }
    }

    fn after(self, seconds: u64) -> Self {
        Self {
            monotonic: MonoMs(self.monotonic.0 + seconds * 1000),
        }
    }
}

// Deterministic fixture material, distinct across attempts and purposes.
// The network PRNG controls delivery only.
fn material(attempt: u32, purpose: u8) -> SecretBytes {
    let mut bytes = [purpose; 32];
    bytes[4..8].copy_from_slice(&attempt.to_le_bytes());
    SecretBytes::from_ref(&bytes)
}

fn entropy(attempt: u32, mut purpose: u8) -> impl FnMut(&mut [u8]) {
    move |out| {
        out.copy_from_slice(material(attempt, purpose).as_ref());
        purpose += 1;
    }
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
    sessions: PeerSessions,
    delivered: BTreeSet<u32>,
}

fn index(id: u32) -> NonZeroU32 {
    NonZeroU32::new(id).unwrap()
}

impl Node {
    fn new(id: u8, now: Clock) -> Self {
        let secret = X25519Secret::from_bytes(&material(0, id));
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
                CookieSecrets::new(now.monotonic, &mut entropy(0, id + 2)),
            ),
            replay: ResponderReplay::volatile(now.wall()),
            init_pool: ReassemblyPool::new(AdmissionConfig::DESKTOP),
            response_pool: ReassemblyPool::new(AdmissionConfig::DESKTOP),
            indices: IndexTable::default(),
            sessions: PeerSessions::default(),
            delivered: BTreeSet::new(),
        }
    }

    fn receive(&mut self, clock: Clock, wire: &[u8]) -> Option<PacketKind> {
        let (_, opened) = self
            .sessions
            .receive(clock.monotonic, wire, MTU, None)
            .ok()?;
        match opened.payload() {
            DataPayload::Keepalive => Some(PacketKind::Keepalive),
            DataPayload::Forward(body) => {
                let id = u32::from_le_bytes(body.try_into().unwrap());
                assert!(self.delivered.insert(id), "duplicate plaintext {id}");
                Some(PacketKind::Data)
            }
            _ => panic!("unexpected payload in fixture"),
        }
    }

    fn send(&mut self, clock: Clock, id: u32) -> (Vec<u8>, bool) {
        let (traffic, wire) = self
            .sessions
            .send(
                clock.monotonic,
                DataPayload::Forward(&id.to_le_bytes()),
                Padding::MultipleOf16,
                MTU,
            )
            .unwrap();
        (wire, traffic.rekey)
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
    mac: &HandshakeMac,
    pool: &mut ReassemblyPool<IngressKey, AdmittedSlot>,
    at: MonoMs,
    source: Source,
    wire: &[u8],
) -> Option<(StageB, Vec<u8>)> {
    let ingress = source.ingress_key(at, None)?;
    pool.expire(at);
    admission.refresh_load(at);
    let fragment = Fragment::parse(wire, CARRIER)?;
    let result = if fragment.frag_idx() == 0 {
        let authenticated =
            fragment.authenticate(|f| mac.verifies_mac1(f.mac1_input(), f.mac1()))?;
        pool.receive(
            ingress,
            authenticated,
            at,
            |_, source, first| match admission.inspect_first(
                at,
                source,
                &|_| Known::Unknown,
                first,
                &mut |out| out.fill(0),
            ) {
                Disposition::Proceed(slot) => Some(slot),
                Disposition::Drop => None,
                Disposition::Cookie(_) => panic!("fixture exceeds unloaded admission budget"),
            },
            |_, _| false,
        )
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
    assert_eq!(stage.local_key(), 0);
    let pending = stage
        .start(&mut state)
        .ok()?
        .open(&NETWORK, &node.secret, message)
        .ok()?;
    let identity = ReplayPeer {
        node_id: peer.node_id,
        static_public: peer.public,
    };
    let payload = pending
        .identify(&mut state, Some(identity))
        .ok()?
        .open()
        .ok()?;
    let authorization = payload.precheck(&state)?;
    let sender_index = authorization.initiation().sender_index;
    let verdict = peer.authorize(
        PeerIdentity::Initiator {
            node_id: authorization.peer().node_id,
        },
        &authorization.peer().static_public,
        authorization.initiation().certificate,
    );
    let (finish, ()) = authorization.admit(&mut state, verdict).ok()?;
    let reservation = node
        .indices
        .reserve(peer.node_id.get(), &mut fixed_index(local_index))?;
    let response = finish
        .complete(
            &reservation,
            &mut entropy(local_index, 8),
            Response {
                sender_index: local_index,
                receiver_index: sender_index,
                graph_version: 1,
                certificate: &node.identity.certificate,
            },
        )
        .ok()?;
    let (body, data) = response.release(&mut state).ok()?;
    let session = Session::new(reservation, Carrier::Udp, clock.monotonic, data)?;
    assert!(node.sessions.install_responder(clock.monotonic, session));
    assert_eq!(
        node.sessions.slot(clock.monotonic, index(local_index)),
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
    mut initiation: Initiator<'_>,
    frames: &[Vec<u8>],
    order: Vec<usize>,
) -> Option<DataSession> {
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
            return Some(completed.into_data_session());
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
) -> Option<(IndexReservation, DataSession)> {
    let (left, right) = nodes;
    let [sender_index, receiver_index] = ids;
    let reservation = left
        .indices
        .reserve(right.identity.node_id.get(), &mut fixed_index(sender_index))?;
    let (body, initiation) = Initiator::start(
        &NETWORK,
        &left.secret,
        &right.identity.public,
        &reservation,
        &mut entropy(sender_index, 5),
        Initiation {
            sender_index,
            timestamp: Timestamp {
                seconds: clock.wall().0.as_secs(),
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
            &HandshakeMac::new(&NETWORK, &right.identity.public),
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
    let data = receive_response(
        &mut left.response_pool,
        &left.identity,
        &right.identity,
        clock,
        initiation,
        &response,
        order,
    )?;
    Some((reservation, data))
}

fn establish(
    left: &mut Node,
    right: &mut Node,
    mut clock: Clock,
    round: u32,
    link: &mut Link,
) -> (Clock, [u32; 2]) {
    let mut retry = Retry::default();
    assert!(retry.start(clock.monotonic, 0));
    for attempt_no in 0..=2 {
        let ids = [round * 10 + attempt_no + 1, round * 10 + attempt_no + 101];
        // Two lossy attempts followed by an ordered flight on a recovered link.
        if let Some((reservation, data)) = attempt((left, right), clock, ids, link, attempt_no == 2)
        {
            assert!(retry.complete(clock.monotonic));
            let session = Session::new(reservation, Carrier::Udp, clock.monotonic, data).unwrap();
            let confirmation = left
                .sessions
                .install_initiator(clock.monotonic, session, u64::from(round), MTU)
                .unwrap();
            for offset in link.flight(std::slice::from_ref(&confirmation), false) {
                assert_eq!(offset, 0);
                let _ = right.receive(clock, &confirmation);
            }
            // Data on the same session also confirms if the keepalive was lost.
            return (clock, ids);
        }
        link.faults.retried += 1;
        clock = Clock {
            monotonic: retry.deadline().unwrap(),
        };
        assert_eq!(retry.tick(clock.monotonic, 0), RetryAction::Send);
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
        left.sessions.slot(clock.monotonic, index(ids[0])),
        Some(Slot::Current)
    );
    assert_eq!(
        right.sessions.slot(clock.monotonic, index(ids[1])),
        Some(Slot::Current)
    );
}

fn expire_current(left: &mut Node, right: &mut Node, born: Clock, ids: [u32; 2]) {
    let before_expiry = born.after(179);
    let left_wire = left.send(before_expiry, 28).0;
    let right_wire = right.send(before_expiry, 28).0;
    let expired = born.after(180);
    // The index table holds only weak entries. Its mapping vanishes when the
    // final owner (including the authenticated codec) drops at expiry.

    assert!(left.receive(expired, &right_wire).is_none());
    assert!(right.receive(expired, &left_wire).is_none());
    for (node, id) in [(&mut *left, ids[0]), (&mut *right, ids[1])] {
        assert!(!node.delivered.contains(&28));
        assert_eq!(node.indices.peer(index(id)), None);
        assert_eq!(node.sessions.slot(expired.monotonic, index(id)), None);
        assert!(node
            .sessions
            .send(
                expired.monotonic,
                DataPayload::Keepalive,
                Padding::None,
                MTU
            )
            .is_none());
    }
}

fn scenario(seed: u64) -> Faults {
    let mut link = Link {
        random: seed,
        faults: Faults::default(),
    };
    let start = Clock {
        monotonic: MonoMs(0),
    };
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
        right.sessions.slot(before_expiry.monotonic, index(old[1])),
        Some(Slot::Previous)
    );
    assert_eq!(
        right.receive(before_expiry, &before_boundary),
        Some(PacketKind::Data)
    );
    assert!(right.receive(before_expiry, &before_boundary).is_none());
    assert!(!right.delivered.contains(&9));

    // The index table holds only weak entries. Its mapping vanishes when the
    // final owner (including the authenticated codec) drops at expiry.
    let expired = born.after(180);
    let _ = left.sessions.tick(expired.monotonic);
    assert!(right.receive(expired, &after_boundary).is_none());
    assert_eq!(left.indices.peer(index(old[0])), None);
    assert_eq!(right.indices.peer(index(old[1])), None);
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
