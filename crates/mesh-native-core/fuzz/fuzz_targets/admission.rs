#![no_main]

use libfuzzer_sys::fuzz_target;
use mesh_native_core::admission::{
    Action, Admission, AdmissionConfig, AdmittedSlot, CookieSecrets, Disposition, HandshakeMac,
    IngressKey, InitiatorCookie, Known, Source,
};
use mesh_native_core::fragment::{
    Carrier, Fragment, Fragments, MessageKind, ReassemblyPool, Receive,
};
use mesh_native_core::MonoMs;
use std::net::SocketAddr;

const CARRIER: Carrier = Carrier::Datagram { mtu: 1200 };
const FIRST_INDEX: u32 = 1;
const SALT: [u8; 16] = [4; 16];
type Pool = ReassemblyPool<IngressKey, AdmittedSlot>;

fn key() -> HandshakeMac {
    HandshakeMac::new(&[1; 16], &[2; 32])
}

fn new_gate() -> Admission {
    Admission::new(
        AdmissionConfig::IOS,
        vec![key()],
        CookieSecrets::new(MonoMs(0), &mut |out| out.fill(3)),
    )
}

fn packets(index: u32, body: &[u8], cookie: Option<&InitiatorCookie>) -> [Vec<u8>; 2] {
    let mut fragments = Fragments::new(MessageKind::Init, index, 0, body, CARRIER).unwrap();
    let key = key();
    let result = std::array::from_fn(|_| {
        let mut buffer = [0; 1200];
        fragments
            .next()
            .unwrap()
            .write(
                &mut buffer,
                |wire| key.mac1(wire),
                |wire| cookie.map_or([0; 16], |cookie| cookie.mac2(MonoMs(0), wire).unwrap()),
            )
            .unwrap()
            .to_vec()
    });
    assert!(fragments.next().is_none());
    result
}

fn drop_first(gate: &mut Admission, ingress: &IngressKey, fragment: &Fragment<'_>) {
    assert!(matches!(
        gate.inspect_first(
            MonoMs(0),
            ingress,
            &|_| panic!("rejected first fragment reached classification"),
            fragment,
            &mut |_| panic!("rejected first fragment elicited a cookie"),
        ),
        Disposition::Drop
    ));
}

fn receive_first(
    gate: &mut Admission,
    pool: &mut Pool,
    ingress: &IngressKey,
    wire: &[u8],
    has_cookie: bool,
) {
    let mut slot = None;
    let first = Fragment::parse(wire, CARRIER)
        .unwrap()
        .authenticate(|fragment| {
            let Disposition::Proceed(admitted) = gate.inspect_first(
                MonoMs(0),
                ingress,
                &|_| Known::Unknown,
                fragment,
                &mut |out| out.copy_from_slice(&SALT),
            ) else {
                return false;
            };
            assert_eq!(admitted.mac2_verified(), has_cookie);
            slot = Some(admitted);
            true
        })
        .expect("valid first fragment must be admitted");
    assert!(matches!(
        pool.receive(
            ingress.clone(),
            first,
            MonoMs(0),
            |_, _, _| slot,
            |_, _| false
        ),
        Receive::Pending
    ));
}

fn challenge(gate: &mut Admission, ingress: &IngressKey, body: &[u8]) -> InitiatorCookie {
    gate.set_backpressure(MonoMs(0), true);
    let [first, _] = packets(FIRST_INDEX, body, None);
    let first = Fragment::parse(&first, CARRIER).unwrap();
    let Disposition::Cookie(reply) = gate.inspect_first(
        MonoMs(0),
        ingress,
        &|_| Known::Unknown,
        &first,
        &mut |out| out.copy_from_slice(&SALT),
    ) else {
        panic!("a valid first fragment must receive a cookie under load");
    };
    drop_first(gate, ingress, &first);
    key()
        .open_reply(MonoMs(0), FIRST_INDEX, first.mac1(), &reply)
        .unwrap()
}

fn inspect_raw(gate: &mut Admission, ingress: &IngressKey, wire: &[u8]) {
    if let Some(fragment) = Fragment::parse(wire, CARRIER) {
        if fragment.kind() != MessageKind::Init
            || fragment.frag_idx() != 0
            || !key().verifies_mac1(fragment.mac1_input(), fragment.mac1())
        {
            drop_first(gate, ingress, &fragment);
        } else {
            assert!(matches!(
                gate.inspect_first(
                    MonoMs(0),
                    ingress,
                    &|_| Known::Unknown,
                    &fragment,
                    &mut |out| out.copy_from_slice(&SALT)
                ),
                Disposition::Proceed(_)
            ));
        }
    }
}

fn drop_tail(gate: &mut Admission, pool: &mut Pool, ingress: &IngressKey, wire: &[u8]) {
    let fragment = Fragment::parse(wire, CARRIER).unwrap();
    assert!(matches!(
        gate.receive_tail(pool, MonoMs(0), ingress, fragment),
        Receive::Dropped
    ));
}

fn corrupt(bytes: &mut [u8], tag_offset: usize, selector: usize, mask: u8) {
    let index = bytes.len() - tag_offset + selector % 16;
    bytes[index] ^= mask.max(1);
}

fn check_stage_a_budget(gate: &mut Admission, ingress: &IngressKey, body: &[u8], delay_ms: u64) {
    let mut pool = Pool::new(AdmissionConfig::IOS);
    // iOS permits a four-packet direct burst and refills two tokens per second.
    for index in 1..=5 {
        let [first, tail] = packets(index, body, None);
        receive_first(gate, &mut pool, ingress, &first, false);
        let tail = Fragment::parse(&tail, CARRIER).unwrap();
        let Receive::Complete(complete) = gate.receive_tail(&mut pool, MonoMs(0), ingress, tail)
        else {
            panic!("the valid tail must complete reassembly");
        };
        let now_ms = if index < 5 { 0 } else { delay_ms };
        match gate.stage_a(MonoMs(now_ms), complete.context, None) {
            Action::StageB(_) => assert!(index < 5 || delay_ms >= 500),
            Action::Drop => assert!(index == 5 && delay_ms < 500),
            Action::Close => panic!("stage A cannot close a datagram path"),
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&[mode, lo, hi, mask], input)) = input.split_first_chunk::<4>() else {
        return;
    };
    let mode = mode % 8;
    let selector = usize::from(u16::from_le_bytes([lo, hi]));
    let source = Source::Udp(SocketAddr::from(([192, 0, 2, 1], 5353)));
    let ingress = source.ingress_key(MonoMs(0), None).unwrap();
    let mut gate = new_gate();
    if mode == 6 {
        inspect_raw(&mut gate, &ingress, input);
        return;
    }

    let mut body = vec![0; 1530 + selector % 543];
    let copied = input.len().min(body.len());
    body[..copied].copy_from_slice(&input[..copied]);
    if mode == 7 {
        check_stage_a_budget(&mut gate, &ingress, &body, (selector % 1001) as u64);
        return;
    }
    let cookie = (mode == 3).then(|| challenge(&mut gate, &ingress, &body));
    let index = FIRST_INDEX + u32::from(cookie.is_some());
    let [mut first, tail] = packets(index, &body, cookie.as_ref());
    if mode == 1 {
        corrupt(&mut first, 32, selector, mask);
        drop_first(
            &mut gate,
            &ingress,
            &Fragment::parse(&first, CARRIER).unwrap(),
        );
        return;
    }

    let mut pool = Pool::new(AdmissionConfig::IOS);
    drop_tail(&mut gate, &mut pool, &ingress, &tail);
    assert_eq!(pool.active().count(), 0);
    receive_first(&mut gate, &mut pool, &ingress, &first, cookie.is_some());
    drop_first(
        &mut gate,
        &ingress,
        &Fragment::parse(&first, CARRIER).unwrap(),
    );
    if matches!(mode, 2 | 3) {
        let mut bad_tail = tail.clone();
        let offset = if mode == 3 { 16 } else { 32 };
        corrupt(&mut bad_tail, offset, selector, mask);
        drop_tail(&mut gate, &mut pool, &ingress, &bad_tail);
    }
    if mode == 5 {
        let other = Source::Udp(SocketAddr::from(([192, 0, 2, 2], 5353)));
        drop_tail(
            &mut gate,
            &mut pool,
            &other.ingress_key(MonoMs(0), None).unwrap(),
            &tail,
        );
    }
    assert_eq!(pool.active().count(), 1);

    let tail = Fragment::parse(&tail, CARRIER).unwrap();
    let Receive::Complete(complete) = gate.receive_tail(&mut pool, MonoMs(0), &ingress, tail)
    else {
        panic!("the valid tail must complete reassembly");
    };
    assert_eq!(complete.sender_index, index);
    assert!(complete.data == body.as_slice());
    if mode == 4 {
        assert!(matches!(
            new_gate().stage_a(MonoMs(0), complete.context, None),
            Action::Drop
        ));
    } else {
        let Action::StageB(stage) = gate.stage_a(MonoMs(0), complete.context, None) else {
            panic!("stage A must accept the complete message within its budget");
        };
        assert_eq!(stage.source(), source);
    }
    assert_eq!(pool.active().count(), 0);
});
