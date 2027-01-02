//! The schedule and budgets of one attempt (§§8.5, 8.6 and 8.8).

use super::*;

fn address(host: u8, port: u16) -> SocketAddr {
    SocketAddr::from(([11, 0, 0, host], port))
}

fn entropy() -> impl FnMut(&mut [u8]) {
    let mut next = 0_u8;
    move |out: &mut [u8]| {
        next = next.wrapping_add(1);
        out.fill(next);
    }
}

fn ready(profile: ProbeProfile, candidates: u16, predicted: u16) -> Traversal {
    let mut engine = Traversal::new(profile);
    let list = |base: u16, count: u16| -> Vec<SocketAddr> {
        (0..count).map(|n| address(1, base + n)).collect()
    };
    engine.set_candidates(
        MonoMs(0),
        7,
        list(4000, candidates),
        list(5000, predicted),
        false,
    );
    engine.published(7);
    engine.traffic(MonoMs(0), 7);
    engine
}

/// Every send with its instant, polling each millisecond.
fn run(engine: &mut Traversal, millis: u64) -> Vec<(u64, Send)> {
    let mut entropy = entropy();
    let mut sent = Vec::new();
    for now in 0..millis {
        let due = engine.poll(MonoMs(now), &mut entropy);
        sent.extend(due.into_iter().map(|send| (now, send)));
    }
    sent
}

#[test]
fn nothing_starts_without_traffic_or_an_own_set() {
    let mut engine = Traversal::new(ProbeProfile::Full);
    engine.set_candidates(MonoMs(0), 7, vec![address(1, 4000)], Vec::new(), false);
    assert!(run(&mut engine, 100).is_empty());
    engine.published(7);
    assert!(run(&mut engine, 100).is_empty());
    engine.traffic(MonoMs(0), 7);
    assert_eq!(run(&mut engine, 100).len(), 1);
}

#[test]
fn a_full_attempt_sends_four_probes_per_candidate_within_its_rate() {
    for (profile, gap, done) in [
        (ProbeProfile::Full, 50, 4_400),
        (ProbeProfile::Access, 100, 6_500),
    ] {
        let mut engine = ready(profile, 16, 0);
        let sent = run(&mut engine, 8_000);
        assert_eq!(sent.len(), 64);
        assert!(sent.windows(2).all(|pair| pair[1].0 - pair[0].0 >= gap));
        assert!(sent.last().unwrap().0 < done);
        for port in 4000..4016 {
            let ids: Vec<u64> = sent
                .iter()
                .filter(|(_, send)| send.to.port() == port)
                .map(|(_, send)| send.tx_id)
                .collect();
            assert_eq!(ids.len(), 4);
            assert!(ids.iter().all(|&id| id == ids[0]));
        }
    }
}

#[test]
fn prediction_follows_the_first_phase_and_is_rare() {
    let mut engine = ready(ProbeProfile::Full, 1, 32);
    let sent = run(&mut engine, 16_100);
    let predicted = sent.iter().filter(|(_, send)| send.to.port() >= 5000);
    assert!(predicted.clone().all(|&(at, _)| at >= 8_000));
    assert_eq!(predicted.count(), 128);
    // The retry half a minute later has no second phase.
    engine.traffic(MonoMs(46_000), 7);
    let mut entropy = entropy();
    let later: usize = (46_100..64_000)
        .map(|now| engine.poll(MonoMs(now), &mut entropy).len())
        .sum();
    assert_eq!(later, 4);
}

#[test]
fn a_path_needs_both_directions() {
    let mut engine = ready(ProbeProfile::Full, 1, 0);
    let (at, send) = run(&mut engine, 10)[0];
    let now = MonoMs(at + 20);
    assert_eq!(engine.on_pong(now, 7, address(2, 4000), send.tx_id), None);
    assert_eq!(engine.on_pong(now, 7, send.to, send.tx_id), None);
    let verified = engine.on_ping(now, 7, send.to).unwrap();
    assert_eq!((verified.address, verified.rtt_ms), (send.to, 20));
    assert!(run(&mut engine, 100).is_empty());
}

#[test]
fn new_sets_cannot_keep_the_schedule_from_backing_off() {
    let mut engine = ready(ProbeProfile::Full, 1, 0);
    let mut entropy = entropy();
    let mut sent = 0;
    // A new address every hundred milliseconds for a minute.
    for now in 0..60_000_u64 {
        if now % 100 == 50 {
            let port = 6000 + (now / 100) as u16;
            let list = vec![address(1, port)];
            engine.set_candidates(MonoMs(now), 7, list, Vec::new(), false);
        }
        engine.traffic(MonoMs(now), 7);
        sent += engine.poll(MonoMs(now), &mut entropy).len();
    }
    // The first set and five more start at once, then one retry after the
    // usual wait.
    assert_eq!(sent, 7);
}

#[test]
fn an_expired_set_is_not_probed() {
    let mut engine = ready(ProbeProfile::Full, 1, 0);
    engine.expire_at(7, MonoMs(0));
    assert!(run(&mut engine, 100).is_empty());
    engine.expire_at(7, MonoMs(120_000));
    assert_eq!(run(&mut engine, 100).len(), 1);
}

#[test]
fn an_address_that_came_to_nothing_is_probed_after_a_wait() {
    let mut engine = ready(ProbeProfile::Full, 1, 0);
    let (_, send) = run(&mut engine, 10)[0];
    let now = MonoMs(20);
    engine.on_ping(now, 7, send.to);
    assert!(engine.on_pong(now, 7, send.to, send.tx_id).is_some());
    engine.failed(now, 7);
    let mut entropy = entropy();
    assert!(engine.poll(MonoMs(30_019), &mut entropy).is_empty());
    assert_eq!(engine.poll(MonoMs(30_020), &mut entropy).len(), 1);
}

#[test]
fn a_direct_peer_is_left_alone() {
    let mut engine = ready(ProbeProfile::Full, 1, 0);
    assert_eq!(run(&mut engine, 10).len(), 1);
    engine.rest(7);
    assert!(run(&mut engine, 5_000).is_empty());
}
