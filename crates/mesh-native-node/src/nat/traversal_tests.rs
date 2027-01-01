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
