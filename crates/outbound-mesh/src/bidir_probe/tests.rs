use super::*;
use crate::bidir_wire;

const A: u32 = 1;
const B: u32 = 9;
const W1: u32 = 2;
const W2: u32 = 3;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn echo(waypoint: u32, token: u64, status: EchoStatus) -> Echo {
    Echo {
        origin: A,
        destination: B,
        waypoint,
        token,
        status,
    }
}

/// 以递增的数作随机源：token 依次为 1、2、……（抖动取其模，足够小）。
struct Counter(u64);

impl Counter {
    fn next(&mut self) -> u64 {
        self.0 += 1;
        self.0
    }
}

fn send(probes: &mut BidirProbes, random: &mut Counter, now: Instant) -> Vec<Sent> {
    probes.probes(&mut || random.next(), &mut |_| true, now)
}

fn warm(probes: &mut BidirProbes, random: &mut Counter, now: Instant) {
    let sent = send(probes, random, now);
    assert_eq!(sent.len(), 1);
    let token = sent[0].token;
    assert_eq!(
        probes.echo(&echo(W1, token, EchoStatus::Forwarded), W1, A),
        EchoOutcome::Taken
    );
    assert_eq!(
        probes.echo(&echo(W2, token, EchoStatus::Forwarded), W2, A),
        EchoOutcome::Closed
    );
    assert_eq!(probes.verdict(B, &[W1, W2]), Some(Verdict::Ready));
}

fn fixture() -> (BidirProbes, Counter, Instant) {
    let now = Instant::now();
    let mut probes = BidirProbes::default();
    probes.want(B, &[W1, W2], vec![true, true], now);
    (probes, Counter(0), now)
}

#[test]
fn a_new_sequence_warms_up_until_one_probe_has_every_echo() {
    let (mut probes, mut random, now) = fixture();
    assert_eq!(probes.verdict(B, &[W1, W2]), Some(Verdict::Warming));
    assert_eq!(probes.verdict(B, &[W2, W1]), None);
    let sent = send(&mut probes, &mut random, now);
    assert_eq!(
        sent,
        [Sent {
            destination: B,
            waypoints: vec![W1, W2],
            token: sent[0].token
        }]
    );
    // 预热每秒一个。
    assert!(send(&mut probes, &mut random, now + Duration::from_millis(500)).is_empty());
    let second = send(&mut probes, &mut random, now + secs(1));
    assert_eq!(second.len(), 1);
    assert_ne!(second[0].token, sent[0].token);
    // 只有一个途经点回显时还没有收齐。
    let token = sent[0].token;
    let first = echo(W1, token, EchoStatus::Forwarded);
    assert_eq!(probes.echo(&first, W1, A), EchoOutcome::Taken);
    assert_eq!(probes.verdict(B, &[W1, W2]), Some(Verdict::Warming));
    let last = echo(W2, token, EchoStatus::Forwarded);
    assert_eq!(probes.echo(&last, W2, A), EchoOutcome::Closed);
    assert_eq!(probes.verdict(B, &[W1, W2]), Some(Verdict::Ready));
}

#[test]
fn echoes_that_do_not_belong_are_refused() {
    let (mut probes, mut random, now) = fixture();
    let token = send(&mut probes, &mut random, now)[0].token;
    let good = echo(W1, token, EchoStatus::Forwarded);
    // 来源不是回显里的途经点、不在序列上、目的节点不符或不是给本机的。
    assert_eq!(probes.echo(&good, W2, A), EchoOutcome::Refused);
    let mut other = echo(7, token, EchoStatus::Forwarded);
    assert_eq!(probes.echo(&other, 7, A), EchoOutcome::Refused);
    other = Echo {
        destination: 8,
        ..good
    };
    assert_eq!(probes.echo(&other, W1, A), EchoOutcome::Refused);
    other = Echo { origin: 5, ..good };
    assert_eq!(probes.echo(&other, W1, A), EchoOutcome::Refused);
    assert_eq!(probes.echo(&good, W1, 5), EchoOutcome::Refused);
    // token 不是任何打开的轮次。
    let stale = echo(W1, token + 100, EchoStatus::Forwarded);
    assert_eq!(probes.echo(&stale, W1, A), EchoOutcome::Refused);
    assert_eq!(probes.echo(&good, W1, A), EchoOutcome::Taken);
}

#[test]
fn the_last_waypoint_can_only_echo_status_zero() {
    let (mut probes, mut random, now) = fixture();
    let token = send(&mut probes, &mut random, now)[0].token;
    for status in [
        EchoStatus::Pending,
        EchoStatus::NotEncapsulable,
        EchoStatus::Unreachable,
    ] {
        assert_eq!(
            probes.echo(&echo(W2, token, status), W2, A),
            EchoOutcome::Refused,
            "{status:?}"
        );
    }
    // 其余途经点的状态 1–3 照常记录，但不会让该轮收齐。
    assert_eq!(
        probes.echo(&echo(W1, token, EchoStatus::NotEncapsulable), W1, A),
        EchoOutcome::Taken
    );
    assert_eq!(probes.verdict(B, &[W1, W2]), Some(Verdict::Warming));
}

#[test]
fn a_denied_send_budget_postpones_the_probe_by_a_second() {
    let (mut probes, mut random, now) = fixture();
    let denied = probes.probes(&mut || random.next(), &mut |_| false, now);
    assert!(denied.is_empty());
    assert!(send(&mut probes, &mut random, now + Duration::from_millis(900)).is_empty());
    assert_eq!(send(&mut probes, &mut random, now + secs(1)).len(), 1);
}

#[test]
fn a_ready_sequence_is_probed_every_ten_seconds_while_a_path_uses_it() {
    let (mut probes, mut random, now) = fixture();
    warm(&mut probes, &mut random, now);
    let mut sent = 0;
    for second in 1..=40u64 {
        let at = now + secs(second);
        probes.want(B, &[W1, W2], vec![true, true], at);
        probes.close_rounds(at);
        sent += send(&mut probes, &mut random, at).len();
    }
    // 40 秒内按 T = 10 秒各发一个。
    assert!((3..=4).contains(&sent), "{sent}");
}

#[test]
fn three_missed_probes_hold_the_sequence_and_two_clean_rounds_recover_it() {
    let (mut probes, mut random, now) = fixture();
    warm(&mut probes, &mut random, now);
    let mut at = now;
    fn run(at: &mut Instant, probes: &mut BidirProbes, random: &mut Counter, answer: bool) {
        loop {
            *at += secs(1);
            probes.want(B, &[W1, W2], vec![true, true], *at);
            probes.close_rounds(*at);
            if let Some(sent) = send(probes, random, *at).first() {
                if answer {
                    for waypoint in [W1, W2] {
                        let echo = echo(waypoint, sent.token, EchoStatus::Forwarded);
                        probes.echo(&echo, waypoint, A);
                    }
                }
                return;
            }
        }
    }
    for _ in 0..3 {
        run(&mut at, &mut probes, &mut random, false);
    }
    // 第三个 Probe 满 3 秒后才计缺失。
    at += secs(4);
    probes.close_rounds(at);
    assert_eq!(
        probes.verdict(B, &[W1, W2]),
        Some(Verdict::Held {
            waypoint: 0,
            reason: waypoint::Reason::NoEcho
        })
    );
    for _ in 0..2 {
        run(&mut at, &mut probes, &mut random, true);
    }
    assert_eq!(probes.verdict(B, &[W1, W2]), Some(Verdict::Ready));
}

#[test]
fn a_changed_capability_confirmation_warms_the_sequence_up_again() {
    let (mut probes, mut random, now) = fixture();
    warm(&mut probes, &mut random, now);
    probes.want(B, &[W1, W2], vec![true, true], now + secs(1));
    assert_eq!(probes.verdict(B, &[W1, W2]), Some(Verdict::Ready));
    probes.want(B, &[W1, W2], vec![true, false], now + secs(2));
    assert_eq!(probes.verdict(B, &[W1, W2]), Some(Verdict::Warming));
}

#[test]
fn sequences_nobody_refers_to_any_more_are_dropped() {
    let (mut probes, _, now) = fixture();
    probes.close_rounds(now + secs(59));
    assert_eq!(probes.len(), 1);
    probes.close_rounds(now + secs(60));
    assert!(probes.is_empty());
    probes.want(B, &[W1], vec![true], now);
    probes.clear();
    assert!(probes.is_empty());
}

#[test]
fn different_destinations_do_not_share_results() {
    let now = Instant::now();
    let mut probes = BidirProbes::default();
    let mut random = Counter(0);
    probes.want(B, &[W1], vec![true], now);
    probes.want(B + 1, &[W1], vec![true], now);
    let sent = send(&mut probes, &mut random, now);
    assert_eq!(sent.len(), 2);
    let token = sent
        .iter()
        .find(|probe| probe.destination == B)
        .unwrap()
        .token;
    assert_eq!(
        probes.echo(&echo(W1, token, EchoStatus::Forwarded), W1, A),
        EchoOutcome::Closed
    );
    assert_eq!(probes.verdict(B, &[W1]), Some(Verdict::Ready));
    assert_eq!(probes.verdict(B + 1, &[W1]), Some(Verdict::Warming));
}

fn request() -> EchoRequest {
    EchoRequest {
        source: "10.144.0.1".parse().unwrap(),
        destination: "10.144.0.3".parse().unwrap(),
        ident: 0x55aa,
        seq: 3,
        payload: [9, 8, 7, 6, 5, 4, 3, 2],
    }
}

fn reply_for(request: &EchoRequest) -> Vec<u8> {
    bidir_wire::build_echo_reply(request).unwrap()
}

#[test]
fn a_sample_is_matched_once_by_every_field() {
    let now = Instant::now();
    let mut samples = BidirSamples::default();
    let id = samples.start(W1, B, 77, request(), now).unwrap();
    assert_eq!(samples.state(id, now), SampleState::Waiting);
    let good = reply_for(&request());
    // 任何一项不符都不匹配，也不消费。
    for (what, ip, waypoint, destination, registration) in [
        ("途经点", good.clone(), W2, B, 77),
        ("目的节点", good.clone(), W1, B + 1, 77),
        ("登记", good.clone(), W1, B, 78),
        (
            "标识符",
            reply_for(&EchoRequest {
                ident: 1,
                ..request()
            }),
            W1,
            B,
            77,
        ),
        (
            "序号",
            reply_for(&EchoRequest {
                seq: 4,
                ..request()
            }),
            W1,
            B,
            77,
        ),
        (
            "载荷",
            reply_for(&EchoRequest {
                payload: [0; 8],
                ..request()
            }),
            W1,
            B,
            77,
        ),
        (
            "回显者",
            reply_for(&EchoRequest {
                destination: "10.144.0.9".parse().unwrap(),
                ..request()
            }),
            W1,
            B,
            77,
        ),
        (
            "请求不是回复",
            bidir_wire::build_echo_request(&request()).unwrap(),
            W1,
            B,
            77,
        ),
    ] {
        assert!(
            !samples.reply(waypoint, destination, registration, &ip, now),
            "{what}"
        );
    }
    assert_eq!(samples.state(id, now), SampleState::Waiting);
    assert!(samples.reply(W1, B, 77, &good, now + secs(1)));
    assert_eq!(samples.state(id, now + secs(1)), SampleState::Matched);
    // 重复的回复不再匹配。
    assert!(!samples.reply(W1, B, 77, &good, now + secs(1)));
}

#[test]
fn a_late_or_cancelled_sample_is_missed() {
    let now = Instant::now();
    let mut samples = BidirSamples::default();
    let id = samples.start(W1, B, 77, request(), now).unwrap();
    let good = reply_for(&request());
    assert!(!samples.reply(W1, B, 77, &good, now + secs(3)));
    assert_eq!(samples.state(id, now + secs(3)), SampleState::Missed);
    samples.reap(now + secs(6));
    assert!(samples.is_empty());
    assert_eq!(samples.state(id, now + secs(6)), SampleState::Missed);
    let id = samples.start(W1, B, 77, request(), now).unwrap();
    samples.cancel(id);
    assert!(!samples.reply(W1, B, 77, &good, now));
    assert_eq!(samples.state(id, now), SampleState::Missed);
}

#[test]
fn the_sample_table_is_bounded() {
    let now = Instant::now();
    let mut samples = BidirSamples::default();
    for index in 0..MAX_SAMPLES {
        assert!(samples
            .start(W1, B, 1 + index as u64, request(), now)
            .is_some());
    }
    assert!(samples.start(W1, B, 9999, request(), now).is_none());
    assert!(samples
        .start(W1, B, 9999, request(), now + secs(7))
        .is_some());
}
