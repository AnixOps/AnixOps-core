use core::{num::NonZeroU32, time::Duration};

use mesh_native_core::admission::replay::{
    decode_timestamp, timestamp_from_parts, InitiatorTimestamps, ReplayPeer, ResponderReplay,
    ResponderSnapshot,
};

use mesh_native_core::admission::AdmissionConfig;

const NANOSECOND: Duration = Duration::from_nanos(1);

fn seconds(value: u64) -> Duration {
    Duration::from_secs(value)
}

fn peer(node_id: u32, key_byte: u8) -> ReplayPeer {
    ReplayPeer {
        node_id: NonZeroU32::new(node_id).unwrap(),
        static_public: [key_byte; 32],
    }
}

#[test]
fn timestamp_wire_requires_exact_length_and_canonical_nanoseconds() {
    let valid = [1, 2, 3, 4, 5, 6, 7, 8, 0x3b, 0x9a, 0xc9, 0xff];
    let invalid = [1, 2, 3, 4, 5, 6, 7, 8, 0x3b, 0x9a, 0xca, 0];
    assert_eq!(
        decode_timestamp(&valid),
        Some(Duration::new(0x0102_0304_0506_0708, 999_999_999)),
    );
    assert_eq!(decode_timestamp(&valid[..11]), None);
    assert_eq!(decode_timestamp(&invalid), None);
    let mut trailing = [0; 13];
    trailing[..12].copy_from_slice(&valid);
    assert_eq!(decode_timestamp(&trailing), None);
    assert_eq!(
        timestamp_from_parts(u64::MAX, 999_999_999),
        Some(Duration::MAX),
    );
    assert_eq!(timestamp_from_parts(u64::MAX, 1_000_000_000), None);
}

#[test]
fn v22_remembers_evictions_and_accepts_a_new_out_of_order_timestamp() {
    let now = seconds(104);
    let mut replay = ResponderReplay::volatile(now);
    let peer = peer(1, 11);
    for value in 100..=104 {
        let timestamp = seconds(value);
        assert!(replay.precheck(&peer, timestamp, now));
        assert!(replay.commit_after_admission(peer, timestamp, now, true));
    }
    for value in [100, 101, 102] {
        let timestamp = seconds(value);
        assert!(!replay.precheck(&peer, timestamp, now));
        assert!(!replay.commit_after_admission(peer, timestamp, now, true));
    }

    let below_recent = Duration::from_millis(100_500);
    assert!(replay.commit_after_admission(peer, below_recent, now, true));
    assert!(!replay.commit_after_admission(peer, below_recent, now, true));
    let novel = Duration::from_millis(102_500);
    assert!(replay.precheck(&peer, novel, now));
    assert!(replay.commit_after_admission(peer, novel, now, true));
    assert!(!replay.commit_after_admission(peer, novel, now, true));
    assert!(!replay.commit_after_admission(peer, seconds(101), now, true));
}

#[test]
fn the_five_second_boundary_is_exclusive_and_can_precede_the_epoch() {
    let now = seconds(104);
    let mut replay = ResponderReplay::volatile(now);
    let peer = peer(1, 11);
    assert!(replay.commit_after_admission(peer, now, now, true));
    assert!(!replay.precheck(&peer, seconds(99), now));
    assert!(replay.commit_after_admission(peer, seconds(99) + NANOSECOND, now, true));

    let mut early = ResponderReplay::volatile(Duration::ZERO);
    assert!(early.commit_after_admission(peer, seconds(4), seconds(4), true));
    assert!(early.commit_after_admission(peer, Duration::ZERO, seconds(4), true));
}

#[test]
fn stage_d_rejection_does_not_commit_and_competing_prechecks_recheck() {
    let now = seconds(100);
    let mut replay = ResponderReplay::persistent(now, AdmissionConfig::DESKTOP, None);
    let peer = peer(1, 11);
    assert!(replay.precheck(&peer, now, now));
    assert!(!replay.commit_after_admission(peer, now, now, false));
    assert_eq!(replay.snapshot(now, Duration::ZERO), None);

    assert!(replay.precheck(&peer, now, now));
    assert!(replay.precheck(&peer, now, now));
    assert!(replay.commit_after_admission(peer, now, now, true));
    assert!(!replay.commit_after_admission(peer, now, now, true));
    assert_eq!(
        replay.snapshot(now, Duration::ZERO),
        Some(ResponderSnapshot {
            high_water: now,
            now,
        }),
    );
}

#[test]
fn renewing_a_certificate_cannot_reset_history_for_the_same_noise_key() {
    let now = seconds(104);
    let mut replay = ResponderReplay::volatile(now);
    let prior = peer(1, 11);
    for value in 100..=104 {
        assert!(replay.commit_after_admission(prior, seconds(value), now, true));
    }

    // A renewal or signing-key-only change still looks up the same replay key.
    let renewed = peer(1, 11);
    assert!(!replay.commit_after_admission(renewed, seconds(100), now, true));
    assert!(!replay.commit_after_admission(renewed, seconds(102), now, true));
    assert!(replay.commit_after_admission(peer(1, 12), seconds(100), now, true));
    assert!(replay.commit_after_admission(peer(2, 11), seconds(100), now, true));
}

#[test]
fn persisted_reboot_floor_is_inclusive_and_snapshots_keep_the_global_high_water() {
    let persisted = ResponderSnapshot {
        high_water: seconds(10_003),
        now: seconds(10_000),
    };
    let boot = seconds(10_001);
    for (persistence, interval) in [
        (AdmissionConfig::DESKTOP, seconds(60)),
        (AdmissionConfig::OPENWRT, seconds(300)),
    ] {
        let mut replay = ResponderReplay::persistent(boot, persistence, Some(persisted));
        let peer = peer(1, 11);
        let floor = persisted.now - interval;
        assert!(!replay.precheck(&peer, floor - NANOSECOND, boot));
        assert!(replay.commit_after_admission(peer, floor, boot, true));
        assert!(!replay.commit_after_admission(peer, floor, boot, true));
        assert_eq!(
            replay.snapshot(boot, Duration::ZERO),
            Some(ResponderSnapshot {
                high_water: persisted.high_water,
                now: boot,
            }),
        );
        assert_eq!(replay.snapshot(boot, interval - NANOSECOND), None);
        assert!(replay.snapshot(boot, interval).is_some());
    }
}

#[test]
fn volatile_reboot_uses_the_inclusive_absolute_window_and_a_fixed_boot_floor() {
    let boot = seconds(10_000);
    let window = seconds(3600);
    let mut replay = ResponderReplay::volatile(boot);
    let peer = peer(1, 11);
    assert!(replay.precheck(&peer, boot - window, boot));
    assert!(replay.precheck(&peer, boot + window, boot));
    assert!(!replay.precheck(&peer, boot - window - NANOSECOND, boot));
    assert!(!replay.precheck(&peer, boot + window + NANOSECOND, boot));
    assert!(!replay.precheck(&peer, boot - window - NANOSECOND, boot - NANOSECOND));
    assert!(replay.commit_after_admission(peer, boot - window, boot, true));
    assert!(!replay.commit_after_admission(peer, boot - window, boot, true));
    assert_eq!(replay.snapshot(boot, seconds(3600)), None);
}

#[test]
fn initiator_timestamps_advance_through_rollback_and_restore_above_the_saved_value() {
    let mut timestamps = InitiatorTimestamps::new(None).unwrap();
    let now = seconds(1_000);
    assert_eq!(timestamps.snapshot(now, Duration::ZERO, false), None);
    assert_eq!(timestamps.next(now), Some(now));
    assert_eq!(timestamps.next(now - seconds(1)), Some(now + NANOSECOND));
    let saved = timestamps.snapshot(now, seconds(1), false).unwrap();
    assert_eq!(saved, now + seconds(120));
    assert_eq!(timestamps.snapshot(now, seconds(60), false), None);
    assert_eq!(timestamps.snapshot(now, seconds(61), false), Some(saved));
    assert_eq!(timestamps.snapshot(now, seconds(61), true), Some(saved));

    let mut restored = InitiatorTimestamps::new(Some(saved)).unwrap();
    assert_eq!(restored.next(now), Some(saved + seconds(1)));
    assert_eq!(restored.next(now), Some(saved + seconds(1) + NANOSECOND));
    let later = now + seconds(240);
    assert_eq!(
        restored.snapshot(later, seconds(1), false),
        Some(saved + seconds(121) + NANOSECOND),
    );
}

#[test]
fn initiator_timestamp_exhaustion_does_not_wrap_or_repeat() {
    assert!(InitiatorTimestamps::new(Some(Duration::MAX)).is_none());
    let mut timestamps = InitiatorTimestamps::new(None).unwrap();
    assert_eq!(timestamps.next(Duration::MAX), Some(Duration::MAX));
    assert_eq!(timestamps.next(Duration::MAX), None);
}

#[test]
fn v22_fast_initiator_at_the_reboot_cutoff_can_be_accepted_once_in_each_epoch() {
    let saved_at = seconds(10_000);
    let member = peer(1, 11);
    for (mode, interval) in [
        (AdmissionConfig::DESKTOP, seconds(60)),
        (AdmissionConfig::OPENWRT, seconds(300)),
    ] {
        let timestamp = saved_at - interval;
        let received_at = timestamp - seconds(3600);
        let mut before = ResponderReplay::persistent(received_at, mode, None);
        assert!(before.commit_after_admission(member, timestamp, received_at, true));
        let checkpoint = before.snapshot(saved_at, saved_at - received_at).unwrap();
        let mut after = ResponderReplay::persistent(saved_at, mode, Some(checkpoint));
        assert!(after.commit_after_admission(member, timestamp, saved_at, true));
        assert!(!after.commit_after_admission(member, timestamp, saved_at, true));
    }
}

#[test]
fn v22_replay_matches_two_independent_reference_models() {
    let now = Duration::from_millis(104_000);
    let mut replay = ResponderReplay::volatile(now);
    let member = peer(1, 11);
    for row in include_str!("vectors/v22-replay.txt")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        let fields: Vec<_> = row.split_whitespace().collect();
        let timestamp = Duration::from_millis(fields[0].parse().unwrap());
        assert_eq!(
            fields[1], fields[2],
            "independent references disagree at {row}"
        );
        assert_eq!(
            replay.commit_after_admission(member, timestamp, now, true),
            fields[1] == "1",
            "{row}"
        );
    }
}
