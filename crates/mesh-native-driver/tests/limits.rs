use mesh_native_core::admission::AdmissionConfig;
use mesh_native_driver::limits::PendingPackets;

#[test]
fn per_peer_packet_queue_evicts_only_the_oldest_at_each_platform_limit() {
    for (config, capacity) in [
        (AdmissionConfig::DESKTOP, 16),
        (AdmissionConfig::OPENWRT, 16),
        (AdmissionConfig::ANDROID, 8),
        (AdmissionConfig::IOS, 4),
    ] {
        let mut pending = PendingPackets::new(config);
        for packet in 0..capacity {
            assert_eq!(pending.push(packet), None);
        }
        assert_eq!(pending.push(capacity), Some(0));
        for packet in 1..=capacity {
            assert_eq!(pending.pop(), Some(packet));
        }
        assert_eq!(pending.pop(), None);
    }
}
