use super::*;

const A: u32 = 1;
const B: u32 = 2;
const W1: u32 = 3;
const W2: u32 = 4;

fn flow(v6: bool, proto: Proto) -> Flow {
    let (src, dst): (IpAddr, IpAddr) = if v6 {
        (
            "2001:db8::10".parse().unwrap(),
            "2001:db8:1::20".parse().unwrap(),
        )
    } else {
        (
            "198.51.100.10".parse().unwrap(),
            "203.0.113.20".parse().unwrap(),
        )
    };
    let (src_port, dst_port) = match proto {
        Proto::Echo => (0x1234, 0),
        _ => (40000, 443),
    };
    Flow {
        src,
        dst,
        proto,
        src_port,
        dst_port,
    }
}

fn v4_packet(len: usize, protocol: u8) -> Vec<u8> {
    let mut ip = vec![0u8; len];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = protocol;
    ip[12..16].copy_from_slice(&[198, 51, 100, 10]);
    ip[16..20].copy_from_slice(&[203, 0, 113, 20]);
    ip
}

fn v6_packet(len: usize, next: u8) -> Vec<u8> {
    let mut ip = vec![0u8; len];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&((len - 40) as u16).to_be_bytes());
    ip[6] = next;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&"2001:db8::10".parse::<Ipv6Addr>().unwrap().octets());
    ip[24..40].copy_from_slice(&"2001:db8:1::20".parse::<Ipv6Addr>().unwrap().octets());
    ip
}

#[test]
fn size_limits_match_the_specified_numbers() {
    assert_eq!(max_forward_ip(0), 1316);
    assert_eq!(max_forward_ip(2), 1308);
    assert_eq!(max_forward_ip(6), 1292);
    assert_eq!(MAX_RETURN_IP, 1360);
    assert_eq!(forward_mtu(1), 1312);
    assert_eq!(RETURN_MTU, 1360);
    assert_eq!(max_mss(0, false), 1276);
    assert_eq!(max_mss(0, true), 1256);
    assert_eq!(max_mss(3, false), 1264);
    assert_eq!(max_mss(3, true), 1244);
    // Exactly the limit fits, one byte more does not.
    assert!(forward_fits(1316, 0) && !forward_fits(1317, 0));
    assert!(forward_fits(1308, 2) && !forward_fits(1309, 2));
    assert!(return_fits(1360) && !return_fits(1361));
}

#[test]
fn the_first_segment_totals_ip_length_plus_108_plus_4n() {
    for remaining in [0usize, 1, 6] {
        let ip = vec![0u8; max_forward_ip(remaining)];
        let plain = Plain {
            kind: PLAIN_DATA,
            origin: A,
            waypoint: W1,
            destination: B,
            registration: 7,
        };
        // The A–W layer adds the 28-byte tail; the outer layer adds its own.
        let mut sealed = plain.encode(&ip);
        sealed.extend_from_slice(&[0; 28]);
        let ids: Vec<u32> = (10..10 + remaining as u32).collect();
        let mut payload = encode_forward(A, B, &ids, &sealed);
        payload.extend_from_slice(&[0; 28]);
        assert_eq!(HEADER_LEN + payload.len(), ip.len() + 108 + 4 * remaining);
        assert_eq!(HEADER_LEN + payload.len(), MAX_OUTER);
    }
    let ip = vec![0u8; MAX_RETURN_IP];
    let payload = encode_return(A, B, 7, &ip);
    assert_eq!(HEADER_LEN + payload.len() + 28, MAX_OUTER);
}

#[test]
fn a_forward_round_trips_with_its_waypoint_list() {
    let sealed = vec![9u8; PLAIN_LEN + 20 + 28];
    let payload = encode_forward(A, B, &[W1, W2], &sealed);
    assert_eq!(
        decode_forward(&payload),
        Some(Forward {
            origin: A,
            destination: B,
            remaining: vec![W1, W2],
            sealed: &sealed,
        })
    );
    assert_eq!(&payload[..4], &[1, KIND_DATA, 2, 0]);
}

#[test]
fn malformed_forwards_are_refused() {
    let sealed = vec![9u8; PLAIN_LEN + 20 + 28];
    let good = encode_forward(A, B, &[W1, W2], &sealed);
    assert!(decode_forward(&good).is_some());
    let with = |at: usize, value: u8| {
        let mut bad = good.clone();
        bad[at] = value;
        decode_forward(&bad).is_some()
    };
    assert!(!with(0, 2), "version");
    assert!(!with(1, 1), "kind");
    assert!(!with(3, 1), "offset 3");
    assert!(!with(2, 7), "more than six");
    // A repeat, the source and the destination in the list.
    assert!(decode_forward(&encode_forward(A, B, &[W1, W1], &sealed)).is_none());
    assert!(decode_forward(&encode_forward(A, B, &[A], &sealed)).is_none());
    assert!(decode_forward(&encode_forward(A, B, &[B], &sealed)).is_none());
    // Not even room for the plain header and the tail.
    assert!(decode_forward(&encode_forward(A, B, &[], &sealed[..PLAIN_LEN + 27])).is_none());
    assert!(decode_forward(&good[..10]).is_none());
}

#[test]
fn the_plain_header_round_trips_and_refuses_other_kinds() {
    let ip = v4_packet(40, 6);
    let plain = Plain {
        kind: PLAIN_DATA,
        origin: A,
        waypoint: W1,
        destination: B,
        registration: 0x0102_0304_0506_0708,
    };
    let bytes = plain.encode(&ip);
    assert_eq!(bytes.len(), PLAIN_LEN + 40);
    assert_eq!(&bytes[..4], &5u32.to_le_bytes());
    assert_eq!(Plain::decode(&bytes), Some((plain, &ip[..])));
    let sample = Plain {
        kind: PLAIN_SAMPLE,
        ..plain
    };
    assert_eq!(
        Plain::decode(&sample.encode(&ip)).unwrap().0.kind,
        PLAIN_SAMPLE
    );
    for kind in [0u32, 1, 6, 7, 8, 10] {
        assert!(Plain::decode(&Plain { kind, ..plain }.encode(&ip)).is_none());
    }
    // A header without a packet behind it.
    assert!(Plain::decode(&bytes[..PLAIN_LEN]).is_none());
}

#[test]
fn a_return_round_trips_and_needs_a_registration_and_a_packet() {
    let ip = v6_packet(60, 6);
    let payload = encode_return(A, B, 99, &ip);
    assert_eq!(&payload[..4], &[1, KIND_RETURN, 0, 0]);
    assert_eq!(
        decode_return(&payload),
        Some(Returned {
            origin: A,
            destination: B,
            registration: 99,
            ip: &ip,
        })
    );
    assert!(decode_return(&encode_return(A, B, 0, &ip)).is_none());
    assert!(decode_return(&encode_return(A, B, 99, &[])).is_none());
    for (at, value) in [(0usize, 2u8), (1, 6), (2, 1), (3, 1)] {
        let mut bad = payload.clone();
        bad[at] = value;
        assert!(decode_return(&bad).is_none(), "byte {at}");
    }
}

#[test]
fn path_errors_carry_a_flow_only_for_capacity() {
    for (code, wire) in [(ErrorCode::Denied, 1u8), (ErrorCode::Unavailable, 2)] {
        let payload = encode_error(A, B, 5, code, None).unwrap();
        assert_eq!(payload[3], wire);
        assert_eq!(payload.len(), PREFIX_LEN + 8);
        let decoded = decode_error(&payload).unwrap();
        assert_eq!(
            (decoded.code, decoded.flow, decoded.registration),
            (code, None, 5)
        );
        assert_eq!((decoded.origin, decoded.destination), (A, B));
        // A trailing byte makes it invalid.
        let mut long = payload.clone();
        long.push(0);
        assert!(decode_error(&long).is_none());
        assert!(encode_error(A, B, 5, code, Some(&flow(false, Proto::Tcp))).is_none());
    }
    for v6 in [false, true] {
        for proto in [Proto::Tcp, Proto::Udp, Proto::Echo] {
            let original = flow(v6, proto);
            let payload = encode_error(A, B, 5, ErrorCode::Capacity, Some(&original)).unwrap();
            let width = if v6 { 16 } else { 4 };
            assert_eq!(payload.len(), PREFIX_LEN + 8 + 2 + 2 * width + 4);
            let decoded = decode_error(&payload).unwrap();
            assert_eq!(decoded.code, ErrorCode::Capacity);
            assert_eq!(decoded.flow, Some(original));
        }
    }
    assert!(encode_error(A, B, 5, ErrorCode::Capacity, None).is_none());
}

#[test]
fn malformed_path_errors_are_refused() {
    let tcp = flow(false, Proto::Tcp);
    let good = encode_error(A, B, 5, ErrorCode::Capacity, Some(&tcp)).unwrap();
    assert!(decode_error(&good).is_some());
    // Unknown code, zero registration, count not 0, a short or long flow.
    let mut bad = good.clone();
    bad[3] = 4;
    assert!(decode_error(&bad).is_none());
    let mut bad = good.clone();
    bad[PREFIX_LEN..PREFIX_LEN + 8].fill(0);
    assert!(decode_error(&bad).is_none());
    let mut bad = good.clone();
    bad[2] = 1;
    assert!(decode_error(&bad).is_none());
    assert!(decode_error(&good[..good.len() - 1]).is_none());
    let mut long = good.clone();
    long.push(0);
    assert!(decode_error(&long).is_none());
    // A capacity error without a flow.
    let mut bare = encode_error(A, B, 5, ErrorCode::Unavailable, None).unwrap();
    bare[3] = 3;
    assert!(decode_error(&bare).is_none());
    // Family byte, a protocol that does not fit the family, an Echo with a port.
    let at = PREFIX_LEN + 8;
    let mut bad = good.clone();
    bad[at] = 5;
    assert!(decode_error(&bad).is_none());
    let mut bad = good.clone();
    bad[at + 1] = 58;
    assert!(decode_error(&bad).is_none());
    let echo = encode_error(
        A,
        B,
        5,
        ErrorCode::Capacity,
        Some(&flow(false, Proto::Echo)),
    )
    .unwrap();
    let mut bad = echo.clone();
    let end = bad.len();
    bad[end - 2] = 1;
    assert!(decode_error(&bad).is_none());
    let mut bad = echo;
    bad[at + 1] = 58;
    assert!(decode_error(&bad).is_none());
}

fn checksum_is_valid_v4(bytes: &[u8]) -> bool {
    fold(sum(bytes, 0)) == 0xffff
}

#[test]
fn an_oversize_ipv4_packet_gets_fragmentation_needed_even_without_df() {
    let original = v4_packet(1400, 17);
    assert_eq!(original[6] & 0x40, 0, "DF is not set");
    let source: IpAddr = "10.150.0.2".parse().unwrap();
    let error = too_big(&original, source, 1312).unwrap();
    assert_eq!(error.len(), 576);
    assert_eq!(usize::from(u16::from_be_bytes([error[2], error[3]])), 576);
    assert_eq!(&error[12..16], &[10, 150, 0, 2]);
    assert_eq!(&error[16..20], &original[12..16], "to the sender");
    assert_eq!((error[9], error[20], error[21]), (1, 3, 4));
    assert_eq!(u16::from_be_bytes([error[26], error[27]]), 1312);
    assert!(checksum_is_valid_v4(&error[..20]));
    assert!(checksum_is_valid_v4(&error[20..]));
    assert_eq!(&error[28..], &original[..548]);
    // A short original is quoted whole.
    let short = v4_packet(30, 17);
    let error = too_big(&short, source, 1316).unwrap();
    assert_eq!(error.len(), 28 + 30);
    assert_eq!(&error[28..], &short[..]);
    assert!(checksum_is_valid_v4(&error[20..]));
}

#[test]
fn an_oversize_ipv6_packet_gets_packet_too_big() {
    let original = v6_packet(1500, 17);
    let source: IpAddr = "fd00:db8::2".parse().unwrap();
    let error = too_big(&original, source, 1360).unwrap();
    assert_eq!(error.len(), 1280);
    assert_eq!(&error[..4], &[0x60, 0, 0, 0]);
    assert_eq!(
        usize::from(u16::from_be_bytes([error[4], error[5]])),
        1280 - 40
    );
    assert_eq!((error[6], error[40], error[41]), (58, 2, 0));
    assert_eq!(
        &error[8..24],
        &"fd00:db8::2".parse::<Ipv6Addr>().unwrap().octets()
    );
    assert_eq!(&error[24..40], &original[8..24], "to the sender");
    assert_eq!(u32::from_be_bytes(error[44..48].try_into().unwrap()), 1360);
    assert_eq!(&error[48..], &original[..1232]);
    let mut total = sum(&error[8..40], 0);
    total += 1240 + 58;
    assert_eq!(fold(sum(&error[40..], total)), 0xffff);
}

#[test]
fn nothing_is_reported_for_unsuitable_originals() {
    let v4: IpAddr = "10.150.0.2".parse().unwrap();
    let v6: IpAddr = "fd00:db8::2".parse().unwrap();
    // The family of the error source must be the original's.
    assert!(too_big(&v4_packet(1400, 17), v6, 1312).is_none());
    assert!(too_big(&v6_packet(1500, 17), v4, 1312).is_none());
    assert!(too_big(&[], v4, 1312).is_none());
    // An ICMP error is never answered with an error.
    let mut icmp = v4_packet(1400, 1);
    icmp[20] = 3;
    assert!(too_big(&icmp, v4, 1312).is_none());
    let mut echo = v4_packet(1400, 1);
    echo[20] = 8;
    assert!(
        too_big(&echo, v4, 1312).is_some(),
        "an Echo Request is reported"
    );
    let mut icmp6 = v6_packet(1500, 58);
    icmp6[40] = 2;
    assert!(too_big(&icmp6, v6, 1360).is_none());
    // A multicast or broadcast destination, an unspecified or multicast source.
    let mut broadcast = v4_packet(1400, 17);
    broadcast[16..20].copy_from_slice(&[255, 255, 255, 255]);
    assert!(too_big(&broadcast, v4, 1312).is_none());
    let mut multicast = v4_packet(1400, 17);
    multicast[16..20].copy_from_slice(&[224, 0, 0, 5]);
    assert!(too_big(&multicast, v4, 1312).is_none());
    let mut unspecified = v4_packet(1400, 17);
    unspecified[12..16].fill(0);
    assert!(too_big(&unspecified, v4, 1312).is_none());
    let mut multicast6 = v6_packet(1500, 17);
    multicast6[24] = 0xff;
    assert!(too_big(&multicast6, v6, 1360).is_none());
    let mut unspecified6 = v6_packet(1500, 17);
    unspecified6[8..24].fill(0);
    assert!(too_big(&unspecified6, v6, 1360).is_none());
    // Not the first fragment, a header that is not there.
    let mut later = v4_packet(1400, 17);
    later[6..8].copy_from_slice(&[0, 100]);
    assert!(too_big(&later, v4, 1312).is_none());
    let mut bad_header = v4_packet(1400, 17);
    bad_header[0] = 0x44;
    assert!(too_big(&bad_header, v4, 1312).is_none());
    assert!(too_big(&v4_packet(1400, 17)[..19], v4, 1312).is_none());
}
