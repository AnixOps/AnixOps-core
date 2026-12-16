use super::*;
use crate::waypoint::EchoStatus;

const A: u32 = 1;
const B: u32 = 2;
const W1: u32 = 3;
const W2: u32 = 4;

fn request(v6: bool) -> EchoRequest {
    let (source, destination): (IpAddr, IpAddr) = if v6 {
        (
            "2001:db8::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
        )
    } else {
        (
            "198.51.100.1".parse().unwrap(),
            "198.51.100.2".parse().unwrap(),
        )
    };
    EchoRequest {
        source,
        destination,
        ident: 0x1234,
        seq: 7,
        payload: [1, 2, 3, 4, 5, 6, 7, 8],
    }
}

#[test]
fn a_probe_round_trips_and_has_the_length_of_a_plain_probe() {
    let payload = encode_probe(A, B, &[W1, W2], 0x0102_0304_0506_0708);
    assert_eq!(payload.len(), 12 + 4 * 2 + 8);
    assert_eq!(payload[1], KIND_PROBE);
    assert_eq!(
        decode_probe(&payload),
        Some(Probe {
            origin: A,
            destination: B,
            remaining: vec![W1, W2],
            token: 0x0102_0304_0506_0708,
        })
    );
    // 列表为空时也是合法的：本节点就是最后一个途经点。
    assert!(decode_probe(&encode_probe(A, B, &[], 1)).is_some());
}

#[test]
fn malformed_probes_are_refused() {
    let good = encode_probe(A, B, &[W1], 5);
    for (what, bytes) in [
        ("尾部多一字节", [good.clone(), vec![0]].concat()),
        ("缺 token", good[..good.len() - 1].to_vec()),
        ("其他版本", [vec![2], good[1..].to_vec()].concat()),
        ("其他种类", [vec![1, 3], good[2..].to_vec()].concat()),
        ("偏移 3 非零", {
            let mut bytes = good.clone();
            bytes[3] = 1;
            bytes
        }),
        ("列表含 A", encode_probe(A, B, &[A], 5)),
        ("列表含 B", encode_probe(A, B, &[B], 5)),
        ("列表重复", encode_probe(A, B, &[W1, W1], 5)),
        ("计数超过上限", {
            let mut bytes = encode_probe(A, B, &[], 5);
            bytes[2] = 7;
            bytes.extend_from_slice(&[0; 28]);
            bytes
        }),
    ] {
        assert!(decode_probe(&bytes).is_none(), "{what}");
    }
}

#[test]
fn the_echo_carries_the_bidirectional_flag_and_the_status_in_the_low_bits() {
    for status in [
        EchoStatus::Forwarded,
        EchoStatus::Pending,
        EchoStatus::NotEncapsulable,
        EchoStatus::Unreachable,
    ] {
        let echo = Echo {
            origin: A,
            destination: B,
            waypoint: W1,
            token: 9,
            status,
        };
        let payload = encode_echo(&echo);
        assert_eq!(payload.len(), ECHO_LEN);
        assert_eq!(payload[3], ECHO_FLAG | status.as_u8());
        assert_eq!(decode_echo(&payload), Some(echo));
    }
}

#[test]
fn a_plain_echo_is_not_a_bidirectional_echo_and_reserved_statuses_read_as_two() {
    let echo = Echo {
        origin: A,
        destination: B,
        waypoint: W1,
        token: 9,
        status: EchoStatus::Forwarded,
    };
    assert!(decode_echo(&waypoint::encode_echo(&echo)).is_none());
    let mut payload = encode_echo(&echo);
    payload[3] = ECHO_FLAG | 0x2a;
    assert_eq!(
        decode_echo(&payload).map(|echo| echo.status),
        Some(EchoStatus::NotEncapsulable)
    );
    assert!(decode_echo(&payload[..payload.len() - 1]).is_none());
}

#[test]
fn sample_sizes_count_the_probe_destination_prefix() {
    // 1316 − 4n 之内再扣 4（IPv4）或 16（IPv6）字节。
    assert_eq!(max_sample_echo(0, false), Some(1312));
    assert_eq!(max_sample_echo(0, true), Some(1300));
    assert_eq!(max_sample_echo(6, false), Some(1316 - 24 - 4));
    assert_eq!(max_sample_echo(7, false), None);
    // 取样的 Echo 请求本身远小于上限。
    assert!(build_echo_request(&request(true)).unwrap().len() <= 1300);
}

#[test]
fn the_sample_body_is_the_probe_destination_then_the_echo() {
    for v6 in [false, true] {
        let echo = build_echo_request(&request(v6)).unwrap();
        let destination = if v6 {
            IpAddr::from([0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9])
        } else {
            IpAddr::from([192, 0, 2, 9])
        };
        let body = encode_sample_body(destination, &echo);
        assert_eq!(body.len(), sample_prefix_len(v6) + echo.len());
        assert_eq!(
            decode_sample_body(&body, v6),
            Some((destination, &echo[..]))
        );
        assert!(decode_sample_body(&body[..sample_prefix_len(v6)], v6).is_none());
    }
    assert!(decode_sample_body(&[], false).is_none());
}

#[test]
fn echo_requests_round_trip_and_checksums_are_valid() {
    for v6 in [false, true] {
        let wanted = request(v6);
        let bytes = build_echo_request(&wanted).unwrap();
        assert_eq!(parse_echo_request(&bytes), Some(wanted));
        let reply = build_echo_reply(&wanted).unwrap();
        // 回复不是请求：严格解析只接受请求。
        assert!(parse_echo_request(&reply).is_none());
    }
    let mixed = EchoRequest {
        destination: request(true).destination,
        ..request(false)
    };
    assert!(build_echo_request(&mixed).is_none());
}

#[test]
fn a_known_ipv4_echo_request_matches_the_expected_bytes() {
    let bytes = build_echo_request(&request(false)).unwrap();
    assert_eq!(
        bytes[..20],
        [0x45, 0, 0, 36, 0, 0, 0, 0, 64, 1, 0xe6, 0x6e, 198, 51, 100, 1, 198, 51, 100, 2]
    );
    // 类型 8、代码 0，标识符与序号为大端，载荷原样。
    assert_eq!(bytes[20..22], [8, 0]);
    assert_eq!(bytes[24..28], [0x12, 0x34, 0, 7]);
    assert_eq!(bytes[28..], [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn strict_parsing_refuses_every_deviation() {
    let v4 = build_echo_request(&request(false)).unwrap();
    let v6 = build_echo_request(&request(true)).unwrap();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    for (name, base) in [("v4", &v4), ("v6", &v6)] {
        let at = if name == "v4" { 20 } else { 40 };
        let flip = |index: usize| {
            let mut bytes = base.clone();
            bytes[index] ^= 0xff;
            bytes
        };
        cases.push(("ICMP 类型", flip(at)));
        cases.push(("ICMP 代码", flip(at + 1)));
        cases.push(("ICMP 校验和", flip(at + 2)));
        cases.push(("载荷", flip(at + 8)));
        cases.push(("多一字节载荷", [base.clone(), vec![0]].concat()));
        cases.push(("少一字节载荷", base[..base.len() - 1].to_vec()));
    }
    cases.push(("IPv4 选项", {
        let mut bytes = v4.clone();
        bytes[0] = 0x46;
        bytes
    }));
    cases.push(("IPv4 分片", {
        let mut bytes = v4.clone();
        bytes[6] = 0x20;
        bytes
    }));
    cases.push(("IPv4 首部校验和", {
        let mut bytes = v4.clone();
        bytes[10] ^= 1;
        bytes
    }));
    cases.push(("IPv4 非 ICMP", {
        let mut bytes = v4.clone();
        bytes[9] = 17;
        bytes
    }));
    cases.push(("IPv6 扩展首部", {
        let mut bytes = v6.clone();
        bytes[6] = 0;
        bytes
    }));
    cases.push(("空包", Vec::new()));
    for (what, bytes) in cases {
        assert!(parse_echo_request(&bytes).is_none(), "{what}");
    }
}
