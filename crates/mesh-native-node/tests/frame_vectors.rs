//! The forwarding frame against its reference cases (V11).

use mesh_native_node::Frame;

const CASES: &str = include_str!("vectors/frame.tsv");

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn reading(frame: &Frame<'_>) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}",
        frame.ttl,
        frame.route_pos,
        frame.route_len(),
        frame.src_node,
        frame.dst_node,
        frame.target()
    )
}

#[test]
fn v11_frames_read_as_the_reference_says() {
    let mut checked = 0;
    for line in CASES.lines().filter(|line| !line.starts_with('#')) {
        let [name, hex, expected]: [&str; 3] = line
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .expect("a frame case has three fields");
        let bytes = bytes(hex);
        let actual = Frame::parse(&bytes).map_or("drop".to_owned(), |frame| reading(&frame));
        assert_eq!(actual, expected, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 25);
}
