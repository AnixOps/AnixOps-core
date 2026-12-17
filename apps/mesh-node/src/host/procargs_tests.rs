use super::parse_procargs2;

fn buffer(count: i32, rest: &[u8]) -> Vec<u8> {
    let mut out = count.to_ne_bytes().to_vec();
    out.extend_from_slice(rest);
    out
}

#[test]
fn arguments_and_environment_are_split_exactly() {
    let bytes = buffer(
        3,
        b"/usr/local/bin/demo\0\0\0\0demo\0-c\0/etc/a b.toml\0HOME=/var/root\0A=1=2\0\0junk\0",
    );
    let (argv, environ) = parse_procargs2(&bytes).unwrap();
    assert_eq!(argv, ["demo", "-c", "/etc/a b.toml"]);
    assert_eq!(
        environ,
        [
            ("HOME".to_string(), "/var/root".to_string()),
            ("A".to_string(), "1=2".to_string()),
        ]
    );
}

#[test]
fn a_short_buffer_is_not_guessed() {
    assert_eq!(parse_procargs2(&buffer(3, b"/bin/x\0\0x\0")), None);
    assert_eq!(parse_procargs2(b"\x01\x00"), None);
    assert_eq!(parse_procargs2(&buffer(-1, b"/bin/x\0\0x\0")), None);
}
