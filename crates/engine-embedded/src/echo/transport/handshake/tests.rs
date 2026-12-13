use std::io;

use engine_outbound::BoxStream;

use super::*;

fn flow() -> Flow {
    Flow {
        app: "192.0.2.10:51000".parse().unwrap(),
        destination: "192.0.2.20:55002".parse().unwrap(),
    }
}

fn stream() -> io::Result<BoxStream> {
    Ok(Box::new(tokio::io::duplex(8).0))
}

#[test]
fn a_retransmitted_syn_joins_the_attempt_and_a_new_one_replaces_it() {
    let table = Deferred::default();
    let Begin::Dial(first) = table.begin(flow(), 7) else {
        panic!("a new flow dials");
    };
    assert_eq!(table.begin(flow(), 7), Begin::Duplicate);
    let Begin::Dial(second) = table.begin(flow(), 8) else {
        panic!("a new initial sequence number starts over");
    };
    // The abandoned attempt's result is dropped; the new one counts.
    assert!(!table.finish(flow(), first, stream()));
    assert_eq!(table.begin(flow(), 8), Begin::Duplicate);
    assert!(table.finish(flow(), second, stream()));
    assert_eq!(table.begin(flow(), 8), Begin::Established);
}

#[tokio::test]
async fn a_failed_attempt_leaves_nothing_behind() {
    let table = Deferred::default();
    let Begin::Dial(ticket) = table.begin(flow(), 7) else {
        panic!("a new flow dials");
    };
    let refused = io::Error::from(io::ErrorKind::ConnectionRefused);
    assert!(table.finish(flow(), ticket, Err(refused)));
    assert!(matches!(table.begin(flow(), 7), Begin::Dial(_)));
}

#[tokio::test]
async fn a_claimed_stream_is_taken_once_and_the_entry_ends_with_the_flow() {
    let table = Arc::new(Deferred::default());
    let Begin::Dial(ticket) = table.begin(flow(), 7) else {
        panic!("a new flow dials");
    };
    assert!(table.claim(flow()).is_none(), "nothing is ready yet");
    assert!(table.finish(flow(), ticket, stream()));
    let (_stream, claim) = table.claim(flow()).unwrap();
    assert!(table.claim(flow()).is_none());
    // While the flow lives, a late SYN never starts a second dial, and the
    // expiry of an unclaimed handshake does not touch the claimed flow.
    assert_eq!(table.begin(flow(), 7), Begin::Established);
    table.expire(flow(), ticket);
    assert_eq!(table.begin(flow(), 9), Begin::Established);
    drop(claim);
    assert!(matches!(table.begin(flow(), 9), Begin::Dial(_)));
}

#[tokio::test]
async fn an_unclaimed_handshake_expires() {
    let table = Arc::new(Deferred::default());
    let Begin::Dial(ticket) = table.begin(flow(), 7) else {
        panic!("a new flow dials");
    };
    assert!(table.finish(flow(), ticket, stream()));
    table.expire(flow(), ticket);
    assert!(table.claim(flow()).is_none());
    assert!(matches!(table.begin(flow(), 7), Begin::Dial(_)));
}

#[test]
fn refusal_resets_unreachable_routes_report_and_everything_else_is_silent() {
    for (kind, answer) in [
        (io::ErrorKind::ConnectionRefused, Answer::Reset),
        (io::ErrorKind::InvalidInput, Answer::Unreachable),
        (io::ErrorKind::NotFound, Answer::Unreachable),
        (io::ErrorKind::HostUnreachable, Answer::Unreachable),
        (io::ErrorKind::TimedOut, Answer::Silent),
        (io::ErrorKind::ConnectionReset, Answer::Silent),
        (io::ErrorKind::NotConnected, Answer::Silent),
        (io::ErrorKind::Other, Answer::Silent),
    ] {
        assert_eq!(answer_for(&io::Error::from(kind)), answer, "{kind:?}");
    }
}
