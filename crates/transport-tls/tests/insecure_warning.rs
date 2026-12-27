//! The warning for `insecure` without a pin reaches the program's writer.
//! One test in its own process: `tracing` caches per call site whether
//! anyone listens, so tests without a subscriber must not share it.

use std::io;
use std::sync::{Arc, Mutex};

use transport_tls::{warning_subscriber, TlsConnector, TlsSettings};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn insecure_without_a_pin_prints_one_warning_line() {
    let captured = Captured::default();
    tracing::subscriber::with_default(warning_subscriber(captured.clone()), || {
        // Other crates' events and lower levels stay off.
        tracing::error!(target: "netstack_smoltcp::tcp", "payload");
        tracing::info!(target: "transport_tls", "detail");
        let insecure = TlsSettings {
            server_name: "warn.test".to_owned(),
            insecure: true,
            ..TlsSettings::default()
        };
        TlsConnector::new(&insecure).unwrap();
        TlsConnector::new(&insecure).unwrap();
    });

    assert_eq!(
        String::from_utf8(captured.0.lock().unwrap().clone()).unwrap(),
        "warning: tls certificates are not verified: insecure is set without a certificate pin \
         server_name=\"warn.test\"\n"
    );
}
