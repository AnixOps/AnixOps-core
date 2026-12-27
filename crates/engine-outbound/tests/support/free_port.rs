//! Test ports for the code under test to bind, shared by the tests of several
//! crates. Test code only, included by path:
//!
//! ```text
//! #[path = "../../engine-outbound/tests/support/free_port.rs"]
//! mod free_port;
//! ```
//!
//! Include it once per test binary (in a library's unit tests: at the crate
//! root), so that the binary has one counter.

use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};

/// A port nothing holds on `127.0.0.1`, for both TCP and UDP: for the code
/// under test to bind, or for a test that needs nothing to listen on it.
///
/// The port is handed out before it is used, so nothing may be able to take it
/// in between. Asking the OS for port 0 and dropping the socket does not give
/// that: the OS hands out ports from its dynamic range, and the other tests in
/// this binary run concurrently and draw from the same range with every
/// outbound connection and `port: 0` bind, so one of them can land on the port
/// just released (Windows: `os error 10048`). So candidates come from
/// 20000..=32767, below every platform's default dynamic range (Linux
/// 32768-60999, Windows and macOS 49152-65535), where no ephemeral bind or
/// connect lands with default settings. On Linux the first call reads
/// `/proc/sys/net/ipv4/ip_local_port_range` and panics if a runner has widened
/// it to overlap that range (unreadable: no check; other OSes: none). A
/// process-wide counter walks that range, so no two calls in this process get
/// the same port, and its start is offset by the process id so parallel CI jobs
/// on one host mostly differ. Each candidate must bind on both TCP and UDP; one
/// that fails (in use, or in a Windows excluded range, 10013) just moves on to
/// the next.
pub(crate) fn free_port() -> u16 {
    const FIRST: u16 = 20000;
    const LAST: u16 = 32767;
    const SPAN: u16 = LAST - FIRST + 1;
    // The scheme assumes 20000..=32767 is outside the OS dynamic range. On
    // Linux that range is a sysctl a runner may have widened: check it once
    // per process and fail loudly instead of colliding at random later.
    #[cfg(target_os = "linux")]
    {
        static CHECKED: std::sync::Once = std::sync::Once::new();
        CHECKED.call_once(|| {
            const FILE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
            let Ok(text) = std::fs::read_to_string(FILE) else {
                return;
            };
            let mut numbers = text.split_whitespace().map(str::parse::<u32>);
            if let (Some(Ok(low)), Some(Ok(high))) = (numbers.next(), numbers.next()) {
                if low <= LAST as u32 && high >= FIRST as u32 {
                    panic!(
                        "{FILE} is {low} {high}, which overlaps the test port range \
                         {FIRST}..={LAST}: the test ports would collide with ephemeral \
                         ports. Fix the runner's sysctl (net.ipv4.ip_local_port_range) \
                         or move the test port range"
                    );
                }
            }
        });
    }
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let start = (std::process::id() % 6000) as u16 * 2;
    for _ in 0..SPAN {
        let step = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = FIRST + ((start as u32 + step as u32) % SPAN as u32) as u16;
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port));
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port));
        if tcp.is_ok() && udp.is_ok() {
            return port;
        }
    }
    panic!("no free port in {FIRST}..={LAST}");
}
