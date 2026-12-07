//! The name lookups of the engine's own sockets.
//!
//! A proxy server's name, a WireGuard endpoint's name, a DIRECT flow's name:
//! the engine resolves each before it opens a socket to it, by default with
//! the operating system's resolver (`getaddrinfo`). When the host points the
//! system resolver at the engine itself (a TUN adapter with Fake-IP: the
//! system's DNS server is the engine's fake DNS), that lookup is answered
//! from the Fake-IP range, and dialing the answer loops back into the
//! tunnel.
//!
//! The host (or the embedded runtime) therefore may install a process-wide
//! [`HostResolver`] with [`set_host_resolver`]. Every lookup of the engine's
//! own sockets goes through [`lookup`], which asks the installed resolver
//! and otherwise falls back to the system's. [`crate::happy_eyeballs::resolve`]
//! is the choke point for the dialers; the protocol crates that resolve a
//! server name themselves call [`lookup`] too.
//!
//! The resolver must not call back into [`lookup`] for its own upstream
//! connections without a guard of its own (a DNS upstream configured by name
//! would otherwise resolve itself forever); see `engine-embedded`'s
//! `host_resolver` module for how it breaks the cycle.
//!
//! Only dialers that use the system path ([`crate::TcpDialer`],
//! [`crate::protect`]) reach this module. A host that injects its own
//! [`crate::Dialer`] (Android, iOS) resolves names itself and is unaffected.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};

use crate::BoxFuture;

/// Resolves a host name to addresses for the engine's own sockets.
///
/// Called with a name, never an IP literal. An empty answer is treated as
/// [`io::ErrorKind::NotFound`] by [`lookup`]. An error fails the lookup: the
/// system resolver is *not* tried after it, since its answer is the one the
/// resolver was installed to avoid.
pub trait HostResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;
}

static RESOLVER: RwLock<Option<Arc<dyn HostResolver>>> = RwLock::new(None);

/// Installs the process-wide resolver, replacing any installed one.
pub fn set_host_resolver(resolver: Arc<dyn HostResolver>) {
    *RESOLVER.write().unwrap_or_else(|p| p.into_inner()) = Some(resolver);
}

/// Removes the installed resolver; lookups use the system's again.
pub fn clear_host_resolver() {
    *RESOLVER.write().unwrap_or_else(|p| p.into_inner()) = None;
}

/// Removes the installed resolver only if it is `resolver`, so a runtime
/// that stops late does not remove its successor's.
pub fn clear_host_resolver_if(resolver: &Arc<dyn HostResolver>) {
    let mut slot = RESOLVER.write().unwrap_or_else(|p| p.into_inner());
    if slot
        .as_ref()
        .is_some_and(|installed| Arc::ptr_eq(installed, resolver))
    {
        *slot = None;
    }
}

/// Whether a resolver is installed.
pub fn is_installed() -> bool {
    RESOLVER.read().unwrap_or_else(|p| p.into_inner()).is_some()
}

fn installed() -> Option<Arc<dyn HostResolver>> {
    RESOLVER.read().unwrap_or_else(|p| p.into_inner()).clone()
}

/// The addresses of `host:port`, in the resolver's order: from the
/// installed [`HostResolver`], else from the system's resolver. An IP
/// literal is returned as it is. Fails with [`io::ErrorKind::NotFound`]
/// when there is no address.
pub async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(address) = bare.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let found: Vec<SocketAddr> = match installed() {
        Some(resolver) => resolver
            .resolve(host)
            .await?
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect(),
        None => tokio::net::lookup_host((host, port)).await?.collect(),
    };
    if found.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "host did not resolve to an address",
        ));
    }
    Ok(found)
}

/// The resolver is process-wide; tests that install one run one at a time.
#[cfg(test)]
pub(crate) static TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixed(Vec<IpAddr>, AtomicUsize);

    impl HostResolver for Fixed {
        fn resolve<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(self.0.clone()) })
        }
    }

    struct Failing;

    impl HostResolver for Failing {
        fn resolve<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
            Box::pin(async { Err(io::Error::other("refused")) })
        }
    }

    fn run<F: std::future::Future>(test: F) -> F::Output {
        let _guard = TEST_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        clear_host_resolver();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = runtime.block_on(test);
        clear_host_resolver();
        out
    }

    #[test]
    fn installed_resolver_answers_lookups() {
        run(async {
            let answer: IpAddr = "192.0.2.7".parse().unwrap();
            let resolver = Arc::new(Fixed(vec![answer], AtomicUsize::new(0)));
            set_host_resolver(resolver.clone());
            let found = lookup("node.invalid", 443).await.unwrap();
            assert_eq!(found, vec![SocketAddr::new(answer, 443)]);
            assert_eq!(resolver.1.load(Ordering::SeqCst), 1);
            // `.invalid` never resolves system-side, so the answer is ours.
            let sorted = crate::happy_eyeballs::resolve(
                "node.invalid",
                443,
                crate::happy_eyeballs::Transport::Tcp,
            )
            .await
            .unwrap();
            assert_eq!(sorted, vec![SocketAddr::new(answer, 443)]);
            assert_eq!(resolver.1.load(Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn literals_skip_the_resolver() {
        run(async {
            let resolver = Arc::new(Fixed(
                vec!["192.0.2.7".parse().unwrap()],
                AtomicUsize::new(0),
            ));
            set_host_resolver(resolver.clone());
            let found = lookup("[2001:db8::1]", 80).await.unwrap();
            assert_eq!(found, vec!["[2001:db8::1]:80".parse().unwrap()]);
            assert_eq!(resolver.1.load(Ordering::SeqCst), 0);
        });
    }

    #[test]
    fn an_error_does_not_fall_back_to_the_system_resolver() {
        run(async {
            set_host_resolver(Arc::new(Failing));
            let error = lookup("localhost", 80).await.unwrap_err();
            assert_eq!(error.to_string(), "refused");
        });
    }

    #[test]
    fn an_empty_answer_is_not_found() {
        run(async {
            set_host_resolver(Arc::new(Fixed(Vec::new(), AtomicUsize::new(0))));
            let error = lookup("node.invalid", 80).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::NotFound);
        });
    }

    #[test]
    fn without_a_resolver_the_system_one_is_used() {
        run(async {
            assert!(!is_installed());
            let found = lookup("localhost", 80).await.unwrap();
            assert!(found.iter().any(|address| address.ip().is_loopback()));
            let resolver: Arc<dyn HostResolver> = Arc::new(Failing);
            set_host_resolver(resolver.clone());
            assert!(is_installed());
            // Another resolver's clear leaves ours; ours clears.
            clear_host_resolver_if(&(Arc::new(Failing) as Arc<dyn HostResolver>));
            assert!(is_installed());
            clear_host_resolver_if(&resolver);
            assert!(!is_installed());
            assert!(lookup("localhost", 80).await.is_ok());
        });
    }
}
