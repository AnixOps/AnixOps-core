//! The engine's own name lookups on a desktop TUN with Fake-IP.
//!
//! With Fake-IP the operating system's resolver points at the engine's fake
//! DNS, so `getaddrinfo` answers every name from the fake range. The engine
//! itself must never resolve a proxy server's name (or a DIRECT flow's, or a
//! WireGuard endpoint's) that way: it would dial a fake address and loop back
//! into the tunnel.
//!
//! [`EngineHostResolver`] is installed as the process-wide
//! [`engine_outbound::host_resolver::HostResolver`] while a runtime with a
//! routed config and Fake-IP runs on the system dialer. It resolves through
//! the config's `dns` section ([`DomainResolver::resolve_direct`]: hosts and
//! DNS rules pick the server, every server is asked through the DIRECT
//! outbound on a protected socket, never through a node, which could itself
//! need this lookup), and fails, never falls back to the system resolver,
//! when the answer is inside the Fake-IP range.
//!
//! # Why only with Fake-IP
//!
//! Without Fake-IP the system resolver gives real addresses, and routing the
//! engine's lookups through the `dns` section would change which resolver a
//! user's node names go to for no gain. With Fake-IP the system resolver is
//! known to be the engine's own, so the change is the fix. A host that
//! injects its own [`engine_outbound::Dialer`] (Android, iOS) resolves names
//! itself and never reaches the hook, so the resolver is not installed for it.
//!
//! # Paths that bypass the hook
//!
//! - The WireGuard engine (`wireguard.rs`) resolves its endpoint with a
//!   blocking `to_socket_addrs`; it runs in a mode that never installs the
//!   hook.
//! - [`crate::routing::SystemResolver`] (tests and configs without a `dns`
//!   section) and a system upstream in the `dns` section (`dns.rs`) use
//!   `getaddrinfo`.
//! - A DoH or DoT upstream given by hostname is dialed by the DIRECT
//!   outbound, i.e. through the nested lookup below, so under Fake-IP it
//!   fails with a clear error rather than looping. Use an address.
//!
//! # Bootstrap (no recursion)
//!
//! A DNS upstream configured by name (`tcp://dns.example`, DoH, DoT) is
//! dialed by the DIRECT outbound, which looks the name up through the hook
//! again. Inside a lookup of this resolver (a task-local flag) such a nested
//! lookup does not recurse: it uses the system resolver and still rejects an
//! answer in the fake range. Where the system resolver is the engine's fake
//! DNS this fails with a clear error, so upstreams of a Fake-IP profile
//! should be IP addresses (as `1.1.1.1` is) or names the system resolver
//! really answers.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use engine_outbound::host_resolver::HostResolver;
use engine_outbound::BoxFuture;

use crate::fake_ip::FakeIpPool;
use crate::routing::DomainResolver;

tokio::task_local! {
    /// Set while this resolver is resolving a name, so a lookup its own
    /// upstream connection makes does not come back into it.
    static RESOLVING: ();
}

/// Resolves the engine's own lookups with the config's `dns` section; see
/// the module docs.
pub struct EngineHostResolver {
    inner: Arc<dyn DomainResolver>,
    fake_ip: Arc<FakeIpPool>,
}

impl EngineHostResolver {
    pub fn new(inner: Arc<dyn DomainResolver>, fake_ip: Arc<FakeIpPool>) -> Self {
        Self { inner, fake_ip }
    }

    /// The real addresses of `found`: fake-range ones are dropped one by
    /// one, and the lookup fails only when nothing real remains.
    fn real_only(&self, found: Vec<IpAddr>) -> io::Result<Vec<IpAddr>> {
        let real: Vec<IpAddr> = found
            .into_iter()
            .filter(|address| !self.fake_ip.contains(*address))
            .collect();
        if real.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "name resolved into the fake-ip range",
            ));
        }
        Ok(real)
    }

    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if RESOLVING.try_with(|_| ()).is_ok() {
            // A DNS upstream named by host: the system resolver, which must
            // not answer from the fake range either.
            let found: Vec<IpAddr> = tokio::net::lookup_host((host, 0))
                .await?
                .map(|address| address.ip())
                .collect();
            if found.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "host did not resolve to an address",
                ));
            }
            if found.iter().any(|address| self.fake_ip.contains(*address)) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "dns upstream name resolved into the fake-ip range; use an address",
                ));
            }
            return Ok(found);
        }
        let found = RESOLVING
            .scope((), self.inner.resolve_all_direct(host))
            .await?;
        self.real_only(found)
    }
}

impl HostResolver for EngineHostResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(self.lookup(host))
    }
}

/// The hook is process-wide; unit tests that install it run one at a time.
#[cfg(test)]
pub(crate) static TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FakeIpConfig;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Answers(Vec<IpAddr>, AtomicUsize);

    impl DomainResolver for Answers {
        fn resolve<'a>(&'a self, _domain: &'a str) -> BoxFuture<'a, io::Result<IpAddr>> {
            panic!("the proxied lookup must not be used");
        }

        fn resolve_direct<'a>(&'a self, _domain: &'a str) -> BoxFuture<'a, io::Result<IpAddr>> {
            panic!("the engine's lookup asks for every address");
        }

        fn resolve_all_direct<'a>(
            &'a self,
            _domain: &'a str,
        ) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
            self.1.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(self.0.clone()) })
        }
    }

    fn pool() -> Arc<FakeIpPool> {
        let config = FakeIpConfig {
            enabled: true,
            ..FakeIpConfig::default()
        };
        FakeIpPool::from_config(&config).unwrap().unwrap()
    }

    fn resolver(answer: &str) -> (EngineHostResolver, Arc<Answers>) {
        resolver_of(&[answer])
    }

    fn resolver_of(answers: &[&str]) -> (EngineHostResolver, Arc<Answers>) {
        let found = answers.iter().map(|a| a.parse().unwrap()).collect();
        let inner = Arc::new(Answers(found, AtomicUsize::new(0)));
        (EngineHostResolver::new(inner.clone(), pool()), inner)
    }

    #[tokio::test]
    async fn a_real_answer_is_used() {
        let (resolver, inner) = resolver("203.0.113.9");
        let found = resolver.resolve("node.example").await.unwrap();
        assert_eq!(found, vec!["203.0.113.9".parse::<IpAddr>().unwrap()]);
        assert_eq!(inner.1.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_answer_in_the_fake_range_is_an_error() {
        let (resolver, _) = resolver("198.18.4.5");
        let error = resolver.resolve("node.example").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[tokio::test]
    async fn fake_addresses_are_dropped_one_by_one() {
        let (resolver, _) = resolver_of(&["198.18.4.5", "203.0.113.9", "2001:db8::9"]);
        let found = resolver.resolve("node.example").await.unwrap();
        assert_eq!(
            found,
            vec![
                "203.0.113.9".parse::<IpAddr>().unwrap(),
                "2001:db8::9".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn a_dual_stack_answer_reaches_both_families_through_happy_eyeballs() {
        use engine_outbound::host_resolver::{clear_host_resolver, set_host_resolver};
        let _guard = TEST_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let (resolver, _) = resolver_of(&["203.0.113.9", "2001:db8::9"]);
        set_host_resolver(Arc::new(resolver));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sorted = runtime.block_on(engine_outbound::happy_eyeballs::resolve(
            "node.example.invalid",
            443,
            engine_outbound::happy_eyeballs::Transport::Tcp,
        ));
        clear_host_resolver();
        let sorted = sorted.unwrap();
        assert!(sorted.iter().any(|a| a.is_ipv4()));
        assert!(sorted.iter().any(|a| a.is_ipv6()));
        assert_eq!(sorted.len(), 2);
    }

    #[tokio::test]
    async fn a_nested_lookup_skips_the_dns_section() {
        // Inside a lookup, a name is resolved by the system and never by the
        // `dns` section again (which would ask the same upstream forever).
        let (resolver, inner) = resolver("203.0.113.9");
        let found = RESOLVING
            .scope((), resolver.resolve("localhost"))
            .await
            .unwrap();
        assert!(found.iter().any(|address| address.is_loopback()));
        assert_eq!(inner.1.load(Ordering::SeqCst), 0);
    }
}
