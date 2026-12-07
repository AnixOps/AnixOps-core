//! The engine's own lookups with the system resolver pointing at the engine's
//! fake DNS: a server name answered from the fake range must never be
//! dialed, and a real answer from the `dns` section is. The names end in
//! `.invalid`, which the system resolver never answers, so a connection can
//! only come from the installed host resolver.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use engine_embedded::config::FakeIpConfig;
use engine_embedded::fake_ip::FakeIpPool;
use engine_embedded::host_resolver::EngineHostResolver;
use engine_embedded::routing::DomainResolver;
use engine_outbound::host_resolver::{self, HostResolver};
use engine_outbound::{BoxFuture, Dialer, TcpDialer};
use tokio::net::TcpListener;

/// Answers every name with one address and counts the direct lookups.
struct Fixed(IpAddr, AtomicUsize);

impl DomainResolver for Fixed {
    fn resolve<'a>(&'a self, _domain: &'a str) -> BoxFuture<'a, io::Result<IpAddr>> {
        panic!("a node name must not be resolved through a node");
    }

    fn resolve_direct<'a>(&'a self, _domain: &'a str) -> BoxFuture<'a, io::Result<IpAddr>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        let address = self.0;
        Box::pin(async move { Ok(address) })
    }
}

fn pool() -> Arc<FakeIpPool> {
    FakeIpPool::from_config(&FakeIpConfig {
        enabled: true,
        ..FakeIpConfig::default()
    })
    .unwrap()
    .unwrap()
}

#[test]
fn the_dialer_resolves_server_names_through_the_dns_section() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(!host_resolver::is_installed());

        // The dns section answers with the real address: the dial connects.
        let real = Arc::new(Fixed(Ipv4Addr::LOCALHOST.into(), AtomicUsize::new(0)));
        let installed: Arc<dyn HostResolver> =
            Arc::new(EngineHostResolver::new(real.clone(), pool()));
        host_resolver::set_host_resolver(installed.clone());
        let accept = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        TcpDialer
            .dial("node.example.invalid", port)
            .await
            .expect("dial through the dns section");
        accept.await.unwrap().unwrap();
        assert_eq!(real.1.load(Ordering::SeqCst), 1);
        host_resolver::clear_host_resolver_if(&installed);

        // The answer is a fake address, as the tunnel's fake DNS gives: the
        // name is refused and nothing is dialed (a fake address would loop).
        let fake = Arc::new(Fixed("198.18.0.77".parse().unwrap(), AtomicUsize::new(0)));
        let installed: Arc<dyn HostResolver> =
            Arc::new(EngineHostResolver::new(fake.clone(), pool()));
        host_resolver::set_host_resolver(installed.clone());
        let error = match TcpDialer.dial("node.example.invalid", port).await {
            Ok(_) => panic!("a fake address must not be dialed"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
        assert_eq!(fake.1.load(Ordering::SeqCst), 1);
        host_resolver::clear_host_resolver_if(&installed);

        // Stopped: back to the system resolver, which cannot find the name.
        assert!(!host_resolver::is_installed());
        assert!(TcpDialer.dial("node.example.invalid", port).await.is_err());
    });
}
