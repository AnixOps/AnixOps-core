use super::*;

#[test]
fn claim_updates_preserve_interface_discovery_and_boundaries() {
    let routes = HostRoutes::default();
    let own = (routes.clone(), "青禾".to_owned());
    let lan = IpNet::parse("203.0.113.0/24").unwrap();
    let claimed = IpNet::parse("203.0.113.0/25").unwrap();
    let (published, observed) = watch::channel(with_others(None, Some(&own)));

    routes.join("白榆", true, &[claimed]);
    store(&published, with_others(None, Some(&own)));
    assert!(!observed.has_changed().unwrap());
    assert_eq!(*observed.borrow(), None);

    store(&published, with_others(Some(&[]), Some(&own)));
    assert_eq!(
        *observed.borrow(),
        Some(LocalNetworks {
            interfaces: vec![],
            claims: vec![claimed],
        })
    );

    store(&published, with_others(Some(&[lan]), Some(&own)));
    assert_eq!(
        *observed.borrow(),
        Some(LocalNetworks {
            interfaces: vec![lan],
            claims: vec![claimed],
        })
    );

    routes.release("白榆");
    store(&published, with_others(Some(&[lan]), Some(&own)));
    assert_eq!(
        *observed.borrow(),
        Some(LocalNetworks {
            interfaces: vec![lan],
            claims: vec![],
        })
    );
}
