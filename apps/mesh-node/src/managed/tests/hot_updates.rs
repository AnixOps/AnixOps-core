use super::*;
use outbound_mesh::config::WaypointConfig;

pub(super) fn running_instance(
    tag: &str,
    settings: MeshSettings,
) -> (Instance, watch::Receiver<Vec<IpNet>>) {
    running_instance_with(tag, settings, Snapshot::default())
}

/// A running network whose node reported `snapshot` last.
pub(super) fn running_instance_with(
    tag: &str,
    settings: MeshSettings,
    snapshot: Snapshot,
) -> (Instance, watch::Receiver<Vec<IpNet>>) {
    let (stop, stopped) = oneshot::channel();
    let (native_keys, _keys) = watch::channel(settings.native_keys.clone());
    let (dns, _dns) = watch::channel(settings.dns.clone());
    let (paths, _paths) = watch::channel(settings.paths.clone());
    let (host_groups, _groups) = watch::channel(HostGroupUpdate::default());
    let (route_overrides, overrides) = watch::channel(Vec::new());
    let (_snapshots, snapshot) = watch::channel(snapshot);
    let waypoint = WaypointSender::new(settings.bidirectional_waypoint.clone());
    let instance = Instance {
        tag: tag.into(),
        settings,
        public: Some([1; 32]),
        state: State::Running(Box::new(Running {
            interface: "anixmesh-0".into(),
            #[cfg(target_os = "linux")]
            forwarding_interface: None,
            #[cfg(target_os = "linux")]
            migration_updates: None,
            #[cfg(target_os = "linux")]
            legacy_witness: None,
            stop: Some(stop),
            native_keys,
            dns,
            paths,
            waypoint,
            host_groups,
            route_overrides,
            snapshot,
            exit: Arc::new(Mutex::new(None)),
            task: tokio::spawn(async move {
                let _ = stopped.await;
            }),
            bridge: None,
            started: Instant::now(),
            host_alerts: HostAlerts::default(),
            host: Arc::new(HostHold::new("office", None)),
            host_carried: Vec::new(),
            withheld: Vec::new(),
            withheld_listed: Vec::new(),
            group_alert: None,
        })),
    };
    (instance, overrides)
}

fn waypoint_network(grants: Option<&[[u8; 32]]>) -> ManagedNetwork {
    let mut settings = settings();
    settings.network_name = "lark".into();
    settings.address = IpNet::parse("192.0.2.5/24").unwrap();
    settings.waypoint_relay = true;
    if let Some(grants) = grants {
        let grants: Vec<_> = grants
            .iter()
            .map(|key| json!({"member_key": encode_key(key), "to_peer": "192.0.2.7"}))
            .collect();
        settings.bidirectional_waypoint = serde_json::from_value::<WaypointConfig>(json!({
            "enabled": true,
            "grants": grants,
        }))
        .unwrap()
        .validate(&settings)
        .unwrap();
    }
    ManagedNetwork {
        tag: "mesh-lark".into(),
        settings,
    }
}

#[tokio::test]
async fn waypoint_grants_are_replaced_and_cleared_on_the_same_running_instance() {
    let dir = temp_dir("waypoint-hot-updates");
    let mesh = open(&dir).unwrap().with_paths(true);
    let mut initial = waypoint_network(Some(&[[2; 32], [3; 32]]));
    initial.settings.instance_id = Some(mesh.instance_id().to_owned());
    initial.settings.native_keys = Some(vec![[1; 32]]);
    let tag = initial.tag.clone();
    let (instance, _overrides) = running_instance(&tag, initial.settings);
    let State::Running(running) = &instance.state else {
        panic!("缺少运行实例");
    };
    let started = running.started;
    lock(&mesh.inner.networks).push(instance);
    for grants in [Some(&[[3; 32]][..]), None] {
        let mut wanted = waypoint_network(grants);
        wanted.settings.native_keys = Some(vec![[1; 32]]);
        let waypoint = wanted.settings.bidirectional_waypoint.clone();
        let status = mesh.apply(vec![wanted], None).await.unwrap();
        assert!(status.networks[0].running);
        let instances = lock(&mesh.inner.networks);
        let State::Running(running) = &instances[0].state else {
            panic!("缺少运行实例");
        };
        assert_eq!(running.started, started);
        assert!(running.waypoint.current() == waypoint);
        assert!(instances[0].settings.bidirectional_waypoint == waypoint);
        let body = serde_json::to_string(&status).unwrap();
        assert!(!body.contains("bidirectional_waypoint"));
        assert!(!body.contains(&encode_key(&[3; 32])));
    }
    mesh.apply(Vec::new(), None).await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn disabled_paths_refuse_grants_and_enabled_paths_do_not_persist_them() {
    let dir = temp_dir("waypoint-transient");
    let mut grants_only = waypoint_network(Some(&[[2; 32]]));
    grants_only.settings.bidirectional_waypoint.enabled = false;
    grants_only.settings.waypoint_relay = false;
    let mesh = open(&dir).unwrap();
    let error = mesh.apply(vec![grants_only], None).await.unwrap_err();
    assert!(matches!(error, ApplyError::Invalid(code) if code == BIDIRECTIONAL_UNSUPPORTED));
    assert!(mesh.status().networks.is_empty());
    drop(mesh);

    let mesh = open(&dir).unwrap().with_paths(true);
    let pending = mesh
        .apply(vec![waypoint_network(None)], None)
        .await
        .unwrap();
    assert!(matches!(
        lock(&mesh.inner.networks)[0].state,
        State::Waiting(_)
    ));
    let state_files = || {
        [dir.clone(), dir.join("keys"), dir.join("overrides")].map(|path| {
            let mut paths: Vec<_> = std::fs::read_dir(path)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            paths.sort();
            paths
                .into_iter()
                .map(|path| {
                    let bytes = path.is_file().then(|| std::fs::read(&path).unwrap());
                    (path, bytes)
                })
                .collect::<Vec<_>>()
        })
    };
    let before = state_files();
    let status = mesh
        .apply(vec![waypoint_network(Some(&[[2; 32]]))], None)
        .await
        .unwrap();
    assert_eq!(pending, status);
    assert!(state_files() == before);
    drop(mesh);
    let reopened = open(&dir).unwrap().with_paths(true);
    assert!(reopened.status().networks.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
