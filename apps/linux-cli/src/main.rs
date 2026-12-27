fn main() {
    let parsed = networkcore_linux::parse_args(std::env::args().skip(1));
    let (format, response) = match parsed {
        Ok(command) => {
            let format = command.format();
            // With `--format json` a failure is one JSON document on standard
            // error, which a warning line would break.
            if format == networkcore_linux::OutputFormat::Text {
                transport_tls::print_warnings_to_stderr();
            }
            let platform = platform_linux::ReadOnlyLinuxPlatformCapabilityService::new(
                platform_linux::HostLinuxReadOnlyProbe::new(),
            );
            let reader = networkcore_linux::FsConfigReader;
            let lifecycle_host = networkcore_linux::CurrentProcessForegroundLifecycleHost::new();
            let response = if let networkcore_linux::LinuxCliCommand::Start {
                mitm_plugin_path,
                mitm_ca_certificate_path,
                mitm_ca_private_key_path,
                enable_https_mitm,
                enable_script_runtime,
                script_runner_path,
                script_maps,
                script_store_path,
                node_binary,
                confirm,
                ..
            } = &command
            {
                match networkcore_linux::native_proxy_engine_service_with_mitm_plugin_and_runtime_files(
                    networkcore_linux::LinuxNativeMitmRuntimeFileConfig {
                        plugin_path: mitm_plugin_path.as_deref(),
                        certificate_path: mitm_ca_certificate_path.as_deref(),
                        private_key_path: mitm_ca_private_key_path.as_deref(),
                        enable_https_mitm: *enable_https_mitm,
                        enable_script_runtime: *enable_script_runtime,
                        script_runner_path: script_runner_path.as_deref(),
                        node_binary: node_binary.as_deref(),
                        script_maps,
                        script_store_path: script_store_path.as_deref(),
                        confirm: *confirm,
                    },
                ) {
                    Ok(native_engine) => {
                        let orchestrator = control_runtime::RuntimeOrchestrator::new(
                            config_core::CoreConfigurationService::new(),
                            platform.clone(),
                            native_engine,
                        );
                        networkcore_linux::handle_entrypoint_with_runtime_and_lifecycle(
                            command,
                            &platform,
                            &orchestrator,
                            &reader,
                            &lifecycle_host,
                        )
                    }
                    Err(error) => networkcore_linux::LinuxCliResponse::failure(
                        command.name(),
                        networkcore_linux::LinuxCliExitCode::EngineDenied,
                        control_domain::Diagnostic::new(
                            control_domain::DiagnosticSeverity::Error,
                            networkcore_linux::CLI_START_ENGINE_DENIED_CODE,
                            format!(
                                "linux start native MITM engine could not be configured: {}",
                                error.message
                            ),
                            Some(networkcore_linux::SOURCE_CLI_START.to_string()),
                        ),
                    ),
                }
            } else if matches!(
                &command,
                networkcore_linux::LinuxCliCommand::CoreList { .. }
            ) {
                networkcore_linux::handle_core_list(
                    networkcore_linux::registered_core_engine_descriptors(),
                )
            } else if matches!(
                &command,
                networkcore_linux::LinuxCliCommand::SubscriptionAdd { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionList { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionUpdate { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRemove { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionSelect { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRollback { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRefreshStart { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRefreshStatus { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRefreshStop { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRefreshScheduleInstall { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRefreshScheduleStatus { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRefreshScheduleStop { .. }
                    | networkcore_linux::LinuxCliCommand::SubscriptionRefreshScheduleUninstall { .. }
            ) {
                networkcore_linux::handle_subscription_command(command)
            } else if matches!(
                &command,
                networkcore_linux::LinuxCliCommand::ProxyApply { .. }
                    | networkcore_linux::LinuxCliCommand::ProxyStatus { .. }
                    | networkcore_linux::LinuxCliCommand::ProxyRollback { .. }
                    | networkcore_linux::LinuxCliCommand::MitmCertificateTrustApply { .. }
                    | networkcore_linux::LinuxCliCommand::MitmCertificateTrustRollback { .. }
            ) {
                networkcore_linux::handle_entrypoint(command, &platform)
            } else if let networkcore_linux::LinuxCliCommand::ServiceControl {
                action,
                unit_name,
                confirm,
                ..
            } = &command
            {
                networkcore_linux::handle_systemd_service_control(
                    &platform_linux::systemd::CommandLinuxSystemdCommandRunner::new(),
                    *action,
                    unit_name,
                    *confirm,
                )
            } else if let networkcore_linux::LinuxCliCommand::InstallService {
                unit_name,
                description,
                executable_path,
                arguments,
                service_user,
                service_group,
                state_directory,
                confirm,
                ..
            } = &command
            {
                networkcore_linux::handle_install_service_apply_with_runner(
                    &platform_linux::systemd::CommandLinuxSystemdCommandRunner::new(),
                    unit_name,
                    description,
                    executable_path,
                    arguments,
                    service_user,
                    service_group,
                    state_directory,
                    *confirm,
                )
            } else if let networkcore_linux::LinuxCliCommand::UninstallService {
                unit_name,
                state_directory,
                confirm,
                ..
            } = &command
            {
                networkcore_linux::handle_uninstall_service_apply_with_runner(
                    &platform_linux::systemd::CommandLinuxSystemdCommandRunner::new(),
                    unit_name,
                    state_directory,
                    *confirm,
                )
            } else if let networkcore_linux::LinuxCliCommand::RunUrl {
                url,
                selected_node_id,
                listen_host,
                listen_port,
                ..
            } = &command
            {
                networkcore_linux::run_url_with_embedded_engine(
                    &networkcore_linux::CommandRemoteSubscriptionFetcher,
                    url,
                    selected_node_id.as_deref(),
                    listen_host,
                    *listen_port,
                    networkcore_linux::wait_for_stop_signal,
                )
            } else if let networkcore_linux::LinuxCliCommand::RunCatalog {
                catalog_path,
                source_id,
                selected_node_id,
                listen_host,
                listen_port,
                ..
            } = &command
            {
                networkcore_linux::run_catalog_with_embedded_engine(
                    &networkcore_linux::CommandRemoteSubscriptionFetcher,
                    catalog_path,
                    source_id,
                    selected_node_id.as_deref(),
                    listen_host,
                    *listen_port,
                    networkcore_linux::wait_for_stop_signal,
                )
            } else if matches!(
                &command,
                networkcore_linux::LinuxCliCommand::MitmCertificateApply { .. }
                    | networkcore_linux::LinuxCliCommand::MitmCertificateRollback { .. }
            ) {
                let certificate_store =
                    networkcore_linux::CommandMitmCertificateArtifactStore::new();
                networkcore_linux::handle_entrypoint_with_certificate_lifecycle_io(
                    command,
                    &platform,
                    &certificate_store,
                )
            } else if matches!(
                &command,
                networkcore_linux::LinuxCliCommand::MitmBrowserCaptureLaunch { .. }
                    | networkcore_linux::LinuxCliCommand::MitmBrowserCaptureVerify { .. }
                    | networkcore_linux::LinuxCliCommand::MitmBrowserCaptureTrafficProof { .. }
                    | networkcore_linux::LinuxCliCommand::MitmBrowserCaptureApply { .. }
                    | networkcore_linux::LinuxCliCommand::MitmBrowserCaptureRollback { .. }
            ) {
                let browser_runner = networkcore_linux::CommandBrowserCaptureProcessRunner::new();
                let endpoint_probe = networkcore_linux::CommandBrowserCaptureEndpointProbe::new();
                let traffic_proof_probe =
                    networkcore_linux::CommandBrowserCaptureTrafficProofProbe::new();
                let pac_store = networkcore_linux::CommandBrowserCapturePacFileStore::new();
                networkcore_linux::handle_entrypoint_with_browser_capture_all_io(
                    command,
                    &platform,
                    &browser_runner,
                    &endpoint_probe,
                    &traffic_proof_probe,
                    &pac_store,
                )
            } else {
                let orchestrator = control_runtime::RuntimeOrchestrator::new(
                    config_core::CoreConfigurationService::new(),
                    platform.clone(),
                    engine_native::NativeProxyEngineService::new(),
                );
                networkcore_linux::handle_entrypoint_with_runtime_and_lifecycle(
                    command,
                    &platform,
                    &orchestrator,
                    &reader,
                    &lifecycle_host,
                )
            };
            (format, response)
        }
        Err(error) => (
            networkcore_linux::OutputFormat::Text,
            networkcore_linux::handle_parse_error(error.into_diagnostic()),
        ),
    };

    let output = networkcore_linux::render_response(&response, format);
    if response.ok {
        println!("{output}");
    } else {
        eprintln!("{output}");
    }

    std::process::exit(response.exit_code.code());
}
