//! `[Redirect]` plugin lines: listed for the user to approve, never applied
//! by the import itself.

use control_domain::PluginPermission;
use mitm_policy::loon_plugin::{
    import_loon_plugin, merged_plugin_source, LoonLineHandler, LoonLineStatus, LoonSupportLevel,
};

const PLUGIN: &str = concat!(
    "#!name = Mapping\n",
    "[Argument]\n",
    "Server = input,10.8.0.5\n",
    "[Redirect]\n",
    "# a comment\n",
    "IP-CIDR,203.0.113.10/32,{Server}\n",
    "AND,((DOMAIN-SUFFIX,game.example.com),(PROTOCOL,UDP)),{{{Server}}}:7000\n",
);

#[test]
fn lists_redirects_with_arguments_resolved() {
    let plugin = import_loon_plugin(PLUGIN).unwrap();
    assert_eq!(plugin.report.level, LoonSupportLevel::Full);
    let listed = plugin
        .redirects
        .iter()
        .map(|redirect| (redirect.line, redirect.text.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        listed,
        [
            (6, "IP-CIDR,203.0.113.10/32,10.8.0.5"),
            (
                7,
                "AND,((DOMAIN-SUFFIX,game.example.com),(PROTOCOL,UDP)),10.8.0.5:7000"
            ),
        ]
    );
    assert_eq!(plugin.redirects[1].rule.to.to_string(), "10.8.0.5:7000");
    // Nothing of them reaches the policy core or the routing model.
    assert!(plugin.routing_rules().is_empty());
    assert!(!merged_plugin_source("all", &[&plugin]).contains("203.0.113.10"));
    assert!(plugin.report.policy_load_error.is_none());
}

#[test]
fn redirects_are_a_permission_of_their_own() {
    let permissions = |text: &str| {
        import_loon_plugin(text)
            .unwrap()
            .plugin_package("user.mapping", "1")
            .unwrap()
            .manifest
            .permissions
    };
    assert!(permissions(PLUGIN).contains(&PluginPermission::RedirectTraffic));
    assert!(!permissions("[Rule]\nDOMAIN,a.example.com,REJECT\n")
        .contains(&PluginPermission::RedirectTraffic));
}

#[test]
fn grades_lines_the_engine_cannot_apply() {
    let plugin = import_loon_plugin(concat!(
        "[Redirect]\n",
        "GEOIP,CN,10.8.0.5\n",
        "IP-CIDR,203.0.113.10/32,10.8.0.5:0\n",
        "FINAL,10.8.0.5\n",
        "IP-CIDR,203.0.113.10/32,{Missing}\n",
    ))
    .unwrap();
    assert!(plugin.redirects.is_empty());
    let reasons = plugin
        .report
        .lines
        .iter()
        .map(|line| {
            assert_eq!(line.status, LoonLineStatus::Unsupported);
            assert_eq!(line.handler, LoonLineHandler::None);
            line.reason.as_str()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        [
            "redirect.matcher_unsupported",
            "redirect.target_invalid",
            "redirect.invalid",
            "redirect.target_invalid",
        ]
    );
}

#[test]
fn a_redirect_ending_with_direct_is_not_offered() {
    let plugin =
        import_loon_plugin("[Redirect]\nIP-CIDR,203.0.113.10/32,10.8.0.5,direct\n").unwrap();
    assert!(plugin.redirects.is_empty());
}
