//! `redirects` and `plugin_redirects`: the one table the engine applies.

use config_core::redirect::{
    RedirectTable, REDIRECT_DIRECT_NOT_ALLOWED_CODE, REDIRECT_MATCHER_UNSUPPORTED_CODE,
    REDIRECT_TARGET_INVALID_CODE, REDIRECT_TOO_MANY_CODE,
};
use serde::Deserialize;

use super::{rejected, RuntimeConfig};
use crate::RuntimeError;

/// Longest plugin label, in bytes.
const MAX_PLUGIN_LABEL_LEN: usize = 128;

/// The `[Redirect]` lines of one plugin that the user approved.
///
/// The engine never takes redirects from a plugin's text (`mitm.plugins`):
/// only the lines written here apply. The client reads a plugin's lines with
/// `networkcore_ios_mitm_inspect_plugin` (`redirects[].rule`), shows them,
/// and passes back the ones the user confirmed, so an updated plugin changes
/// nothing until the user confirms again. Removing or disabling a plugin
/// means leaving its entry out. A line may not end with `direct`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginRedirects {
    /// What the connection list shows as `redirect.plugin`.
    pub plugin: String,
    /// Approved lines, in plugin order.
    pub lines: Vec<String>,
}

impl RuntimeConfig {
    /// The parsed `redirects` lines, then those of `plugin_redirects` in
    /// order; the first match wins.
    pub fn redirect_table(&self) -> Result<RedirectTable, RuntimeError> {
        let mut table = RedirectTable::parse(&self.redirects).map_err(rejected_redirect)?;
        for entry in &self.plugin_redirects {
            let label = entry.plugin.trim();
            if label.is_empty() || label.len() > MAX_PLUGIN_LABEL_LEN {
                return Err(rejected("plugin_redirects plugin must be 1-128 bytes long"));
            }
            table
                .extend_from_plugin(label, &entry.lines)
                .map_err(rejected_redirect)?;
        }
        Ok(table)
    }
}

fn rejected_redirect(error: control_domain::DomainError) -> RuntimeError {
    rejected(match error.code.as_str() {
        REDIRECT_TOO_MANY_CODE => {
            "redirects and plugin_redirects may hold at most 256 lines together"
        }
        REDIRECT_TARGET_INVALID_CODE => {
            "redirect target must be host, host:port, [v6]:port or :port"
        }
        REDIRECT_DIRECT_NOT_ALLOWED_CODE => "plugin_redirects lines may not end with direct",
        REDIRECT_MATCHER_UNSUPPORTED_CODE => "redirects cannot match GEOIP, GEOSITE or RULE-SET",
        _ => "redirect line must be a rule followed by its new destination",
    })
}
