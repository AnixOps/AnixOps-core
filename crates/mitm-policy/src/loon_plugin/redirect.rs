//! `[Redirect]` lines: destination rewrites a plugin asks for.
//!
//! The lines use the engine's redirect syntax
//! ([`config_core::redirect`]) and may name `[Argument]`s as `{name}` or
//! `{{{name}}}`. Importing only lists them: they move traffic, so the host
//! applies a line only after the user approved it
//! ([`PluginPermission::RedirectTraffic`]).

use super::*;
use config_core::redirect::{
    parse_redirect_line, RedirectRule, MAX_REDIRECTS, REDIRECT_MATCHER_UNSUPPORTED_CODE,
    REDIRECT_TARGET_INVALID_CODE,
};

/// One redirect a plugin asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoonPluginRedirect {
    /// 1-based line number in the plugin text.
    pub line: usize,
    /// The line with arguments resolved: what the user approves and the host
    /// passes to the engine.
    pub text: String,
    /// `text` parsed, for the matcher and destination shown to the user.
    pub rule: RedirectRule,
}

/// Grades one `[Redirect]` line and keeps it when the engine can read it.
pub(super) fn redirect_line(
    parser: &mut Parser<'_>,
    redirects: &mut Vec<LoonPluginRedirect>,
    line: usize,
    section: &str,
    text: &str,
) {
    let resolved = parser.resolve_arguments(text);
    // The policy core does not read this section.
    parser.replaced.insert(line, format!("# {text}"));
    let reason = match parse_redirect_line(&resolved) {
        // Bypassing the proxy is the user's choice alone.
        Ok(rule) if rule.direct => "redirect.direct_unsupported",
        Ok(_) if redirects.len() == MAX_REDIRECTS => "redirect.too_many",
        Ok(rule) => {
            redirects.push(LoonPluginRedirect {
                line,
                text: resolved,
                rule,
            });
            parser.push(
                line,
                section,
                LoonLineStatus::Supported,
                LoonLineHandler::Redirect,
                "redirect.rule",
            );
            return;
        }
        Err(error) => match error.code.as_str() {
            REDIRECT_MATCHER_UNSUPPORTED_CODE => "redirect.matcher_unsupported",
            REDIRECT_TARGET_INVALID_CODE => "redirect.target_invalid",
            _ => "redirect.invalid",
        },
    };
    parser.push(
        line,
        section,
        LoonLineStatus::Unsupported,
        LoonLineHandler::None,
        reason,
    );
}
