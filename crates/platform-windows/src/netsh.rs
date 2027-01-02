//! Classification and formatting of `netsh` failures when the TUN adapter address is made static.
//! Pure functions, so the decisions are unit tested on every platform.

/// What a failed `netsh interface ipv4 set address` run calls for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum NetshFailure {
    /// The interface is not usable yet; trying again may help.
    Transient,
    /// The address is already on this adapter or another interface; remove it from this one
    /// if it is here, then try again so netsh creates it.
    AddressExists,
    /// Anything else, such as a bad parameter or missing elevation.
    Permanent,
}

/// Whether the output means the interface is not usable yet. netsh prints English text only
/// on English systems; on other locales a failure is conservatively treated as permanent.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_transient(output: &str) -> bool {
    let output = output.to_ascii_lowercase();
    [
        "interface is unknown",
        "element not found",
        "cannot find the file",
        "no such interface",
        "not ready",
        "is not currently available",
    ]
    .iter()
    .any(|marker| output.contains(marker))
}

/// Whether the output says the object (the address) already exists.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_address_exists(output: &str) -> bool {
    output.to_ascii_lowercase().contains("already exists")
}

/// Decides what to do about a failed netsh run from its two output streams.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn classify_netsh_failure(stdout: &str, stderr: &str) -> NetshFailure {
    if is_transient(stdout) || is_transient(stderr) {
        NetshFailure::Transient
    } else if is_address_exists(stdout) || is_address_exists(stderr) {
        NetshFailure::AddressExists
    } else {
        NetshFailure::Permanent
    }
}

/// A netsh failure message with the exit code and the trimmed, bounded output.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_netsh_failure(
    context: &str,
    code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> String {
    const LIMIT: usize = 400;
    let detail = |text: &str| -> String {
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if flat.chars().count() > LIMIT {
            let mut cut: String = flat.chars().take(LIMIT).collect();
            cut.push_str("...");
            cut
        } else {
            flat
        }
    };
    let code = code.map_or_else(|| "none".to_owned(), |code| code.to_string());
    format!(
        "{context}: netsh exit code {code}, stdout \"{}\", stderr \"{}\"",
        detail(stdout),
        detail(stderr)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_unready_interface_is_a_transient_netsh_failure() {
        for text in ["The interface is unknown.\r\n", "Element not found."] {
            assert_eq!(classify_netsh_failure(text, ""), NetshFailure::Transient);
            assert_eq!(classify_netsh_failure("", text), NetshFailure::Transient);
        }
        for text in [
            "The parameter is incorrect.",
            "The requested operation requires elevation (Run as administrator).",
            "",
        ] {
            assert_eq!(classify_netsh_failure(text, ""), NetshFailure::Permanent);
        }
    }

    #[test]
    fn an_existing_address_is_removed_and_retried_not_accepted() {
        assert_eq!(
            classify_netsh_failure("The object already exists.\r\n", ""),
            NetshFailure::AddressExists
        );
        assert_eq!(
            classify_netsh_failure("", "THE OBJECT ALREADY EXISTS."),
            NetshFailure::AddressExists
        );
        // An unready interface wins: retrying is enough there.
        assert_eq!(
            classify_netsh_failure("The interface is unknown.", "already exists"),
            NetshFailure::Transient
        );
    }

    #[test]
    fn netsh_failures_keep_exit_code_and_bounded_output() {
        let message =
            format_netsh_failure("failed", Some(1), "  The interface\r\n is unknown. ", "");
        assert_eq!(
            message,
            "failed: netsh exit code 1, stdout \"The interface is unknown.\", stderr \"\""
        );
        let long = "x".repeat(1000);
        let message = format_netsh_failure("failed", None, "", &long);
        assert!(message.contains("exit code none"));
        assert!(message.len() < 500);
    }
}
