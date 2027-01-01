//! Destination rewrites: send matching connections to another address.
//!
//! A redirect line is a routing rule whose target is a new destination
//! instead of a policy, for example
//!
//! ```text
//! IP-CIDR,203.0.113.10/32,10.8.0.5
//! AND,((DOMAIN-SUFFIX,game.example.com),(PROTOCOL,UDP)),10.8.0.5:7000
//! DST-PORT,7000-7100,dev.example.com
//! IP-CIDR,203.0.113.10/32,:9000
//! ```
//!
//! The new destination is `host`, `host:port`, `[v6]:port` or `:port`; a
//! missing port keeps the original one and `:port` keeps the original host.
//! Lines are tried in order and the first match wins. Matching never
//! resolves a domain: IP rules match only a connection to an address.
//! `GEOIP`, `GEOSITE` and `RULE-SET` need data that only routing loads, so
//! they are refused here. The engine applies the rewrite before routing, so
//! the routing rules then see the new destination.
//!
//! A line may end with `direct` (any case), as in
//! `DOMAIN-SUFFIX,game.example.com,10.8.0.5,direct`: the matching connection
//! then goes DIRECT whatever the mode and the rules say, unless the new
//! destination is a mesh address. A line whose third field is its only
//! target, such as `DOMAIN,a.com,direct`, still redirects to the host
//! `direct`.

use control_domain::{DomainError, DomainResult};
use std::fmt;
use std::net::IpAddr;

use crate::routing::{
    normalize_rule_domain, parse_rule_line, RouteQuery, RuleLine, RuleMatcher,
    StaticRoutingEnvironment,
};

pub const REDIRECT_LINE_INVALID_CODE: &str = "config.core.redirect_line_invalid";
pub const REDIRECT_MATCHER_UNSUPPORTED_CODE: &str = "config.core.redirect_matcher_unsupported";
pub const REDIRECT_TARGET_INVALID_CODE: &str = "config.core.redirect_target_invalid";
pub const REDIRECT_TOO_MANY_CODE: &str = "config.core.redirect_too_many";
pub const REDIRECT_DIRECT_NOT_ALLOWED_CODE: &str = "config.core.redirect_direct_not_allowed";

/// Most redirect lines one config may hold.
pub const MAX_REDIRECTS: usize = 256;

/// Host of a new destination.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RedirectHost {
    Ip(IpAddr),
    /// Lower-case domain, resolved by the outbound that carries the flow.
    Domain(String),
    /// The original host; only the port changes.
    Keep,
}

/// Where a matching connection goes instead.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RedirectTo {
    pub host: RedirectHost,
    /// `None` keeps the original port.
    pub port: Option<u16>,
}

impl fmt::Display for RedirectTo {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.host, self.port) {
            (RedirectHost::Ip(IpAddr::V6(ip)), Some(port)) => write!(formatter, "[{ip}]:{port}"),
            (RedirectHost::Ip(ip), Some(port)) => write!(formatter, "{ip}:{port}"),
            (RedirectHost::Ip(ip), None) => write!(formatter, "{ip}"),
            (RedirectHost::Domain(domain), Some(port)) => write!(formatter, "{domain}:{port}"),
            (RedirectHost::Domain(domain), None) => formatter.write_str(domain),
            (RedirectHost::Keep, Some(port)) => write!(formatter, ":{port}"),
            (RedirectHost::Keep, None) => formatter.write_str(":"),
        }
    }
}

/// One redirect line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectRule {
    pub matcher: RuleMatcher,
    pub to: RedirectTo,
    /// The line ends with `direct`.
    pub direct: bool,
    /// The plugin that asked for the line
    /// ([`RedirectTable::extend_from_plugin`]); `None` for the user's own.
    pub plugin: Option<String>,
}

impl fmt::Display for RedirectRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{},{}", self.matcher, self.to)?;
        if self.direct {
            formatter.write_str(",direct")?;
        }
        Ok(())
    }
}

/// Ordered redirect lines; the first match wins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedirectTable {
    rules: Vec<RedirectRule>,
}

impl RedirectTable {
    /// Parses `lines` in order. Blank lines and lines starting with `#` or
    /// `;` are skipped.
    pub fn parse<S: AsRef<str>>(lines: &[S]) -> DomainResult<Self> {
        let mut table = Self::default();
        table.extend(None, lines)?;
        Ok(table)
    }

    /// Appends `lines` of `plugin` after those already held, which keep
    /// precedence. [`MAX_REDIRECTS`] counts all of them together.
    pub fn extend_from_plugin<S: AsRef<str>>(
        &mut self,
        plugin: &str,
        lines: &[S],
    ) -> DomainResult<()> {
        self.extend(Some(plugin), lines)
    }

    fn extend<S: AsRef<str>>(&mut self, plugin: Option<&str>, lines: &[S]) -> DomainResult<()> {
        for (index, line) in lines.iter().enumerate() {
            let line = line.as_ref().trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if self.rules.len() == MAX_REDIRECTS {
                return Err(DomainError::new(
                    REDIRECT_TOO_MANY_CODE,
                    format!("at most {MAX_REDIRECTS} redirect lines are supported"),
                ));
            }
            let mut rule = parse_redirect_line(line).map_err(|error| {
                DomainError::new(error.code, format!("redirect {index}: {}", error.message))
            })?;
            if plugin.is_some() && rule.direct {
                // `direct` would let a plugin bypass the proxy.
                return Err(DomainError::new(
                    REDIRECT_DIRECT_NOT_ALLOWED_CODE,
                    format!("redirect {index}: a plugin line may not end with direct"),
                ));
            }
            rule.plugin = plugin.map(str::to_string);
            self.rules.push(rule);
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[RedirectRule] {
        &self.rules
    }

    /// The first rule matching `query`, if any.
    pub fn find(&self, query: &RouteQuery) -> Option<&RedirectRule> {
        self.find_indexed(query).map(|(_, rule)| rule)
    }

    /// [`Self::find`], with the rule's position in [`Self::rules`].
    pub fn find_indexed(&self, query: &RouteQuery) -> Option<(usize, &RedirectRule)> {
        self.rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.matcher.matches(query, &StaticRoutingEnvironment))
    }
}

/// Parses one redirect line: a routing rule whose target is the new
/// destination, optionally followed by `direct`.
pub fn parse_redirect_line(line: &str) -> DomainResult<RedirectRule> {
    // `direct` is the suffix only when what is before it is a whole line.
    let suffixed = line
        .rsplit_once(',')
        .filter(|(_, last)| last.trim().eq_ignore_ascii_case("direct"))
        .and_then(|(rest, _)| parse_rule_line(rest).ok());
    let direct = suffixed.is_some();
    let parsed = match suffixed {
        Some(parsed) => parsed,
        None => parse_rule_line(line)?,
    };
    let (matcher, target) = match parsed {
        RuleLine::Rule {
            matcher, target, ..
        } => (matcher, target),
        RuleLine::Final { .. } => {
            return Err(DomainError::new(
                REDIRECT_LINE_INVALID_CODE,
                "a redirect needs a rule; FINAL is not one",
            ))
        }
    };
    check_matcher(&matcher)?;
    Ok(RedirectRule {
        matcher,
        to: parse_redirect_target(&target)?,
        direct,
        plugin: None,
    })
}

fn check_matcher(matcher: &RuleMatcher) -> DomainResult<()> {
    match matcher {
        RuleMatcher::GeoIp(_)
        | RuleMatcher::IpAsn(_)
        | RuleMatcher::GeoSite(_)
        | RuleMatcher::RuleSet(_)
        | RuleMatcher::Script(_)
        | RuleMatcher::Subnet(_)
        | RuleMatcher::DeviceName(_)
        | RuleMatcher::CellularRadio(_) => Err(DomainError::new(
            REDIRECT_MATCHER_UNSUPPORTED_CODE,
            "GEOIP, IP-ASN, GEOSITE, RULE-SET, SCRIPT, SUBNET, DEVICE-NAME and CELLULAR-RADIO cannot select a redirect",
        )),
        RuleMatcher::And(rules) | RuleMatcher::Or(rules) => {
            rules.iter().try_for_each(check_matcher)
        }
        RuleMatcher::Not(rule) => check_matcher(rule),
        _ => Ok(()),
    }
}

/// Parses `host`, `host:port`, `[v6]:port`, a bare IPv6 address, or
/// `:port`.
pub fn parse_redirect_target(value: &str) -> DomainResult<RedirectTo> {
    let invalid = |message: &str| DomainError::new(REDIRECT_TARGET_INVALID_CODE, message);
    let value = value.trim();
    if value.is_empty() {
        return Err(invalid("redirect target must not be empty"));
    }
    let port = |text: &str| match text.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(invalid("redirect port must be 1-65535")),
    };
    if let Some(rest) = value.strip_prefix(':') {
        if !rest.contains(':') {
            return Ok(RedirectTo {
                host: RedirectHost::Keep,
                port: Some(port(rest)?),
            });
        }
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(RedirectTo {
            host: RedirectHost::Ip(ip),
            port: None,
        });
    }
    if let Some(rest) = value.strip_prefix('[') {
        let (address, after) = rest
            .split_once(']')
            .ok_or_else(|| invalid("redirect IPv6 target must close its bracket"))?;
        let ip = address
            .parse::<IpAddr>()
            .ok()
            .filter(IpAddr::is_ipv6)
            .ok_or_else(|| invalid("redirect target in brackets must be an IPv6 address"))?;
        let port = match after {
            "" => None,
            _ => Some(port(after.strip_prefix(':').ok_or_else(|| {
                invalid("redirect IPv6 target must be [address] or [address]:port")
            })?)?),
        };
        return Ok(RedirectTo {
            host: RedirectHost::Ip(ip),
            port,
        });
    }
    let (host, port) = match value.rsplit_once(':') {
        Some((host, text)) => (host, Some(port(text)?)),
        None => (value, None),
    };
    let host = match host.parse::<IpAddr>() {
        Ok(ip @ IpAddr::V4(_)) => RedirectHost::Ip(ip),
        Ok(IpAddr::V6(_)) => {
            return Err(invalid("redirect IPv6 target with a port needs brackets"))
        }
        Err(_) => RedirectHost::Domain(
            normalize_rule_domain(host)
                .map_err(|_| invalid("redirect target must be an address or a domain"))?,
        ),
    };
    Ok(RedirectTo { host, port })
}
