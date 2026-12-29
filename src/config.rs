//! Configuration loading and validation.
//!
//! All configuration is validated before the server opens stdio or connects to
//! any host. Environment variables are read only by the application entry
//! point (`main.rs`), which passes values here as parameters.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;

use crate::error::Error;
use crate::limits;

/// Environment variable holding the configuration file path.
pub const ENV_CONFIG: &str = "WINHOST_MCP_CONFIG";
/// Environment variable enabling arbitrary PowerShell execution.
pub const ENV_ALLOW_EXECUTION: &str = "WINHOST_MCP_ALLOW_EXECUTION";
/// Environment variable enabling unlisted (dynamic FQDN) targets.
pub const ENV_ALLOW_UNLISTED_TARGETS: &str = "WINHOST_MCP_ALLOW_UNLISTED_TARGETS";

/// Transport scheme for a WinRM connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Http,
    Https,
}

impl Transport {
    pub fn default_port(self) -> u16 {
        match self {
            Transport::Http => limits::DEFAULT_HTTP_PORT,
            Transport::Https => limits::DEFAULT_HTTPS_PORT,
        }
    }

    fn parse(value: &str, field: &'static str) -> Result<Self, Error> {
        match value {
            "http" => Ok(Transport::Http),
            "https" => Ok(Transport::Https),
            other => Err(Error::InvalidConfig {
                reason: format!("{field} must be \"http\" or \"https\", not \"{other}\""),
            }),
        }
    }
}

/// One configured inventory target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetConfig {
    /// Canonical lowercase FQDN.
    pub host: String,
    pub transport: Transport,
    pub port: u16,
    /// WSMan endpoint path (default `/wsman`).
    pub endpoint: String,
    /// Optional override of the PowerShell endpoint resource URI.
    pub power_shell_endpoint: Option<String>,
}

/// Operator-configurable deadlines, bounded by fixed ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub diagnostic_deadline: Duration,
    pub execution_deadline: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            diagnostic_deadline: limits::DEFAULT_DIAGNOSTIC_DEADLINE,
            execution_deadline: limits::DEFAULT_EXECUTION_DEADLINE,
        }
    }
}

impl Limits {
    fn clamp_secs(value: u64, field: &'static str) -> Result<Duration, Error> {
        if value == 0 {
            return Err(Error::InvalidConfig {
                reason: format!("{field} must be at least 1 second"),
            });
        }
        if value > limits::MAX_CONFIGURED_DEADLINE.as_secs() {
            return Err(Error::InvalidConfig {
                reason: format!(
                    "{field} must not exceed {} seconds",
                    limits::MAX_CONFIGURED_DEADLINE.as_secs()
                ),
            });
        }
        Ok(Duration::from_secs(value))
    }
}

/// Optional default endpoint settings applied to targets and dynamic hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointDefaults {
    pub transport: Transport,
    pub port: u16,
}

impl Default for EndpointDefaults {
    fn default() -> Self {
        Self {
            transport: Transport::Http,
            port: limits::DEFAULT_HTTP_PORT,
        }
    }
}

/// Fully validated server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Alias (lowercased) to target.
    pub targets: BTreeMap<String, TargetConfig>,
    pub limits: Limits,
    pub defaults: EndpointDefaults,
    pub allow_execution: bool,
    pub allow_unlisted_targets: bool,
}

impl Config {
    /// Resolve a tool-call `target` value to a concrete target configuration.
    ///
    /// Resolution is: exact inventory alias first; then, only when unlisted
    /// targets are enabled, the value as a normalized FQDN using the default
    /// endpoint settings. Unknown values are rejected otherwise.
    pub fn resolve_target(&self, name: &str) -> Result<TargetConfig, Error> {
        let normalized = name.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(Error::InvalidParameter {
                name: "target",
                reason: "must not be empty".into(),
            });
        }
        if let Some(target) = self.targets.get(&normalized) {
            return Ok(target.clone());
        }
        if self.allow_unlisted_targets {
            let host = normalize_fqdn(&normalized).map_err(|reason| Error::InvalidParameter {
                name: "target",
                reason,
            })?;
            return Ok(TargetConfig {
                host,
                transport: self.defaults.transport,
                port: self.defaults.port,
                endpoint: limits::WS_MAN_PATH.to_string(),
                power_shell_endpoint: None,
            });
        }
        Err(Error::TargetNotAllowed { alias: normalized })
    }
}

// ---------------------------------------------------------------------------
// Deserialization inputs (TOML file and CLI/env sources)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TargetsFile {
    #[serde(default)]
    targets: BTreeMap<String, TargetEntry>,
    #[serde(default)]
    limits: LimitsEntry,
    #[serde(default)]
    defaults: DefaultsEntry,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TargetEntry {
    host: String,
    transport: Option<String>,
    port: Option<u16>,
    endpoint: Option<String>,
    power_shell_endpoint: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsEntry {
    diagnostic_deadline_secs: Option<u64>,
    execution_deadline_secs: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultsEntry {
    transport: Option<String>,
    port: Option<u16>,
}

/// Parse a strict boolean accepting only `true`/`false` (case-insensitive).
pub fn parse_bool(name: &'static str, value: &str) -> Result<bool, Error> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(Error::InvalidBoolean {
            name,
            value: other.into(),
        }),
    }
}

/// Merge CLI and environment boolean sources: an explicit CLI value wins; a
/// present environment value is next; absence yields `false`.
pub fn prefer_cli_bool(
    name: &'static str,
    cli: Option<bool>,
    env: Option<&str>,
) -> Result<bool, Error> {
    match (cli, env) {
        (Some(value), _) => Ok(value),
        (None, Some(raw)) => parse_bool(name, raw),
        (None, None) => Ok(false),
    }
}

/// Canonicalize a hostname to a normalized FQDN or explain why it is not one.
///
/// Rejects URLs, IP literals, credentials, paths, ports, empty and malformed
/// labels. Returns the lowercase FQDN.
pub fn normalize_fqdn(input: &str) -> Result<String, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("target must not be empty".into());
    }
    if trimmed.len() > limits::MAX_HOSTNAME_LEN {
        return Err(format!(
            "target exceeds the maximum length of {} characters",
            limits::MAX_HOSTNAME_LEN
        ));
    }
    // Reject anything that looks like a URL, credentials, path, port, or
    // address family rather than a bare FQDN.
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains(':')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return Err(format!(
            "target \"{trimmed}\" must be a bare FQDN without scheme, credentials, path, port, or address syntax"
        ));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lowered.split('.').collect();
    if labels.len() < 2 {
        return Err(format!(
            "target \"{lowered}\" must be a fully qualified domain name with at least two labels"
        ));
    }
    for label in &labels {
        if label.is_empty() {
            return Err(format!("target \"{lowered}\" contains an empty label"));
        }
        if label.len() > 63 {
            return Err(format!(
                "target \"{lowered}\" contains a label longer than 63 characters"
            ));
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            // All-digit final label would look like an IPv4 address; the
            // charset check plus the explicit rejection below covers it.
            return Err(format!(
                "target \"{lowered}\" contains characters outside letters, digits, hyphens, and underscores"
            ));
        }
        if !label
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
            || !label
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            return Err(format!(
                "target \"{lowered}\" has a label starting or ending with a hyphen or underscore"
            ));
        }
    }
    if labels
        .iter()
        .all(|label| label.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(format!(
            "target \"{lowered}\" looks like an IP address; only hostnames are accepted"
        ));
    }
    Ok(lowered)
}

impl Config {
    /// Build configuration from already-validated sources. `file` is the raw
    /// parsed [`TargetsFile`]; flags come from the CLI/env merge.
    pub(crate) fn from_parts(
        file: TargetsFile,
        allow_execution: bool,
        allow_unlisted_targets: bool,
    ) -> Result<Self, Error> {
        let defaults = Self::build_defaults(&file.defaults)?;
        let limits = Self::build_limits(&file.limits)?;
        let targets = Self::build_targets(file.targets, defaults)?;

        Ok(Self {
            targets,
            limits,
            defaults,
            allow_execution,
            allow_unlisted_targets,
        })
    }

    /// Parse and validate a configuration file body.
    pub fn from_file_body(path: &str, body: &str) -> Result<Self, Error> {
        let file: TargetsFile = toml::from_str(body).map_err(|error| Error::ConfigParse {
            path: path.to_string(),
            reason: error.to_string(),
        })?;
        Self::from_parts(file, false, false)
    }

    /// Read, parse, and validate a configuration file from disk.
    pub fn from_file(path: &str) -> Result<Self, Error> {
        let body = std::fs::read_to_string(path).map_err(|_| Error::ConfigRead {
            path: path.to_string(),
        })?;
        Self::from_file_body(path, &body)
    }

    fn build_defaults(entry: &DefaultsEntry) -> Result<EndpointDefaults, Error> {
        let mut defaults = EndpointDefaults::default();
        if let Some(transport) = &entry.transport {
            defaults.transport = Transport::parse(transport, "defaults.transport")?;
        }
        defaults.port = match entry.port {
            Some(port) => {
                if port == 0 {
                    return Err(Error::InvalidConfig {
                        reason: "defaults.port must not be 0".into(),
                    });
                }
                port
            }
            None => defaults.transport.default_port(),
        };
        Ok(defaults)
    }

    fn build_limits(entry: &LimitsEntry) -> Result<Limits, Error> {
        Ok(Limits {
            diagnostic_deadline: entry
                .diagnostic_deadline_secs
                .map(|v| Limits::clamp_secs(v, "limits.diagnostic_deadline_secs"))
                .transpose()?
                .unwrap_or(limits::DEFAULT_DIAGNOSTIC_DEADLINE),
            execution_deadline: entry
                .execution_deadline_secs
                .map(|v| Limits::clamp_secs(v, "limits.execution_deadline_secs"))
                .transpose()?
                .unwrap_or(limits::DEFAULT_EXECUTION_DEADLINE),
        })
    }

    fn build_targets(
        entries: BTreeMap<String, TargetEntry>,
        defaults: EndpointDefaults,
    ) -> Result<BTreeMap<String, TargetConfig>, Error> {
        let mut targets: BTreeMap<String, TargetConfig> = BTreeMap::new();
        let mut seen_hosts: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (alias, entry) in entries {
            let key = alias.trim().to_ascii_lowercase();
            if key.is_empty() {
                return Err(Error::InvalidConfig {
                    reason: "target alias must not be empty".into(),
                });
            }
            if targets.contains_key(&key) {
                return Err(Error::InvalidConfig {
                    reason: format!("duplicate target alias after case normalization: {key}"),
                });
            }
            let host = normalize_fqdn(&entry.host).map_err(|reason| Error::InvalidConfig {
                reason: format!("target {alias}: {reason}"),
            })?;
            let transport = match &entry.transport {
                Some(raw) => Transport::parse(raw, "transport")?,
                None => defaults.transport,
            };
            let port = match entry.port {
                Some(port) => {
                    if port == 0 {
                        return Err(Error::InvalidConfig {
                            reason: format!("target {alias}: port must not be 0"),
                        });
                    }
                    port
                }
                None => transport.default_port(),
            };
            let endpoint = match &entry.endpoint {
                Some(path) => {
                    if !path.starts_with('/') || path.len() < 2 {
                        return Err(Error::InvalidConfig {
                            reason: format!(
                                "target {alias}: endpoint must be an absolute path starting with /"
                            ),
                        });
                    }
                    path.trim_end_matches('/').to_string()
                }
                None => limits::WS_MAN_PATH.to_string(),
            };
            let power_shell_endpoint = entry
                .power_shell_endpoint
                .map(|uri| uri.trim().to_string())
                .filter(|uri| !uri.is_empty());
            // Reject all collision forms before inserting: two entries
            // sharing one host, an alias equal to an existing host, and a
            // host equal to an existing alias are ambiguous on resolution.
            if seen_hosts.contains(&host) || targets.contains_key(&host) {
                return Err(Error::TargetCollision { alias, host });
            }
            if seen_hosts.contains(&key) {
                return Err(Error::TargetCollision { alias, host });
            }
            seen_hosts.insert(host.clone());
            let target = TargetConfig {
                host,
                transport,
                port,
                endpoint,
                power_shell_endpoint,
            };
            targets.insert(key, target);
        }
        Ok(targets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(body: &str) -> Result<Config, Error> {
        Config::from_file_body("test.toml", body)
    }

    #[test]
    fn parses_minimal_file_with_defaults() {
        let cfg = config("[targets.alpha]\nhost = \"ALPHA01.Corp.Example.COM\"\n").unwrap();
        let target = cfg.resolve_target("alpha").unwrap();
        assert_eq!(target.host, "alpha01.corp.example.com");
        assert_eq!(target.transport, Transport::Http);
        assert_eq!(target.port, 5985);
        assert_eq!(target.endpoint, "/wsman");
        assert!(!cfg.allow_execution);
        assert!(!cfg.allow_unlisted_targets);
    }

    #[test]
    fn empty_inventory_is_allowed() {
        let cfg = config("").unwrap();
        assert!(cfg.targets.is_empty());
        // Resolution without unlisted targets fails closed.
        assert!(matches!(
            cfg.resolve_target("anything.example.com"),
            Err(Error::TargetNotAllowed { .. })
        ));
    }

    #[test]
    fn unlisted_targets_resolved_as_fqdn_with_defaults() {
        let cfg = config("").unwrap().clone_with_flags(false, true);
        let target = cfg.resolve_target("Host01.Corp.Example.COM").unwrap();
        assert_eq!(target.host, "host01.corp.example.com");
        assert_eq!(target.transport, cfg.defaults.transport);
    }

    impl Config {
        fn clone_with_flags(self, allow_execution: bool, allow_unlisted: bool) -> Self {
            Self {
                allow_execution,
                allow_unlisted_targets: allow_unlisted,
                ..self
            }
        }
    }

    #[test]
    fn unlisted_targets_disabled_rejects_dynamic_fqdn() {
        let cfg = config("").unwrap();
        let err = cfg.resolve_target("host01.corp.example.com").unwrap_err();
        assert!(matches!(err, Error::TargetNotAllowed { .. }));
    }

    #[test]
    fn https_target_uses_5986_default() {
        let cfg =
            config("[targets.alpha]\nhost = \"a.example.com\"\ntransport = \"https\"\n").unwrap();
        assert_eq!(cfg.resolve_target("alpha").unwrap().port, 5986);
    }

    #[test]
    fn default_endpoint_settings_apply_to_targets() {
        let cfg = config(
            "[defaults]\ntransport = \"https\"\n[targets.alpha]\nhost = \"a.example.com\"\n",
        )
        .unwrap();
        let target = cfg.resolve_target("alpha").unwrap();
        assert_eq!(target.transport, Transport::Https);
        assert_eq!(target.port, 5986);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let err = config("[targets.alpha]\nhost = \"a.example.com\"\ntypo = 1\n").unwrap_err();
        assert!(matches!(err, Error::ConfigParse { .. }));
    }

    #[test]
    fn malformed_booleans_rejected() {
        assert!(parse_bool(ENV_ALLOW_EXECUTION, "1").is_err());
        assert!(parse_bool(ENV_ALLOW_EXECUTION, "yes").is_err());
        assert!(parse_bool(ENV_ALLOW_EXECUTION, "TRUE").unwrap());
        assert!(parse_bool(ENV_ALLOW_EXECUTION, "False").is_ok_and(|v| !v));
        assert!(parse_bool(ENV_ALLOW_EXECUTION, "").is_err());
    }

    #[test]
    fn cli_false_overrides_env_true() {
        let value = prefer_cli_bool(ENV_ALLOW_EXECUTION, Some(false), Some("true")).unwrap();
        assert!(!value);
        let value = prefer_cli_bool(ENV_ALLOW_EXECUTION, None, Some("true")).unwrap();
        assert!(value);
        let value = prefer_cli_bool(ENV_ALLOW_EXECUTION, None, None).unwrap();
        assert!(!value);
        assert!(prefer_cli_bool(ENV_ALLOW_EXECUTION, None, Some("maybe")).is_err());
    }

    #[test]
    fn fqdn_normalization_rejects_non_hostnames() {
        for bad in [
            "",
            "http://a.example.com",
            "a.example.com/wsman",
            "user:pass@a.example.com",
            "a.example.com:5985",
            "192.168.1.10",
            "[::1]",
            "localhost",
            "-bad.example.com",
            "a..example.com",
            "a_b-.example.com",
        ] {
            assert!(
                normalize_fqdn(bad).is_err(),
                "expected rejection of {bad:?}"
            );
        }
        assert_eq!(
            normalize_fqdn("HOST01.Corp.Example.COM").unwrap(),
            "host01.corp.example.com"
        );
    }

    #[test]
    fn case_folded_duplicate_aliases_are_invalid_config() {
        let error = config(
            "[targets.A]\nhost = \"a.example.com\"\n[targets.a]\nhost = \"b.example.com\"\n",
        )
        .unwrap_err();
        assert!(matches!(error, Error::InvalidConfig { .. }));
    }

    #[test]
    fn target_collisions_are_rejected() {
        // Two entries sharing one host (case-insensitively).
        let err = config(
            "[targets.a]\nhost = \"same.example.com\"\n[targets.b]\nhost = \"SAME.example.com\"\n",
        )
        .unwrap_err();
        assert!(matches!(err, Error::TargetCollision { .. }));
        // Alias equal to an earlier entry's host is ambiguous.
        let err = config(
            "[targets.x]\nhost = \"host01.corp.example.com\"\n[targets.\"host01.corp.example.com\"]\nhost = \"y.example.com\"\n",
        )
        .unwrap_err();
        assert!(matches!(err, Error::TargetCollision { .. }));
        // Host equal to an earlier entry's alias is equally ambiguous.
        let err = config(
            "[targets.\"srv.corp.example.com\"]\nhost = \"other.example.com\"\n[targets.zz]\nhost = \"SRV.Corp.Example.com\"\n",
        )
        .unwrap_err();
        assert!(matches!(err, Error::TargetCollision { .. }));
    }

    #[test]
    fn deadline_limits_are_bounded() {
        let cfg = config("[limits]\ndiagnostic_deadline_secs = 301\n").unwrap_err();
        assert!(matches!(cfg, Error::InvalidConfig { .. }));
        let cfg = config("[limits]\nexecution_deadline_secs = 0\n").unwrap_err();
        assert!(matches!(cfg, Error::InvalidConfig { .. }));
        let cfg = config("[limits]\ndiagnostic_deadline_secs = 300\n").unwrap();
        assert_eq!(cfg.limits.diagnostic_deadline, Duration::from_secs(300));
    }

    #[test]
    fn empty_and_malformed_entries_rejected() {
        assert!(config("[targets.\"\"]\nhost = \"a.example.com\"\n").is_err());
        assert!(config("[targets.bad]\nhost = \"not a host\"\n").is_err());
        assert!(config("[targets.bad]\nhost = \"\"\n").is_err());
    }
}
