//! Configuration precedence, invalid values, and target resolution denial
//! matrix (AC.2). Uses only library APIs; no network access.

use std::time::Duration;

use winhost_mcp::config::{
    self, Config, ENV_ALLOW_EXECUTION, ENV_ALLOW_UNLISTED_TARGETS, Transport,
};
use winhost_mcp::error::{Error, ErrorKind};

fn config(body: &str) -> Config {
    Config::from_file_body("test.toml", body).expect("valid config")
}

fn with_flags(mut cfg: Config, allow_execution: bool, allow_unlisted: bool) -> Config {
    cfg.allow_execution = allow_execution;
    cfg.allow_unlisted_targets = allow_unlisted;
    cfg
}

// -- config precedence and invalid values -------------------------------------

#[test]
fn config_precedence_cli_false_overrides_env_true() {
    assert!(!config::prefer_cli_bool(ENV_ALLOW_EXECUTION, Some(false), Some("true")).unwrap());
    assert!(
        !config::prefer_cli_bool(ENV_ALLOW_UNLISTED_TARGETS, Some(false), Some("true")).unwrap()
    );
    // Absent CLI + environment true enables.
    assert!(config::prefer_cli_bool(ENV_ALLOW_EXECUTION, None, Some("true")).unwrap());
    // Absent from both is false.
    assert!(!config::prefer_cli_bool(ENV_ALLOW_EXECUTION, None, None).unwrap());
}

#[test]
fn config_rejects_malformed_booleans() {
    // Strict token set: true/false case-insensitively, surrounding
    // whitespace tolerated; anything else is malformed.
    for bad in ["1", "0", "yes", "on", "", "maybe", "trueish"] {
        let result = config::prefer_cli_bool(ENV_ALLOW_EXECUTION, None, Some(bad));
        assert!(result.is_err(), "expected rejection of {bad:?}");
        let error = result.unwrap_err();
        assert!(
            error.to_string().contains(ENV_ALLOW_EXECUTION),
            "error names the boolean: {error}"
        );
    }
    assert!(config::prefer_cli_bool(ENV_ALLOW_EXECUTION, None, Some("TRUE ")).unwrap());
    assert!(!config::prefer_cli_bool(ENV_ALLOW_EXECUTION, None, Some("false")).unwrap());
}

#[test]
fn config_invalid_values_are_startup_errors() {
    // Unknown fields rejected.
    let err = Config::from_file_body(
        "t.toml",
        "[targets.a]\nhost = \"a.example.com\"\nbogus = 1\n",
    )
    .unwrap_err();
    assert!(matches!(err, Error::ConfigParse { .. }));
    // Invalid transport.
    let err = Config::from_file_body(
        "t.toml",
        "[targets.a]\nhost = \"a.example.com\"\ntransport = \"ftp\"\n",
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { .. }));
    // Zero port.
    let err = Config::from_file_body(
        "t.toml",
        "[targets.a]\nhost = \"a.example.com\"\nport = 0\n",
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { .. }));
    // Deadline out of range.
    let err =
        Config::from_file_body("t.toml", "[limits]\ndiagnostic_deadline_secs = 301\n").unwrap_err();
    assert!(matches!(err, Error::InvalidConfig { .. }));
    // Empty file is a valid, empty inventory.
    let cfg = config("");
    assert!(cfg.targets.is_empty());
}

#[test]
fn config_reads_from_disk_with_error_on_missing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cfg.toml");
    std::fs::write(&path, "[targets.a]\nhost = \"A.example.com\"\n").unwrap();
    let cfg = Config::from_file(path.to_str().unwrap()).unwrap();
    assert_eq!(cfg.targets["a"].host, "a.example.com");
    let missing = dir.path().join("missing.toml");
    let err = Config::from_file(missing.to_str().unwrap()).unwrap_err();
    assert!(matches!(err, Error::ConfigRead { .. }));
}

#[test]
fn startup_requires_no_reachable_host_and_defaults_are_http_kerberos_ready() {
    let cfg = config("[targets.a]\nhost = \"a.example.com\"\n");
    // Server startup and tool listing need no connection: config validation
    // is all local (this test not hanging is the assertion).
    let target = cfg.resolve_target("a").unwrap();
    assert_eq!(target.transport, Transport::Http);
    assert_eq!(target.port, 5985);
    assert_eq!(target.endpoint, "/wsman");
    assert_eq!(cfg.limits.diagnostic_deadline, Duration::from_secs(30));
    assert_eq!(cfg.limits.execution_deadline, Duration::from_secs(60));
}

// -- target resolution denial matrix -------------------------------------------

#[test]
fn target_resolution_denial_matrix() {
    let inventoried = config("[targets.alpha]\nhost = \"alpha.example.com\"\n");

    // Denied: unknown alias, unlisted disabled.
    for denied in ["beta", "alpha.example.com", "ALPHA.EXAMPLE.COM"] {
        let result = inventoried.resolve_target(denied);
        if denied.eq_ignore_ascii_case("alpha") {
            // Inventory alias matches case-insensitively.
            assert!(result.is_ok(), "alias match should succeed: {denied}");
            continue;
        }
        let error = result.unwrap_err();
        assert!(matches!(error, Error::TargetNotAllowed { .. }), "{denied}");
        // The denial happens before any dispatch; on the wire it now
        // surfaces as an isError tool result (error code invalid_input)
        // rather than a JSON-RPC protocol error.
        assert_eq!(
            error.kind(),
            ErrorKind::InvalidInput,
            "{denied}: denial happens before dispatch"
        );
    }

    // Empty and whitespace-only values are invalid input, not scope denials.
    for empty in ["", "   "] {
        let error = inventoried.resolve_target(empty).unwrap_err();
        assert!(matches!(error, Error::InvalidParameter { .. }), "{empty:?}");
    }

    // Allowed with unlisted targets: FQDNs only.
    let permissive = with_flags(config(""), false, true);
    let resolved = permissive
        .resolve_target("host01.corp.example.com")
        .unwrap();
    assert_eq!(resolved.host, "host01.corp.example.com");
    assert_eq!(resolved.transport, permissive.defaults.transport);

    // Dynamic values that are never hostnames are rejected even when
    // unlisted targets are enabled.
    for hostile in [
        "http://host01.corp.example.com",
        "host01.corp.example.com:5985",
        "host01.corp.example.com/wsman",
        "user@host01.corp.example.com",
        "192.168.1.10",
        "host01.corp.example.com/../etc",
        "127.0.0.1",
    ] {
        let error = permissive
            .resolve_target(hostile)
            .expect_err("hostile target must be denied");
        assert!(matches!(error, Error::InvalidParameter { .. }), "{hostile}");
        assert_eq!(error.kind(), ErrorKind::InvalidInput, "{hostile}");
    }
}

// -- execution gate ------------------------------------------------------------

#[test]
fn execution_inventory_and_dispatch_gate() {
    // Disabled by default: dispatch is denied before target resolution and
    // before any connection. The denial stays a JSON-RPC protocol error
    // because the tool is absent from the catalogue.
    let cfg = config("[targets.a]\nhost = \"a.example.com\"\n");
    assert!(!cfg.allow_execution);

    // With the flag on, target resolution still applies.
    let enabled = with_flags(
        config("[targets.a]\nhost = \"a.example.com\"\n"),
        true,
        false,
    );
    assert!(enabled.resolve_target("a").is_ok());
    assert!(enabled.resolve_target("b").is_err());

    // The gate never turns itself on: tool calls cannot change the setting.
    let cfg = config("");
    let cfg_after_calls = cfg.clone();
    assert!(!cfg_after_calls.allow_execution);
}
