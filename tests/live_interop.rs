//! Opt-in live interoperability tests (AC.1). These never run by default:
//! each is `#[ignore]`d and requires an explicitly supplied target FQDN via
//! `WINHOST_LIVE_TARGET` (no default host is ever compiled in), a valid
//! externally managed Kerberos ticket cache, and network reachability to the
//! designated lab host. Run with:
//!
//! ```text
//! WINHOST_LIVE_TARGET=host.example.domain \
//!   cargo test --test live_interop -- --ignored --test-threads=1
//! ```
//!
//! Remote content is untrusted: assertions check shape and observed
//! identity, never specific remote values. No tickets, tokens, or packet
//! payloads are printed or logged; the protection observation is the
//! client-side presence of an `HTTP/<host>` service ticket after a
//! successful sealed exchange.

#![allow(dead_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;
use winhost_mcp::backend::adapter::{ParamValue, PipelineKind};
use winhost_mcp::backend::psrp::PsrpTransport;
use winhost_mcp::backend::runtime::{OperationRunner, OperationSpec};
use winhost_mcp::config::TargetConfig;
use winhost_mcp::config::Transport as WireTransport;
use winhost_mcp::response::ExecutionState;
use winhost_mcp::tools::diagnostics as diag;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(120);

fn live_target() -> String {
    match std::env::var("WINHOST_LIVE_TARGET") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_string(),
        _ => panic!(
            "live tests require WINHOST_LIVE_TARGET=<fqdn>; \
             no default host is ever compiled in"
        ),
    }
}

fn live_target_config() -> TargetConfig {
    TargetConfig {
        host: live_target(),
        transport: WireTransport::Http,
        port: 5985,
        endpoint: "/wsman".into(),
        power_shell_endpoint: None,
    }
}

fn runner() -> Arc<OperationRunner<PsrpTransport>> {
    Arc::new(OperationRunner::new(
        Arc::new(PsrpTransport::new()),
        Arc::new(winhost_mcp::backend::admission::OperationGate::new()),
    ))
}

/// Run one diagnostic script against the live target and return the verdict.
async fn run_script(
    runner: &OperationRunner<PsrpTransport>,
    script: String,
    parameters: Vec<(String, ParamValue)>,
    kind: PipelineKind,
    deadline: Duration,
) -> winhost_mcp::backend::runtime::RunVerdict {
    let spec = OperationSpec {
        request_id: format!("live-{}", uuid::Uuid::new_v4()),
        target: live_target_config(),
        kind,
        script,
        parameters,
        deadline,
    };
    runner.run(spec, CancellationToken::new()).await
}

/// Stream JSON of one verdict for nonsecret inspection (shape fields only).
fn summarize(verdict: &winhost_mcp::backend::runtime::RunVerdict) -> String {
    match verdict {
        winhost_mcp::backend::runtime::RunVerdict::Terminal(outcome) => format!(
            "terminal state={:?} output={} errors={} warnings={}",
            outcome.state,
            outcome.streams.output.len(),
            outcome.streams.error.len(),
            outcome.streams.warning.len()
        ),
        winhost_mcp::backend::runtime::RunVerdict::Stopped { cause, partial } => format!(
            "stopped cause={cause:?} partial_output={}",
            partial
                .as_ref()
                .map(|o| o.streams.output.len())
                .unwrap_or(0)
        ),
        winhost_mcp::backend::runtime::RunVerdict::Uncertain { cause } => {
            format!("uncertain cause={cause:?}")
        }
        winhost_mcp::backend::runtime::RunVerdict::TransportFailed(error) => {
            format!("transport_failed code={}", error.kind().code())
        }
    }
}

// -- identity over strict Kerberos ---------------------------------------------

#[tokio::test]
#[ignore = "live: requires WINHOST_LIVE_TARGET, Kerberos ticket, and lab host reachability"]
async fn live_kerberos_linux_identity() {
    let runner = runner();
    let started = Instant::now();
    let verdict = run_script(
        &runner,
        diag::GET_TARGET_INFO.to_string(),
        vec![],
        PipelineKind::Diagnostic,
        CONNECT_TIMEOUT,
    )
    .await;
    println!("identity verdict: {}", summarize(&verdict));
    let outcome = match verdict {
        winhost_mcp::backend::runtime::RunVerdict::Terminal(outcome) => outcome,
        other => panic!("expected terminal outcome, got: {}", summarize(&other)),
    };
    assert_eq!(outcome.state, ExecutionState::Completed);
    assert!(
        outcome.streams.error.is_empty(),
        "identity query must not produce nonterminating errors"
    );
    let object = outcome.streams.output.first().cloned().expect("one object");
    // Observed identity: the remote hostname must be present and must not be
    // empty; OS fields present with string shape.
    let hostname = object["observed_hostname"].as_str().expect("hostname");
    assert!(!hostname.trim().is_empty(), "observed hostname non-empty");
    assert!(
        object["os_caption"].as_str().is_some_and(|s| !s.is_empty()),
        "os caption present"
    );
    assert!(
        object["powershell_version"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "powershell version present"
    );
    println!(
        "live identity OK in {}ms (host observed as {:?})",
        started.elapsed().as_millis(),
        hostname
    );
}

// -- independent protection observation ---------------------------------------

/// After a successful strict-Kerberos exchange, the client-side ticket cache
/// must hold an `HTTP/<host>` service ticket: independent, nonsecret evidence
/// that Kerberos (not a fallback) authenticated the session, acquired for the
/// exact SPN the adapter builds.
#[tokio::test]
#[ignore = "live: requires WINHOST_LIVE_TARGET, Kerberos ticket, and lab host reachability"]
async fn live_http_protection_contract() {
    let runner = runner();
    let target = live_target();
    let verdict = run_script(
        &runner,
        diag::GET_TARGET_INFO.to_string(),
        vec![],
        PipelineKind::Diagnostic,
        CONNECT_TIMEOUT,
    )
    .await;
    assert!(
        matches!(
            verdict,
            winhost_mcp::backend::runtime::RunVerdict::Terminal(ref o) if o.state == ExecutionState::Completed
        ),
        "sealed HTTP exchange must complete: {}",
        summarize(&verdict)
    );

    // Client-side observation: the service ticket for HTTP/<host> exists.
    let output = std::process::Command::new("klist")
        .output()
        .expect("klist available on the live host");
    let cache = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    let host_lower = target.to_ascii_lowercase();
    assert!(
        cache.contains(&format!("http/{host_lower}")),
        "client ticket cache must hold HTTP/{target} service ticket after the \
         exchange; klist output (principal names only) did not contain it"
    );
    println!("protection contract OK: HTTP/{target} service ticket present");
}

// -- bounded event query --------------------------------------------------------

#[tokio::test]
#[ignore = "live: requires WINHOST_LIVE_TARGET, Kerberos ticket, and lab host reachability"]
async fn live_event_query_system_channel() {
    let runner = runner();
    let verdict = run_script(
        &runner,
        diag::QUERY_EVENT_LOGS.to_string(),
        vec![
            (
                "Channel".to_string(),
                ParamValue::Text("System".to_string()),
            ),
            ("MaxEvents".to_string(), ParamValue::Integer(10)),
        ],
        PipelineKind::Diagnostic,
        CONNECT_TIMEOUT,
    )
    .await;
    println!("event verdict: {}", summarize(&verdict));
    let outcome = match verdict {
        winhost_mcp::backend::runtime::RunVerdict::Terminal(outcome) => outcome,
        other => panic!("expected terminal outcome, got: {}", summarize(&other)),
    };
    assert_eq!(outcome.state, ExecutionState::Completed);
    // Either records came back or the channel legitimately had no matches in
    // scope; both are honest terminal completions with no error stream noise.
    assert!(
        outcome.streams.error.is_empty(),
        "event query must not produce nonterminating errors"
    );
    let records = &outcome.streams.output;
    assert!(records.len() <= 11, "bounded at requested 10 (+ probe)");
    for record in records {
        // Shape, not content: each record carries the projected fields.
        assert!(
            record.get("time_utc").is_some() && record.get("id").is_some(),
            "event record projection: {record}"
        );
    }
    println!("event query OK: {} records (bounded)", records.len());
}

// -- representative diagnostic coverage ---------------------------------------

/// One catalog case: tool name, fixed script, and typed parameters.
type CatalogCase<'a> = (&'a str, String, Vec<(String, ParamValue)>);

/// Run a representative subset of the diagnostic catalog; every tool must
/// either complete cleanly or surface a documented capability error — never a
/// silent success with fabricated data, never a hang.
#[tokio::test]
#[ignore = "live: requires WINHOST_LIVE_TARGET, Kerberos ticket, and lab host reachability"]
async fn live_diagnostic_catalog_representative() {
    let runner = runner();
    let cases: Vec<CatalogCase> = vec![
        ("get_system_info", diag::GET_SYSTEM_INFO.to_string(), vec![]),
        (
            "list_services",
            diag::LIST_SERVICES.to_string(),
            vec![("Limit".to_string(), ParamValue::Integer(10))],
        ),
        (
            "list_processes",
            diag::LIST_PROCESSES.to_string(),
            vec![("Limit".to_string(), ParamValue::Integer(10))],
        ),
        (
            "get_disk_usage",
            diag::GET_DISK_USAGE.to_string(),
            vec![("Limit".to_string(), ParamValue::Integer(10))],
        ),
        (
            "get_network_adapters",
            diag::GET_NETWORK_ADAPTERS.to_string(),
            vec![("Limit".to_string(), ParamValue::Integer(10))],
        ),
        (
            "get_installed_updates",
            diag::GET_INSTALLED_UPDATES.to_string(),
            vec![("Limit".to_string(), ParamValue::Integer(10))],
        ),
        (
            "get_performance_counters",
            diag::GET_PERFORMANCE_COUNTERS.to_string(),
            vec![
                (
                    "Paths".to_string(),
                    ParamValue::List(vec![ParamValue::Text(
                        "\\Processor(_Total)\\% Processor Time".to_string(),
                    )]),
                ),
                ("SampleCount".to_string(), ParamValue::Integer(2)),
                ("IntervalSeconds".to_string(), ParamValue::Integer(1)),
            ],
        ),
    ];
    let mut unavailable: Vec<&str> = Vec::new();
    for (name, script, parameters) in cases {
        let verdict = run_script(
            &runner,
            script,
            parameters,
            PipelineKind::Diagnostic,
            CONNECT_TIMEOUT,
        )
        .await;
        match &verdict {
            winhost_mcp::backend::runtime::RunVerdict::Terminal(outcome)
                if outcome.state == ExecutionState::Completed =>
            {
                println!("{name}: OK ({} records)", outcome.streams.output.len());
            }
            winhost_mcp::backend::runtime::RunVerdict::TransportFailed(error)
                if error.kind().code() == "target_unavailable" =>
            {
                // Documented capability error (e.g. cmdlet absent on this
                // endpoint) — recorded, never silently counted as success.
                unavailable.push(name);
                println!("{name}: unavailable (documented capability error)");
            }
            other => panic!("{name}: unexpected verdict: {}", summarize(other)),
        }
    }
    if !unavailable.is_empty() {
        println!("capability gaps on this endpoint: {unavailable:?}");
    }
}

// -- real remote cancellation ---------------------------------------------------

/// A long sleep is cancelled through the documented stop path and returns as
/// acknowledged-stopped well before its own deadline; the remote side effects
/// of the sleep end with the pipeline (no claim about descendants is made).
#[tokio::test]
#[ignore = "live: requires WINHOST_LIVE_TARGET, Kerberos ticket, and lab host reachability"]
async fn live_cancel_and_close() {
    let runner = runner();
    let cancel = CancellationToken::new();
    let spec = OperationSpec {
        request_id: format!("live-cancel-{}", uuid::Uuid::new_v4()),
        target: live_target_config(),
        kind: PipelineKind::Execution,
        script: "Start-Sleep -Seconds 60; 'finished'".to_string(),
        parameters: vec![],
        deadline: Duration::from_secs(90),
    };
    let task = {
        let runner = runner.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { runner.run(spec, cancel).await })
    };
    // Wait for dispatch, then cancel.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let started = Instant::now();
    cancel.cancel();
    let verdict = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("cancellation completes well within 20s")
        .expect("task joins");
    let elapsed = started.elapsed();
    println!(
        "cancel verdict: {} in {}ms",
        summarize(&verdict),
        elapsed.as_millis()
    );
    match verdict {
        winhost_mcp::backend::runtime::RunVerdict::Stopped { cause, .. } => {
            assert_eq!(
                cause,
                winhost_mcp::backend::runtime::StopCause::ClientCancellation
            );
        }
        winhost_mcp::backend::runtime::RunVerdict::Uncertain { cause } => {
            // A stop that did not reach acknowledgement is reported honestly
            // as uncertain — also an acceptable live outcome for this test.
            assert_eq!(
                cause,
                winhost_mcp::backend::runtime::StopCause::ClientCancellation
            );
        }
        other => panic!("expected stopped/uncertain, got: {}", summarize(&other)),
    }
    assert!(
        elapsed < Duration::from_secs(15),
        "cancellation must return well before the 60s sleep would end"
    );
}

// -- rejection: unreachable host -------------------------------------------------

/// A syntactically valid FQDN that cannot resolve produces a connect-class
/// failure with no authentication fallback and no fabricated output.
#[tokio::test]
#[ignore = "live: requires network egress; verifies rejection behavior"]
async fn live_transport_rejection_unreachable() {
    let runner = runner();
    let spec = OperationSpec {
        request_id: "live-reject".into(),
        target: TargetConfig {
            host: "winhost-mcp-does-not-exist.invalid".into(),
            ..live_target_config()
        },
        kind: PipelineKind::Diagnostic,
        script: diag::GET_TARGET_INFO.to_string(),
        parameters: vec![],
        deadline: Duration::from_secs(30),
    };
    let verdict = runner.run(spec, CancellationToken::new()).await;
    match verdict {
        winhost_mcp::backend::runtime::RunVerdict::TransportFailed(error) => {
            let code = error.kind().code();
            assert!(
                code == "target_unavailable" || code == "auth_failed" || code == "outcome_unknown",
                "unreachable host must fail as unavailable/auth/unknown, got {code}"
            );
            println!("rejection OK: {code}");
        }
        other => panic!("expected transport failure, got: {}", summarize(&other)),
    }
}

// -- cross-call execution isolation (live) ----------------------------------------

/// Authorized harmless sequence: set a uniquely named variable, function, and
/// location in one execution call; the next call observes neither variable
/// nor function and starts at the endpoint-default location. AC.4
/// live_execution_cross_call_isolation, filesystem-free variant.
#[tokio::test]
#[ignore = "live: requires WINHOST_LIVE_TARGET, Kerberos ticket, and lab host reachability"]
async fn live_execution_cross_call_isolation() {
    let runner = runner();
    let marker = format!("winhost_live_{}", uuid::Uuid::new_v4().simple());
    let first = run_script(
        &runner,
        format!(
            "$Global:{marker} = 'set'; \
             function Global:{marker}_fn {{ 'set' }}; \
             Set-Location C:\\; \
             'first-done'"
        ),
        vec![],
        PipelineKind::Execution,
        CONNECT_TIMEOUT,
    )
    .await;
    assert!(
        matches!(
            first,
            winhost_mcp::backend::runtime::RunVerdict::Terminal(ref o) if o.state == ExecutionState::Completed
        ),
        "first execution must complete: {}",
        summarize(&first)
    );

    // Fresh baseline location established by an independent call. The output
    // of `(Get-Location).Path` is a bare string value.
    let baseline = run_script(
        &runner,
        "(Get-Location).Path".to_string(),
        vec![],
        PipelineKind::Execution,
        CONNECT_TIMEOUT,
    )
    .await;
    let baseline_path = match baseline {
        winhost_mcp::backend::runtime::RunVerdict::Terminal(outcome) => {
            assert_eq!(outcome.state, ExecutionState::Completed);
            outcome
                .streams
                .output
                .first()
                .cloned()
                .and_then(|value| value.as_str().map(str::to_string))
                .expect("baseline location string")
        }
        other => panic!("baseline location failed: {}", summarize(&other)),
    };

    // The next call must see neither the variable nor the function, and must
    // start at the endpoint-default location (not C:\).
    let second = run_script(
        &runner,
        format!(
            "[PSCustomObject]@{{ \
               var_present = (Get-Variable -Name '{marker}' -Scope Global -ErrorAction SilentlyContinue) -ne $null; \
               fn_present = (Get-Command -Name '{marker}_fn' -ErrorAction SilentlyContinue) -ne $null; \
               location = (Get-Location).Path \
             }}"
        ),
        vec![],
        PipelineKind::Execution,
        CONNECT_TIMEOUT,
    )
    .await;
    let outcome = match second {
        winhost_mcp::backend::runtime::RunVerdict::Terminal(outcome) => outcome,
        other => panic!("isolation probe failed: {}", summarize(&other)),
    };
    assert_eq!(outcome.state, ExecutionState::Completed);
    let probe = outcome
        .streams
        .output
        .first()
        .cloned()
        .expect("probe object");
    assert_eq!(
        probe["var_present"],
        serde_json::json!(false),
        "variable leaked"
    );
    assert_eq!(
        probe["fn_present"],
        serde_json::json!(false),
        "function leaked"
    );
    assert_ne!(
        probe["location"],
        serde_json::json!("C:\\"),
        "location leaked from the first call"
    );
    assert_eq!(
        probe["location"],
        serde_json::json!(baseline_path),
        "location did not reset to the endpoint default"
    );
    println!("cross-call isolation OK for marker {marker}");
}

#[tokio::test]
#[ignore = "live: requires WINHOST_LIVE_TARGET, Kerberos ticket, and lab host reachability"]
async fn live_execution_progress_noise_suppressed() {
    // Every pipeline used to surface progress records rendered as empty
    // text: PowerShell's fixed module-preload housekeeping record decoded to
    // nothing under the old string-only extraction. Suppression is
    // content-based, so no empty-text or module-preload record may appear,
    // while progress with real content would still be reported. Two calls
    // because each execution uses a fresh runspace that preloads modules.
    let runner = runner();
    for _ in 0..2 {
        let verdict = run_script(
            &runner,
            "'progress-noise-probe'".to_string(),
            vec![],
            PipelineKind::Execution,
            CONNECT_TIMEOUT,
        )
        .await;
        let outcome = match verdict {
            winhost_mcp::backend::runtime::RunVerdict::Terminal(outcome) => outcome,
            other => panic!("probe execution failed: {}", summarize(&other)),
        };
        assert_eq!(outcome.state, ExecutionState::Completed);
        for record in &outcome.streams.progress {
            assert!(
                !record.text.trim().is_empty(),
                "empty-text progress record must be suppressed, got: {:?}",
                record.text
            );
            assert!(
                record.text != "Preparing modules for first use.",
                "module-preload housekeeping record must be suppressed"
            );
        }
        println!(
            "probe completed with {} progress records",
            outcome.streams.progress.len()
        );
    }
}
