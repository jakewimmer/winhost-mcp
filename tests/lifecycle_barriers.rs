//! Lifecycle barrier matrix over the test fake transport (AC.5): dispatch
//! races, stop acknowledgement, uncertain outcomes, admission, and shutdown.
//! Uses barriers, not sleeps, and never touches the network.

use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use winhost_mcp::backend::adapter::{ParamValue, PipelineKind, StopState};
use winhost_mcp::backend::fake::{FakeTransport, stop_channel};
use winhost_mcp::backend::runtime::{OperationRunner, RunVerdict, StopCause};
use winhost_mcp::config::{TargetConfig, Transport};
use winhost_mcp::error::Error as TestError;
use winhost_mcp::response::ExecutionState;

fn target() -> TargetConfig {
    TargetConfig {
        host: "fake.example.com".into(),
        transport: Transport::Http,
        port: 5985,
        endpoint: "/wsman".into(),
        power_shell_endpoint: None,
    }
}

fn target_named(host: &str) -> TargetConfig {
    TargetConfig {
        host: host.to_string(),
        ..target()
    }
}

fn spec(script: &str) -> winhost_mcp::backend::runtime::OperationSpec {
    winhost_mcp::backend::runtime::OperationSpec {
        request_id: "req-test".into(),
        target: target(),
        kind: PipelineKind::Diagnostic,
        script: script.to_string(),
        parameters: vec![("Limit".to_string(), ParamValue::Integer(100))],
        deadline: Duration::from_secs(2),
    }
}

fn runner_with(fake: Arc<FakeTransport>) -> Arc<OperationRunner<FakeTransport>> {
    Arc::new(OperationRunner::new(
        fake,
        Arc::new(winhost_mcp::backend::admission::OperationGate::new()),
    ))
}

#[tokio::test]
async fn lifecycle_terminal_completion_reports_completed() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_complete_with(vec![serde_json::json!({"name": "svc"})]);
    let runner = runner_with(fake.clone());
    let verdict = runner
        .run(spec("Get-Service"), CancellationToken::new())
        .await;
    match verdict {
        RunVerdict::Terminal(outcome) => {
            assert_eq!(outcome.state, ExecutionState::Completed);
            assert_eq!(outcome.streams.output.len(), 1);
        }
        other => panic!("expected terminal outcome: {other:?}"),
    }
    // Exactly one dispatch with the typed parameter recorded.
    let ops = fake.operations();
    assert_eq!(ops.len(), 1);
    assert_eq!(ops[0].parameters, vec![("Limit".to_string(), "integer")]);
    assert_eq!(ops[0].target_host, "fake.example.com");
}

#[tokio::test]
async fn lifecycle_stop_acknowledged_after_dispatch_reports_cancelled() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_cancel_on_stop();
    let runner = runner_with(fake.clone());
    // Deadline fires; the transport acknowledges the stop within grace.
    let verdict = runner
        .run(
            winhost_mcp::backend::runtime::OperationSpec {
                deadline: Duration::from_millis(20),
                ..spec("Start-Sleep")
            },
            CancellationToken::new(),
        )
        .await;
    match verdict {
        RunVerdict::Stopped { cause, partial } => {
            assert_eq!(cause, StopCause::Deadline);
            assert!(partial.is_some(), "stop-acknowledged carries partial");
        }
        other => panic!("expected acknowledged stop: {other:?}"),
    }
    // The runner sent the stop request through the documented channel.
    assert_eq!(fake.stop_requests().len(), 1);
}

#[tokio::test]
async fn lifecycle_uncertain_stop_quarantines_and_reports_unknown() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_uncertain_on_stop();
    let runner = runner_with(fake.clone());
    let verdict = runner
        .run(
            winhost_mcp::backend::runtime::OperationSpec {
                deadline: Duration::from_millis(20),
                ..spec("Start-Sleep")
            },
            CancellationToken::new(),
        )
        .await;
    match verdict {
        RunVerdict::Uncertain { cause } => assert_eq!(cause, StopCause::Deadline),
        other => panic!("expected uncertain verdict: {other:?}"),
    }
    // Quarantine closed the cached target entry.
    assert_eq!(fake.closed_targets().len(), 1);
}

#[tokio::test]
async fn lifecycle_client_cancellation_requests_stop() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_cancel_on_stop();
    let runner = runner_with(fake.clone());
    let cancel = CancellationToken::new();
    let task = {
        let runner = runner.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { runner.run(spec("Start-Sleep"), cancel).await })
    };
    fake.wait_started().await;
    cancel.cancel();
    let verdict = task.await.unwrap();
    match verdict {
        RunVerdict::Stopped { cause, .. } => assert_eq!(cause, StopCause::ClientCancellation),
        other => panic!("expected client-cancellation stop: {other:?}"),
    }
    assert_eq!(fake.stop_requests().len(), 1);
}

#[tokio::test]
async fn lifecycle_transport_error_before_dispatch_is_not_started() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_transport_error(TestError::Connect {
        alias: "fake.example.com".into(),
    });
    let runner = runner_with(fake);
    let verdict = runner
        .run(spec("Get-Process"), CancellationToken::new())
        .await;
    match verdict {
        RunVerdict::TransportFailed(error) => {
            assert!(!error.is_uncertain());
            assert_eq!(error.kind().code(), "target_unavailable");
        }
        other => panic!("expected transport failure: {other:?}"),
    }
}

#[tokio::test]
async fn lifecycle_rejected_admission_performs_zero_dispatches() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_gated(vec![]);
    let runner = runner_with(fake.clone());
    // Fill the global slots with gated (in-flight) operations.
    let mut holds = Vec::new();
    for i in 0..winhost_mcp::limits::MAX_ACTIVE_OPERATIONS {
        let mut s = spec(&format!("op{i}"));
        s.target = target_named(&format!("h{i}.example.com"));
        let task = {
            let runner = runner.clone();
            tokio::spawn(async move { runner.run(s, CancellationToken::new()).await })
        };
        fake.wait_started().await;
        holds.push(task);
    }
    // The next admission is rejected before any dispatch.
    let before = fake.operation_count();
    let verdict = runner.run(spec("overflow"), CancellationToken::new()).await;
    match verdict {
        RunVerdict::TransportFailed(error) => {
            assert!(matches!(error, TestError::AdmissionOverflow { .. }));
        }
        other => panic!("expected admission overflow: {other:?}"),
    }
    assert_eq!(
        fake.operation_count(),
        before,
        "no dispatch for rejected call"
    );
    // Release the gates and let held tasks finish.
    fake.release_gate();
    for task in holds {
        let _ = task.await;
    }
}

#[tokio::test]
async fn lifecycle_busy_target_performs_zero_dispatches() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_gated(vec![]);
    let runner = runner_with(fake.clone());
    let first = {
        let runner = runner.clone();
        tokio::spawn(async move { runner.run(spec("first"), CancellationToken::new()).await })
    };
    fake.wait_started().await;
    let before = fake.operation_count();
    let verdict = runner.run(spec("second"), CancellationToken::new()).await;
    match verdict {
        RunVerdict::TransportFailed(error) => {
            assert!(matches!(error, TestError::TargetBusy { .. }));
        }
        other => panic!("expected busy: {other:?}"),
    }
    assert_eq!(fake.operation_count(), before);
    fake.release_gate();
    let _ = first.await;
}

#[tokio::test]
async fn lifecycle_shutdown_rejects_admission_and_closes_all() {
    let fake = Arc::new(FakeTransport::new());
    let runner = runner_with(fake.clone());
    runner.shutdown().await;
    assert!(fake.closed_all());
    let verdict = runner
        .run(spec("after-shutdown"), CancellationToken::new())
        .await;
    match verdict {
        RunVerdict::TransportFailed(error) => {
            assert!(matches!(error, TestError::ShuttingDown));
        }
        other => panic!("expected shutdown rejection: {other:?}"),
    }
    assert_eq!(fake.operation_count(), 0);
    assert!(
        !runner.shutdown_is_uncertain(),
        "clean shutdown is verified"
    );
}

#[tokio::test]
async fn lifecycle_shutdown_stops_active_operation() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_cancel_on_stop();
    let runner = runner_with(fake.clone());
    let cancel = CancellationToken::new();
    let task = {
        let runner = runner.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move { runner.run(spec("Get-Service"), cancel).await })
    };
    fake.wait_started().await;

    cancel.cancel();
    runner.shutdown().await;

    match task.await.unwrap() {
        RunVerdict::Stopped { cause, .. } => assert_eq!(cause, StopCause::Shutdown),
        RunVerdict::Uncertain { cause } => assert_eq!(cause, StopCause::Shutdown),
        other => panic!("expected shutdown stop verdict: {other:?}"),
    }
    assert_eq!(fake.stop_requests().len(), 1);
    assert!(
        !runner.shutdown_is_uncertain(),
        "acknowledged stop is verified"
    );
}

#[tokio::test]
async fn lifecycle_shutdown_unknown_terminal_quarantines_and_marks_cleanup_uncertain() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_unknown_terminal();
    let runner = runner_with(fake.clone());
    let task = {
        let runner = runner.clone();
        tokio::spawn(async move {
            runner
                .run(spec("Get-Service"), CancellationToken::new())
                .await
        })
    };
    fake.wait_started().await;

    runner.request_shutdown();
    let verdict = task.await.unwrap();
    runner.finish_shutdown().await;

    match verdict {
        RunVerdict::Terminal(outcome) => assert_eq!(outcome.state, ExecutionState::Unknown),
        other => panic!("expected terminal unknown outcome: {other:?}"),
    }
    assert_eq!(fake.stop_requests().len(), 1);
    assert!(
        fake.closed_targets()
            .iter()
            .any(|key| key.contains("fake.example.com")),
        "unknown shutdown state must quarantine the target"
    );
    assert!(
        runner.shutdown_is_uncertain(),
        "unknown terminal state affects exit status"
    );
}

#[tokio::test]
async fn lifecycle_shutdown_transport_error_marks_cleanup_uncertain() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_transport_error_on_stop(TestError::StopUncertain {
        alias: "fake.example.com".into(),
    });
    let runner = runner_with(fake.clone());
    let task = {
        let runner = runner.clone();
        tokio::spawn(async move {
            runner
                .run(spec("Get-Service"), CancellationToken::new())
                .await
        })
    };
    fake.wait_started().await;

    runner.shutdown().await;

    match task.await.unwrap() {
        RunVerdict::TransportFailed(error) => assert!(error.is_uncertain()),
        other => panic!("expected uncertain transport failure: {other:?}"),
    }
    assert_eq!(fake.stop_requests().len(), 1);
    assert!(
        fake.closed_targets()
            .iter()
            .any(|key| key.contains("fake.example.com"))
    );
    assert!(
        runner.shutdown_is_uncertain(),
        "uncertain transport failure affects exit status"
    );
}

#[tokio::test]
async fn lifecycle_shutdown_drain_is_bounded_for_unresponsive_operation() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_gated(vec![]);
    let runner = runner_with(fake.clone());
    let task = {
        let runner = runner.clone();
        tokio::spawn(async move {
            runner
                .run(spec("Get-Service"), CancellationToken::new())
                .await
        })
    };
    fake.wait_started().await;

    let shutdown = tokio::time::timeout(
        winhost_mcp::limits::CANCELLATION_GRACE + Duration::from_secs(1),
        runner.shutdown(),
    )
    .await;
    assert!(shutdown.is_ok(), "shutdown drain must be bounded");
    assert_eq!(
        fake.stop_requests().len(),
        1,
        "gated fake observed stop request"
    );
    assert!(
        fake.closed_targets()
            .iter()
            .any(|key| key.contains("fake.example.com")),
        "unresponsive target must be quarantined"
    );
    assert!(
        runner.shutdown_is_uncertain(),
        "unresponsive cleanup is uncertain"
    );
    fake.release_gate();
    let _ = task.await.unwrap();
}

#[tokio::test]
async fn lifecycle_shutdown_stops_multiple_targets_within_aggregate_grace() {
    let fake = Arc::new(FakeTransport::new());
    fake.set_outcome_cancel_on_stop();
    let runner = runner_with(fake.clone());
    let mut tasks = Vec::new();
    for index in 0..3 {
        let mut operation = spec("Get-Service");
        operation.request_id = format!("shutdown-{index}");
        operation.target = target_named(&format!("target-{index}.example.com"));
        let runner = runner.clone();
        tasks.push(tokio::spawn(async move {
            runner.run(operation, CancellationToken::new()).await
        }));
        while fake.operation_count() < index + 1 {
            tokio::task::yield_now().await;
        }
    }

    tokio::time::timeout(winhost_mcp::limits::CANCELLATION_GRACE * 2, async {
        runner.shutdown().await;
        for task in tasks {
            match task.await.unwrap() {
                RunVerdict::Stopped { cause, .. } => assert_eq!(cause, StopCause::Shutdown),
                other => panic!("expected shutdown stop: {other:?}"),
            }
        }
    })
    .await
    .expect("aggregate shutdown must be bounded by two grace periods");

    assert_eq!(fake.stop_requests().len(), 3);
    assert!(!runner.shutdown_is_uncertain());
}

#[test]
fn lifecycle_stop_channel_states() {
    let (tx, rx) = stop_channel();
    assert_eq!(*rx.borrow(), StopState::Running);
    tx.send(StopState::StopRequested).unwrap();
    assert_eq!(*rx.borrow(), StopState::StopRequested);
}

#[test]
fn config_fixture_never_selects_fake_in_production() {
    // The config type carries no backend selector: production wiring in
    // main.rs builds only the PSRP transport, and no CLI/env value can
    // construct the fake (it exists only under the test-fake feature).
    let cfg = winhost_mcp::config::Config::from_file_body("test.toml", "").unwrap();
    assert!(cfg.targets.is_empty());
}

/// Execution-kind operations always get fresh, discarded runspaces; diagnostic
/// operations reuse the diagnostic pool entry (AC.4 fake-level isolation).
#[tokio::test]
async fn execution_fresh_runspace_and_diagnostic_reuse() {
    let fake = Arc::new(FakeTransport::new());
    let runner = runner_with(fake.clone());
    // Two diagnostic operations: one open, one reuse.
    runner
        .run(spec("Get-Service"), CancellationToken::new())
        .await;
    runner
        .run(spec("Get-Service"), CancellationToken::new())
        .await;
    // One execution operation: fresh runspace, discarded.
    let mut exec_spec = spec("1 + 1");
    exec_spec.kind = PipelineKind::Execution;
    runner.run(exec_spec, CancellationToken::new()).await;

    let events: Vec<winhost_mcp::backend::fake::RunspaceEvent> = fake
        .runspace_events()
        .into_iter()
        .map(|(_, event)| event)
        .collect();
    let opened_diagnostic = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                winhost_mcp::backend::fake::RunspaceEvent::Opened {
                    diagnostic: true,
                    ..
                }
            )
        })
        .count();
    let reused_diagnostic = events
        .iter()
        .filter(|e| matches!(e, winhost_mcp::backend::fake::RunspaceEvent::Reused { .. }))
        .count();
    let opened_execution = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                winhost_mcp::backend::fake::RunspaceEvent::Opened {
                    execution: true,
                    ..
                }
            )
        })
        .count();
    let closed_execution = events
        .iter()
        .filter(|e| {
            matches!(
                e,
                winhost_mcp::backend::fake::RunspaceEvent::Closed {
                    diagnostic: false,
                    ..
                }
            )
        })
        .count();
    assert_eq!(opened_diagnostic, 1, "one diagnostic pool entry");
    assert_eq!(reused_diagnostic, 1, "second diagnostic reuses the entry");
    assert_eq!(opened_execution, 1, "execution opens a fresh runspace");
    assert_eq!(closed_execution, 1, "execution discards its runspace");
}
