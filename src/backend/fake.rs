//! Deterministic fake transport at the external boundary, test-only.
//!
//! Enabled only by the non-default `test-fake` feature so release binaries
//! cannot contain it, and never constructible through production CLI/env
//! wiring (`main.rs` builds only the PSRP transport). The fake drives the same
//! production lifecycle logic above the [`Transport`] seam: it records every
//! dispatched operation, gates completion with barriers, observes stop
//! requests, and models runspace ownership (reused diagnostic sessions per
//! canonical target; always-fresh execution sessions).
//!
//! Connects to nothing. Every dispatch assertion ("zero connects/dispatches
//! for rejected cases") reads the recorded operations of this fake.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::{Notify, watch};

use crate::backend::adapter::{
    ErrorRecord, InvokeOutcome, InvokeRequest, OverflowKind, PipelineKind, Record, StopState,
    StreamData, Transport,
};
use crate::config::TargetConfig;
use crate::error::Error;
use crate::response::ExecutionState;

/// One recorded operation, for assertions.
#[derive(Debug, Clone)]
pub struct OperationRecord {
    pub request_id: String,
    pub target_host: String,
    pub target_port: u16,
    pub target_endpoint: String,
    pub kind: PipelineKind,
    /// Recorded script text. Fakes may hold it; production logging may not.
    pub script: String,
    /// Parameter names and kind annotations (not values) for typed-binding
    /// assertions.
    pub parameters: Vec<(String, &'static str)>,
    pub deadline: Duration,
}

/// One runspace ownership event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunspaceEvent {
    Opened {
        diagnostic: bool,
        execution: bool,
    },
    Reused {
        diagnostic: bool,
    },
    Closed {
        diagnostic: bool,
        reason: &'static str,
    },
}

#[derive(Debug, Default)]
struct FakeState {
    operations: Vec<OperationRecord>,
    runspaces: Vec<(String, RunspaceEvent)>,
    diagnostic_open: BTreeMap<String, usize>,
    closed_targets: Vec<String>,
    closed_all: bool,
}

/// Configurable outcome for the next operations.
#[derive(Debug, Default, Clone)]
enum OutcomeScript {
    /// Complete immediately with empty streams.
    #[default]
    CompleteEmpty,
    /// Complete with the given output values.
    CompleteWith(Vec<serde_json::Value>),
    /// Fail terminally with a nonterminating error record.
    FailNonterminating(String),
    /// Gate: wait for the stop channel to request a stop, then report
    /// Cancelled (stop-acknowledged path).
    CancelOnStop,
    /// Gate: wait for a stop request, then report Unknown (uncertain path).
    UncertainOnStop,
    /// Gate: wait for a stop request, then report an unknown terminal state.
    UnknownTerminalOnStop,
    /// Gate: wait for a stop request, then report a transport error.
    TransportErrorOnStop(Error),
    /// Gate: block until a stop is requested, then acknowledge it with
    /// Cancelled without needing a test release (the EOF-shutdown flow).
    GatedUntilStopThenCancel,
    /// Block until the test releases the gate, then complete with output.
    GatedUntilReleased(Vec<serde_json::Value>),
    /// Return a pre-dispatch-style transport error.
    FailTransport(Error),
}

pub struct FakeTransport {
    state: Mutex<FakeState>,
    outcome: Mutex<OutcomeScript>,
    /// Signalled each time an invoke begins.
    started: Notify,
    /// Released by the test to unblock gated outcomes.
    release: Notify,
    /// Records sent on the stop channel so tests can observe stop requests.
    stop_requests: Mutex<Vec<String>>,
}

impl FakeTransport {
    /// Build a fake that completes immediately with empty output.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(FakeState::default()),
            outcome: Mutex::new(OutcomeScript::CompleteEmpty),
            started: Notify::new(),
            release: Notify::new(),
            stop_requests: Mutex::new(Vec::new()),
        }
    }

    pub fn set_outcome_complete_with(&self, values: Vec<serde_json::Value>) {
        *self.outcome.lock().unwrap() = OutcomeScript::CompleteWith(values);
    }

    pub fn set_outcome_fail_nonterminating(&self, message: &str) {
        *self.outcome.lock().unwrap() = OutcomeScript::FailNonterminating(message.into());
    }

    pub fn set_outcome_cancel_on_stop(&self) {
        *self.outcome.lock().unwrap() = OutcomeScript::CancelOnStop;
    }

    pub fn set_outcome_uncertain_on_stop(&self) {
        *self.outcome.lock().unwrap() = OutcomeScript::UncertainOnStop;
    }

    pub fn set_outcome_unknown_terminal(&self) {
        *self.outcome.lock().unwrap() = OutcomeScript::UnknownTerminalOnStop;
    }

    pub fn set_outcome_transport_error_on_stop(&self, error: Error) {
        *self.outcome.lock().unwrap() = OutcomeScript::TransportErrorOnStop(error);
    }

    pub fn set_outcome_gated(&self, values: Vec<serde_json::Value>) {
        *self.outcome.lock().unwrap() = OutcomeScript::GatedUntilReleased(values);
    }

    /// Block until a stop is requested, then acknowledge with Cancelled —
    /// the EOF-shutdown flow without needing a test release.
    pub fn set_outcome_gated_until_stop_cancel(&self) {
        *self.outcome.lock().unwrap() = OutcomeScript::GatedUntilStopThenCancel;
    }

    pub fn set_outcome_transport_error(&self, error: Error) {
        *self.outcome.lock().unwrap() = OutcomeScript::FailTransport(error);
    }

    /// Release all gated invocations.
    pub fn release_gate(&self) {
        self.release.notify_waiters();
    }

    /// Wait until at least one invoke has started.
    pub async fn wait_started(&self) {
        self.started.notified().await;
    }

    /// Snapshot of recorded operations.
    pub fn operations(&self) -> Vec<OperationRecord> {
        self.state.lock().unwrap().operations.clone()
    }

    /// Number of recorded operations.
    pub fn operation_count(&self) -> usize {
        self.state.lock().unwrap().operations.len()
    }

    /// Runspace events recorded so far.
    pub fn runspace_events(&self) -> Vec<(String, RunspaceEvent)> {
        self.state.lock().unwrap().runspaces.clone()
    }

    /// Request identifiers observed on the stop channel.
    pub fn stop_requests(&self) -> Vec<String> {
        self.stop_requests.lock().unwrap().clone()
    }

    /// Number of open diagnostic pool entries after close_target calls.
    pub fn open_diagnostic_pools(&self) -> usize {
        self.state.lock().unwrap().diagnostic_open.len()
    }

    pub fn closed_targets(&self) -> Vec<String> {
        self.state.lock().unwrap().closed_targets.clone()
    }

    pub fn closed_all(&self) -> bool {
        self.state.lock().unwrap().closed_all
    }

    /// The canonical pool key for a target: no cross-target/endpoint reuse.
    fn pool_key(target: &TargetConfig) -> String {
        format!(
            "{}|{}|{}|{}",
            target.host,
            target.port,
            target.endpoint,
            target.power_shell_endpoint.clone().unwrap_or_default()
        )
    }

    fn record(&self, request: &InvokeRequest) {
        let mut state = self.state.lock().unwrap();
        state.operations.push(OperationRecord {
            request_id: request.request_id.clone(),
            target_host: request.target.host.clone(),
            target_port: request.target.port,
            target_endpoint: request.target.endpoint.clone(),
            kind: request.kind,
            script: request.script.clone(),
            parameters: request
                .parameters
                .iter()
                .map(|(name, value)| (name.clone(), value.kind_name()))
                .collect(),
            deadline: request.deadline,
        });
    }

    fn apply_ownership(&self, request: &InvokeRequest) {
        let mut state = self.state.lock().unwrap();
        let key = Self::pool_key(&request.target);
        match request.kind {
            PipelineKind::Diagnostic => {
                let entry = state.diagnostic_open.entry(key.clone()).or_insert(0);
                if *entry == 0 {
                    *entry += 1;
                    state.runspaces.push((
                        key.clone(),
                        RunspaceEvent::Opened {
                            diagnostic: true,
                            execution: false,
                        },
                    ));
                } else {
                    state
                        .runspaces
                        .push((key, RunspaceEvent::Reused { diagnostic: true }));
                }
            }
            PipelineKind::Execution => {
                // Fresh, never reused: derive a unique key from the op count.
                let fresh = format!("{key}#exec#{}", state.operations.len());
                state.runspaces.push((
                    fresh.clone(),
                    RunspaceEvent::Opened {
                        diagnostic: false,
                        execution: true,
                    },
                ));
                state.runspaces.push((
                    fresh,
                    RunspaceEvent::Closed {
                        diagnostic: false,
                        reason: "discard",
                    },
                ));
            }
        }
    }

    fn finish_ownership(&self, request: &InvokeRequest, uncertain: bool) {
        if let PipelineKind::Diagnostic = request.kind {
            let mut state = self.state.lock().unwrap();
            let key = Self::pool_key(&request.target);
            if uncertain {
                state.diagnostic_open.remove(&key);
                state.runspaces.push((
                    key.clone(),
                    RunspaceEvent::Closed {
                        diagnostic: true,
                        reason: "quarantine",
                    },
                ));
            }
        }
    }
}

impl Default for FakeTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for FakeTransport {
    async fn invoke(&self, request: InvokeRequest) -> Result<InvokeOutcome, Error> {
        self.record(&request);
        self.apply_ownership(&request);
        self.started.notify_waiters();

        let outcome = self.outcome.lock().unwrap().clone();
        let mut stop_watcher = request.stop.clone();
        let result = match outcome {
            OutcomeScript::CompleteEmpty => Ok(InvokeOutcome {
                state: ExecutionState::Completed,
                streams: StreamData::default(),
                overflow: None,
            }),
            OutcomeScript::CompleteWith(values) => Ok(InvokeOutcome {
                state: ExecutionState::Completed,
                streams: StreamData {
                    output: values,
                    ..StreamData::default()
                },
                overflow: None,
            }),
            OutcomeScript::FailNonterminating(message) => Ok(InvokeOutcome {
                state: ExecutionState::Completed,
                streams: StreamData {
                    error: vec![ErrorRecord {
                        message,
                        fq_error_id: Some("Fake.NonTerminatingError".into()),
                        category: Some("NotSpecified".into()),
                        terminating: false,
                    }],
                    ..StreamData::default()
                },
                overflow: None,
            }),
            OutcomeScript::CancelOnStop => loop {
                if *stop_watcher.borrow_and_update() == StopState::StopRequested {
                    self.stop_requests
                        .lock()
                        .unwrap()
                        .push(request.request_id.clone());
                    break Ok(InvokeOutcome {
                        state: ExecutionState::Cancelled,
                        streams: StreamData::default(),
                        overflow: None,
                    });
                }
                if stop_watcher.changed().await.is_err() {
                    break Err(Error::UnknownOutcome {
                        alias: request.target.host.clone(),
                    });
                }
            },
            OutcomeScript::UncertainOnStop => {
                // Model a pipeline that never reaches terminal
                // acknowledgement: observe the stop request, then park
                // forever so the runner's grace period expires.
                if *stop_watcher.borrow_and_update() == StopState::StopRequested {
                    self.stop_requests
                        .lock()
                        .unwrap()
                        .push(request.request_id.clone());
                    std::future::pending::<()>().await;
                    unreachable!("pending never resolves");
                }
                let _ = stop_watcher.changed().await;
                self.stop_requests
                    .lock()
                    .unwrap()
                    .push(request.request_id.clone());
                std::future::pending::<()>().await;
                unreachable!("pending never resolves");
            }
            OutcomeScript::UnknownTerminalOnStop => loop {
                if *stop_watcher.borrow_and_update() == StopState::StopRequested {
                    self.stop_requests
                        .lock()
                        .unwrap()
                        .push(request.request_id.clone());
                    break Ok(InvokeOutcome {
                        state: ExecutionState::Unknown,
                        streams: StreamData::default(),
                        overflow: None,
                    });
                }
                if stop_watcher.changed().await.is_err() {
                    break Err(Error::UnknownOutcome {
                        alias: request.target.host.clone(),
                    });
                }
            },
            OutcomeScript::TransportErrorOnStop(error) => loop {
                if *stop_watcher.borrow_and_update() == StopState::StopRequested {
                    self.stop_requests
                        .lock()
                        .unwrap()
                        .push(request.request_id.clone());
                    break Err(error);
                }
                if stop_watcher.changed().await.is_err() {
                    break Err(Error::UnknownOutcome {
                        alias: request.target.host.clone(),
                    });
                }
            },
            OutcomeScript::GatedUntilReleased(values) => {
                let stop_observed = tokio::select! {
                    _ = self.release.notified() => false,
                    result = stop_watcher.changed() => result.is_ok(),
                };
                if stop_observed {
                    self.stop_requests
                        .lock()
                        .unwrap()
                        .push(request.request_id.clone());
                    self.release.notified().await;
                }
                Ok(InvokeOutcome {
                    state: ExecutionState::Completed,
                    streams: StreamData {
                        output: values,
                        ..StreamData::default()
                    },
                    overflow: None,
                })
            }
            OutcomeScript::GatedUntilStopThenCancel => {
                // Block until a stop is requested, then acknowledge it by
                // returning Cancelled — no test release is needed, which is
                // exactly the EOF-shutdown flow.
                loop {
                    if *stop_watcher.borrow_and_update() == StopState::StopRequested {
                        self.stop_requests
                            .lock()
                            .unwrap()
                            .push(request.request_id.clone());
                        break Ok(InvokeOutcome {
                            state: ExecutionState::Cancelled,
                            streams: StreamData::default(),
                            overflow: None,
                        });
                    }
                    if stop_watcher.changed().await.is_err() {
                        break Err(Error::UnknownOutcome {
                            alias: request.target.host.clone(),
                        });
                    }
                }
            }
            OutcomeScript::FailTransport(error) => Err(error),
        };

        let uncertain = matches!(&result, Err(error) if error.is_uncertain());
        self.finish_ownership(&request, uncertain);
        result
    }

    async fn close_target(&self, target: &TargetConfig) {
        let mut state = self.state.lock().unwrap();
        let key = Self::pool_key(target);
        if state.diagnostic_open.remove(&key).is_some() {
            state.runspaces.push((
                key.clone(),
                RunspaceEvent::Closed {
                    diagnostic: true,
                    reason: "close_target",
                },
            ));
        }
        state.closed_targets.push(key);
    }

    async fn close_all(&self) {
        self.state.lock().unwrap().closed_all = true;
    }
}

/// Convenience: build a stop channel pair for tests.
pub fn stop_channel() -> (watch::Sender<StopState>, watch::Receiver<StopState>) {
    watch::channel(StopState::Running)
}

/// Convenience: a record with text only.
pub fn info_record(text: &str) -> Record {
    Record {
        text: text.into(),
        sequence: None,
    }
}

/// Convenience: overflow marker for stream assertions.
pub fn records_overflow() -> OverflowKind {
    OverflowKind::Records
}
