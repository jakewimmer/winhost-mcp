//! Operation runtime: admission, deadline, stop requests, grace draining, and
//! quarantine. Shared by production and fake transports.
//!
//! Flow for one operation:
//! 1. Admit (global + per-target), or reject with the specific error.
//! 2. Run the transport call in a task so it is never dropped mid-receive.
//! 3. On client cancellation or deadline: request a stop through the
//!    documented channel, drain to terminal acknowledgement within the grace
//!    period, then close. An unacknowledged stop quarantines the target's
//!    cached sessions and reports a truthful uncertain verdict.
//! 4. Terminal pipeline state never establishes that remote descendants
//!    stopped; that is reported upstream, not claimed here.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::backend::adapter::{
    InvokeOutcome, InvokeRequest, ParamValue, PipelineKind, StopState, Transport,
};
use crate::backend::admission::OperationGate;
use crate::config::TargetConfig;
use crate::error::Error;
use crate::limits;
use crate::response::ExecutionState;

/// Fully specified operation for [`OperationRunner::run`].
pub struct OperationSpec {
    pub request_id: String,
    pub target: TargetConfig,
    pub kind: PipelineKind,
    pub script: String,
    pub parameters: Vec<(String, ParamValue)>,
    pub deadline: Duration,
}

/// Truthful verdict of one completed (or interrupted) operation.
#[derive(Debug, Clone)]
pub enum RunVerdict {
    /// The pipeline reached a terminal state on its own.
    Terminal(InvokeOutcome),
    /// A stop was requested (deadline) and acknowledged within grace.
    Stopped {
        /// How the stop was triggered.
        cause: StopCause,
        /// Output retained before the stop, when any.
        partial: Option<InvokeOutcome>,
    },
    /// A stop was requested but no terminal acknowledgement arrived within
    /// the grace period. Sessions were quarantined; outcome is unknown.
    Uncertain { cause: StopCause },
    /// The transport failed before any terminal state (connect, auth,
    /// protection, admission-adjacent transport errors).
    TransportFailed(Error),
}

/// What triggered a stop request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopCause {
    Deadline,
    ClientCancellation,
    Shutdown,
}

impl RunVerdict {
    /// Truthful envelope execution state for this verdict.
    pub fn state(&self) -> ExecutionState {
        match self {
            RunVerdict::Terminal(outcome) => outcome.state,
            RunVerdict::Stopped { partial, .. } => {
                // An acknowledged stop means the pipeline was cancelled; any
                // partial output is reported alongside that state.
                let _ = partial;
                ExecutionState::Cancelled
            }
            RunVerdict::Uncertain { .. } => ExecutionState::Unknown,
            RunVerdict::TransportFailed(_) => ExecutionState::NotStarted,
        }
    }

    /// Whether output was retained before the verdict.
    pub fn has_output(&self) -> bool {
        match self {
            RunVerdict::Terminal(outcome) => !outcome.streams.is_empty(),
            RunVerdict::Stopped { partial, .. } => partial
                .as_ref()
                .is_some_and(|outcome| !outcome.streams.is_empty()),
            RunVerdict::Uncertain { .. } => false,
            RunVerdict::TransportFailed(_) => false,
        }
    }

    /// The error for this verdict, when the caller should see a failure.
    pub fn error(&self, host: &str, deadline: Duration) -> Option<Error> {
        match self {
            RunVerdict::Terminal(outcome) => {
                // A failed terminal state is a post-dispatch failure even
                // when output exists.
                (outcome.state == ExecutionState::Failed).then(|| Error::UnknownOutcome {
                    alias: host.to_string(),
                })
            }
            RunVerdict::Stopped { cause, .. } => match cause {
                StopCause::Deadline => Some(Error::Deadline {
                    alias: host.to_string(),
                    deadline_secs: deadline.as_secs(),
                }),
                StopCause::ClientCancellation | StopCause::Shutdown => None,
            },
            RunVerdict::Uncertain { cause } => match cause {
                StopCause::Deadline => Some(Error::Deadline {
                    alias: host.to_string(),
                    deadline_secs: deadline.as_secs(),
                }),
                StopCause::ClientCancellation | StopCause::Shutdown => Some(Error::StopUncertain {
                    alias: host.to_string(),
                }),
            },
            RunVerdict::TransportFailed(error) => Some(error.clone()),
        }
    }
}

/// Drives transport operations through the shared lifecycle.
struct ActiveOperation {
    stop: watch::Sender<StopState>,
    target: TargetConfig,
}

#[derive(Default)]
struct ShutdownRegistry {
    started: bool,
    operations: std::collections::HashMap<u64, ActiveOperation>,
}

pub struct OperationRunner<T: Transport> {
    transport: Arc<T>,
    gate: Arc<OperationGate>,
    shutdown_registry: Arc<Mutex<ShutdownRegistry>>,
    next_operation_id: AtomicU64,
    shutdown_uncertain: AtomicBool,
    quiesced: Arc<tokio::sync::Notify>,
}

impl<T: Transport> OperationRunner<T> {
    pub fn new(transport: Arc<T>, gate: Arc<OperationGate>) -> Self {
        Self {
            transport,
            gate,
            shutdown_registry: Arc::default(),
            next_operation_id: AtomicU64::new(1),
            shutdown_uncertain: AtomicBool::new(false),
            quiesced: Arc::default(),
        }
    }

    /// Run one operation to a truthful verdict.
    ///
    /// `cancel` is the client's cancellation token for the MCP request; the
    /// runner maps its cancellation to a transport stop request exactly like
    /// a deadline or shutdown.
    pub async fn run(&self, spec: OperationSpec, cancel: CancellationToken) -> RunVerdict {
        let _guard = match self.gate.admit(&spec.target) {
            Ok(guard) => guard,
            Err(error) => return RunVerdict::TransportFailed(error),
        };
        let (stop_tx, stop_rx) = watch::channel(StopState::Running);
        let operation_id = self.next_operation_id.fetch_add(1, Ordering::Relaxed);
        {
            let mut registry = self.shutdown_registry.lock().unwrap();
            if registry.started {
                drop(registry);
                drop(_guard);
                return RunVerdict::TransportFailed(Error::ShuttingDown);
            }
            registry.operations.insert(
                operation_id,
                ActiveOperation {
                    stop: stop_tx.clone(),
                    target: spec.target.clone(),
                },
            );
        }
        let transport = self.transport.clone();
        let request = InvokeRequest {
            request_id: spec.request_id,
            target: spec.target.clone(),
            kind: spec.kind,
            script: spec.script,
            parameters: spec.parameters,
            deadline: spec.deadline,
            stop: stop_rx,
        };
        // The invocation runs in a task: this runner never drops it
        // mid-receive. On stop-without-acknowledgement the task is left to
        // finish on its own while the target's sessions are quarantined.
        let mut handle = tokio::spawn(async move { transport.invoke(request).await });

        // The JoinHandle is polled by reference so the select never consumes
        // it; the drain step can still join the same task afterwards.
        let completion = tokio::select! {
            joined = &mut handle => Some(joined),
            _ = cancel.cancelled() => None,
            _ = tokio::time::sleep(spec.deadline) => None,
        };

        let verdict = match completion {
            Some(Ok(Ok(outcome)))
                if self.gate.is_shutting_down() && outcome.state == ExecutionState::Cancelled =>
            {
                RunVerdict::Stopped {
                    cause: StopCause::Shutdown,
                    partial: Some(outcome),
                }
            }
            Some(joined) => self.report_terminal(&spec.target, joined).await,
            None => {
                let cause = if cancel.is_cancelled() {
                    if self.gate.is_shutting_down() {
                        StopCause::Shutdown
                    } else {
                        StopCause::ClientCancellation
                    }
                } else if self.gate.is_shutting_down() {
                    StopCause::Shutdown
                } else {
                    StopCause::Deadline
                };
                self.stop_and_drain(&spec.target, handle, stop_tx, cause)
                    .await
            }
        };
        let unknown_terminal = match &verdict {
            RunVerdict::Terminal(outcome) => outcome.state == ExecutionState::Unknown,
            RunVerdict::Stopped { partial, .. } => partial
                .as_ref()
                .is_some_and(|outcome| outcome.state == ExecutionState::Unknown),
            RunVerdict::Uncertain { .. } => true,
            RunVerdict::TransportFailed(error) => error.is_uncertain(),
        };
        let was_shutdown = self.gate.is_shutting_down();
        if was_shutdown && unknown_terminal {
            self.quarantine(&spec.target).await;
        }
        let should_notify = {
            let mut registry = self.shutdown_registry.lock().unwrap();
            registry.operations.remove(&operation_id);
            registry.operations.is_empty() && registry.started
        };
        if unknown_terminal && was_shutdown {
            self.shutdown_uncertain.store(true, Ordering::SeqCst);
        }
        if should_notify {
            self.quiesced.notify_one();
        }
        verdict
    }

    /// Report a transport task that finished on its own.
    async fn report_terminal(
        &self,
        target: &TargetConfig,
        joined: Result<Result<InvokeOutcome, Error>, tokio::task::JoinError>,
    ) -> RunVerdict {
        let result = match joined {
            Ok(result) => result,
            Err(_join_error) => {
                tracing::warn!("transport task failed; outcome unknown");
                return RunVerdict::TransportFailed(Error::UnknownOutcome {
                    alias: target.host.clone(),
                });
            }
        };
        match result {
            Ok(outcome) => RunVerdict::Terminal(outcome),
            Err(error) => {
                if error.is_uncertain() {
                    self.quarantine(target).await;
                }
                RunVerdict::TransportFailed(error)
            }
        }
    }

    /// Request a stop, drain to acknowledgement within grace, then close.
    ///
    /// The invoke task is joined, never aborted: an in-flight receive is
    /// either drained to acknowledgement or the target's sessions are
    /// quarantined and the verdict is uncertain.
    async fn stop_and_drain(
        &self,
        target: &TargetConfig,
        handle: JoinHandle<Result<InvokeOutcome, Error>>,
        stop_tx: watch::Sender<StopState>,
        cause: StopCause,
    ) -> RunVerdict {
        let _ = stop_tx.send(StopState::StopRequested);
        drop(stop_tx);
        match tokio::time::timeout(limits::CANCELLATION_GRACE, handle).await {
            Ok(Ok(Ok(outcome))) => RunVerdict::Stopped {
                cause,
                partial: Some(outcome),
            },
            Ok(Ok(Err(error))) => {
                // The transport reported an error while draining.
                if error.is_uncertain() {
                    self.quarantine(target).await;
                }
                RunVerdict::TransportFailed(error)
            }
            Ok(Err(_join_error)) => {
                tracing::warn!("transport task failed during drain; outcome unknown");
                self.quarantine(target).await;
                RunVerdict::Uncertain { cause }
            }
            Err(_grace_elapsed) => {
                // No terminal acknowledgement within grace: quarantine.
                self.quarantine(target).await;
                RunVerdict::Uncertain { cause }
            }
        }
    }

    /// Discard every cached session for the target so an uncertain session
    /// is never reused.
    async fn quarantine(&self, target: &TargetConfig) {
        self.transport.close_target(target).await;
    }

    /// Reject new work and request a stop from every operation currently in flight.
    pub fn request_shutdown(&self) {
        let mut registry = self.shutdown_registry.lock().unwrap();
        if registry.started {
            return;
        }
        registry.started = true;
        self.gate.begin_shutdown();
        for operation in registry.operations.values() {
            let _ = operation.stop.send(StopState::StopRequested);
        }
    }

    /// Whether shutdown could verify local completion for all active operations.
    pub fn shutdown_is_uncertain(&self) -> bool {
        self.shutdown_uncertain.load(Ordering::SeqCst)
    }

    /// Drain all active calls for one aggregate grace period and close transport state.
    pub async fn finish_shutdown(&self) {
        let notified = self.quiesced.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let active = !self.shutdown_registry.lock().unwrap().operations.is_empty();
        if active {
            let _ = tokio::time::timeout(limits::CANCELLATION_GRACE, notified).await;
        }

        let remaining: Vec<TargetConfig> = self
            .shutdown_registry
            .lock()
            .unwrap()
            .operations
            .values()
            .map(|operation| operation.target.clone())
            .collect();
        if !remaining.is_empty() {
            self.shutdown_uncertain.store(true, Ordering::SeqCst);
            for target in remaining {
                self.quarantine(&target).await;
            }
        }
        self.transport.close_all().await;
    }

    /// Reject admission, stop active work, and drain for one aggregate grace period.
    pub async fn shutdown(&self) {
        self.request_shutdown();
        self.finish_shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grace_is_bounded_constant() {
        assert_eq!(limits::CANCELLATION_GRACE, Duration::from_secs(5));
    }
}
