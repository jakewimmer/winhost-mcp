//! The external transport boundary.
//!
//! Production implements this with PSRP over WinRM (strict Kerberos). Tests
//! implement it with a deterministic fake that records operations and gates
//! completion with barriers. Everything above this seam — admission, pools,
//! deadlines, stop/grace/quarantine lifecycle, response envelopes — is shared
//! production logic exercised identically by both.
//!
//! Nothing in this module may hold credentials or script bodies after an
//! operation ends, and no type here may be constructible from CLI/env input.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::TargetConfig;
use crate::error::Error;
use crate::response::ExecutionState;

/// Whether one pipeline is a fixed diagnostic or arbitrary user execution.
///
/// The kind drives runspace ownership: diagnostics may reuse a
/// diagnostic-only session; execution always gets a fresh, discarded session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineKind {
    Diagnostic,
    Execution,
}

/// Stop request state observed by an in-flight pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopState {
    Running,
    /// A stop was requested: client cancellation, deadline, overflow, or
    /// shutdown. The transport must request a pipeline stop and drain.
    StopRequested,
}

/// A typed PowerShell parameter value for target-side binding.
///
/// Externally tagged JSON (e.g. `{"timestamp": "..."}`) so parameter types
/// survive the wire with explicit fidelity; values are bound as script
/// parameters, never spliced into script text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamValue {
    Text(String),
    Integer(i64),
    Boolean(bool),
    Real(f64),
    Timestamp(chrono::DateTime<chrono::Utc>),
    List(Vec<ParamValue>),
}

impl ParamValue {
    /// Rendered annotation for diagnostics and fake records (value-safe).
    pub fn kind_name(&self) -> &'static str {
        match self {
            ParamValue::Text(_) => "text",
            ParamValue::Integer(_) => "integer",
            ParamValue::Boolean(_) => "boolean",
            ParamValue::Real(_) => "real",
            ParamValue::Timestamp(_) => "timestamp",
            ParamValue::List(_) => "list",
        }
    }
}

/// One pipeline invocation request.
#[derive(Debug, Clone)]
pub struct InvokeRequest {
    /// Server-assigned operation identifier (safe for logs).
    pub request_id: String,
    pub target: TargetConfig,
    pub kind: PipelineKind,
    /// Script text: a fixed, module-qualified diagnostic script, or the
    /// caller's script for execution. Never logged.
    pub script: String,
    /// Typed parameters bound target-side.
    pub parameters: Vec<(String, ParamValue)>,
    pub deadline: Duration,
    /// Stop channel: the transport polls this during execution and must
    /// request a pipeline stop when [`StopState::StopRequested`] arrives.
    pub stop: tokio::sync::watch::Receiver<StopState>,
}

/// A PowerShell error record as observed on the Error stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ErrorRecord {
    /// Exception or error message text (remote-controlled content).
    pub message: String,
    /// Fully-qualified error identity when the target provides one.
    pub fq_error_id: Option<String>,
    /// Error category name when the target provides one.
    pub category: Option<String>,
    /// Whether the record terminated the pipeline (terminating vs
    /// nonterminating error).
    pub terminating: bool,
}

/// A PowerShell information/progress record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// Record payload text or rendered object (remote-controlled content).
    pub text: String,
    /// Numeric sequence data where the target provides it (e.g. progress).
    pub sequence: Option<i64>,
}

/// Output collected across all seven PS streams for one pipeline.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StreamData {
    pub output: Vec<Value>,
    pub error: Vec<ErrorRecord>,
    pub warning: Vec<String>,
    pub verbose: Vec<String>,
    pub debug: Vec<String>,
    pub information: Vec<Record>,
    /// Progress records that carry user-meaningful content, rendered from
    /// the decoded record. Engine housekeeping (module preload with a blank
    /// status) and fully contentless records are suppressed and not charged
    /// to the stream budget.
    pub progress: Vec<Record>,
}

impl StreamData {
    /// Whether any record was retained from any stream.
    pub fn is_empty(&self) -> bool {
        self.output.is_empty()
            && self.error.is_empty()
            && self.warning.is_empty()
            && self.verbose.is_empty()
            && self.debug.is_empty()
            && self.information.is_empty()
            && self.progress.is_empty()
    }

    /// Total retained record count across streams.
    pub fn record_count(&self) -> usize {
        self.output.len()
            + self.error.len()
            + self.warning.len()
            + self.verbose.len()
            + self.debug.len()
            + self.information.len()
            + self.progress.len()
    }

    /// Whether a nonterminating error was observed (pipeline may still have
    /// completed). Nonterminating errors must surface as failure/partial.
    pub fn has_nonterminating_error(&self) -> bool {
        self.error.iter().any(|record| !record.terminating)
    }
}

/// Terminal outcome of one pipeline.
#[derive(Debug, Clone)]
pub struct InvokeOutcome {
    /// Observed terminal state, reported truthfully.
    pub state: ExecutionState,
    pub streams: StreamData,
    /// Whether retention stopped early because a budget was exceeded.
    pub overflow: Option<OverflowKind>,
}

/// Which budget terminated retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowKind {
    CumulativeBytes,
    Records,
    StringBytes,
    Nesting,
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// Normal completion: diagnostics return to the pool, execution discards.
    Normal,
    /// Terminal failure; diagnostics may return to the pool, execution discards.
    Failed,
    /// Uncertain terminal state: the session must be discarded, never reused.
    Uncertain,
}

/// The transport boundary. Implementations: production PSRP adapter and the
/// test-only fake (feature-gated; never selectable in production wiring).
pub trait Transport: Send + Sync + 'static {
    /// Run one pipeline to terminal state.
    ///
    /// Implementations must:
    /// - bind `parameters` target-side (never splice into script text),
    /// - observe `request.stop` and request a pipeline stop on
    ///   [`StopState::StopRequested`], draining within
    ///   `crate::limits::CANCELLATION_GRACE` before closing,
    /// - enforce the retention budgets in [`crate::limits`], returning
    ///   `overflow` instead of presenting a partial collection as complete,
    /// - never reuse an execution-kind session and never reuse a session
    ///   after an uncertain stop.
    fn invoke(
        &self,
        request: InvokeRequest,
    ) -> impl std::future::Future<Output = Result<InvokeOutcome, Error>> + Send;

    /// Close the cached pool entry for one target, discarding any sessions.
    /// Used on shutdown and on uncertain outcomes.
    fn close_target(&self, target: &TargetConfig) -> impl std::future::Future<Output = ()> + Send;

    /// Close all cached entries. Used on shutdown.
    fn close_all(&self) -> impl std::future::Future<Output = ()> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_data_counts_all_streams() {
        let streams = StreamData {
            output: vec![Value::Null],
            error: vec![ErrorRecord {
                message: "e".into(),
                fq_error_id: None,
                category: None,
                terminating: false,
            }],
            warning: vec!["w".into()],
            verbose: vec![],
            debug: vec![],
            information: vec![Record {
                text: "i".into(),
                sequence: None,
            }],
            progress: vec![],
        };
        assert_eq!(streams.record_count(), 4);
        assert!(!streams.is_empty());
        assert!(streams.has_nonterminating_error());
    }

    #[test]
    fn param_values_roundtrip_through_json() {
        let value = ParamValue::List(vec![
            ParamValue::Text("a".into()),
            ParamValue::Integer(5),
            ParamValue::Timestamp(chrono::Utc::now()),
        ]);
        let text = serde_json::to_string(&value).unwrap();
        let parsed: ParamValue = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, value);
        // Tagged encoding preserves timestamp fidelity across the wire.
        let stamp = ParamValue::Timestamp(
            chrono::DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
                .unwrap()
                .into(),
        );
        let text = serde_json::to_string(&stamp).unwrap();
        assert!(text.contains("timestamp"), "encoding: {text}");
        let parsed: ParamValue = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed, stamp);
    }
}
