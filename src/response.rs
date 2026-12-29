//! Response envelope shared by every tool result.
//!
//! Every envelope carries: schema version, target, server-assigned request
//! identifier, observed execution state, output completeness, elapsed time,
//! safe next moves, and exactly one of `result` or `error`. Next moves are
//! static, state-derived suggestions with partial arguments; they are never
//! derived from target-controlled text. Remote content is untrusted data.

use std::time::Duration;

use serde::Serialize;
use serde_json::{Value, json};

use crate::error::Error;
use crate::error::ErrorKind;

/// Envelope schema version. Bump on any breaking change to the envelope shape.
pub const ENVELOPE_VERSION: u32 = 1;

/// Observed execution state, reported truthfully.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionState {
    /// The operation was rejected before any dispatch or connection.
    NotStarted,
    /// The remote pipeline reached a completed terminal state.
    Completed,
    /// The remote pipeline reached a failed terminal state.
    Failed,
    /// A stop was requested and acknowledged within the grace period.
    Cancelled,
    /// Dispatch happened but the terminal outcome could not be determined.
    Unknown,
}

/// One safe next-move suggestion.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NextMove {
    /// Stable machine-readable action name.
    pub action: &'static str,
    /// Short static guidance string.
    pub hint: &'static str,
    /// Partial argument suggestion, statically constructed.
    pub args: Value,
}

impl NextMove {
    fn new(action: &'static str, hint: &'static str, args: Value) -> Self {
        Self { action, hint, args }
    }

    fn retry_later(target: &str) -> Self {
        Self::new(
            "retry_later",
            "the target is busy; retry after the current operation finishes",
            json!({ "target": target }),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EnvelopeError {
    /// Coarse machine-readable code (see `ErrorKind::code`).
    pub code: String,
    /// Human-readable, payload-free message.
    pub message: String,
    /// Whether output collected before the failure was retained and returned.
    pub partial_output: bool,
    /// Retained stream data from before the failure, when any. Only stream
    /// content (remote-controlled) is carried here; never scripts or
    /// credentials.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// The complete response envelope for one tool call.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Envelope {
    pub version: u32,
    pub target: String,
    pub request_id: String,
    pub execution_state: ExecutionState,
    /// Whether returned output is the complete result of the operation.
    pub complete: bool,
    pub elapsed_ms: u128,
    pub next_moves: Vec<NextMove>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<EnvelopeError>,
}

impl Envelope {
    /// Build a successful envelope.
    pub fn success(
        target: String,
        request_id: String,
        state: ExecutionState,
        complete: bool,
        elapsed: Duration,
        result: Value,
        next_moves: Vec<NextMove>,
    ) -> Self {
        Self {
            version: ENVELOPE_VERSION,
            target,
            request_id,
            execution_state: state,
            complete,
            elapsed_ms: elapsed.as_millis(),
            next_moves,
            result: Some(result),
            error: None,
        }
    }

    /// Build a failed envelope from an [`Error`], optionally carrying partial
    /// stream data observed before the failure.
    pub fn failure_with_data(
        target: String,
        request_id: String,
        state: ExecutionState,
        elapsed: Duration,
        error: &Error,
        next_moves: Vec<NextMove>,
        data: Option<Value>,
    ) -> Self {
        Self {
            version: ENVELOPE_VERSION,
            target,
            request_id,
            execution_state: state,
            complete: false,
            elapsed_ms: elapsed.as_millis(),
            next_moves,
            result: None,
            error: Some(EnvelopeError {
                code: error.kind().code().to_string(),
                message: error.to_string(),
                partial_output: data.is_some(),
                data,
            }),
        }
    }

    /// Build a failed envelope from an [`Error`].
    pub fn failure(
        target: String,
        request_id: String,
        state: ExecutionState,
        elapsed: Duration,
        error: &Error,
        next_moves: Vec<NextMove>,
    ) -> Self {
        Self::failure_with_data(target, request_id, state, elapsed, error, next_moves, None)
    }

    /// Whether this envelope carries a complete successful result.
    pub fn is_ok(&self) -> bool {
        self.result.is_some() && self.complete
    }

    /// Static next moves for an admission-busy rejection.
    pub fn next_moves_busy(target: &str) -> Vec<NextMove> {
        vec![NextMove::retry_later(target)]
    }

    /// Static next moves after an output-budget overflow.
    pub fn next_moves_overflow() -> Vec<NextMove> {
        vec![NextMove::new(
            "retry_with_larger_limit",
            "raise the limit parameter (up to 500) or add filters to narrow the result set",
            json!({}),
        )]
    }

    /// Static next moves for a deadline.
    pub fn next_moves_deadline() -> Vec<NextMove> {
        vec![NextMove::new(
            "retry_with_shorter_scope",
            "retry with a narrower time window or fewer items, or ask the operator to raise limits.deadline_secs in the configuration",
            json!({}),
        )]
    }

    /// Static next moves for an unavailable capability or endpoint.
    pub fn next_moves_unavailable() -> Vec<NextMove> {
        vec![NextMove::new(
            "check_target_capability",
            "the command or endpoint may be absent on this target; use get_target_info to inspect observed capabilities",
            json!({}),
        )]
    }

    /// Static next moves when an unknown outcome was observed.
    pub fn next_moves_unknown() -> Vec<NextMove> {
        vec![NextMove::new(
            "verify_state",
            "the terminal state is unknown; inspect the target's current state with read-only diagnostics before deciding anything, and treat non-idempotent scripts as potentially half-applied",
            json!({}),
        )]
    }

    /// Static next moves for authentication failures.
    pub fn next_moves_auth() -> Vec<NextMove> {
        vec![NextMove::new(
            "check_credentials",
            "strict Kerberos is required; verify the operator-side credential cache (Linux) or domain join (Windows) is valid for this target",
            json!({}),
        )]
    }

    /// Static next moves for disabled arbitrary execution.
    pub fn next_moves_execution_disabled() -> Vec<NextMove> {
        vec![NextMove::new(
            "enable_execution",
            "arbitrary execution requires restarting the server with --allow-execution or WINHOST_MCP_ALLOW_EXECUTION=true",
            json!({}),
        )]
    }

    /// Static next moves for an unlisted target rejection.
    pub fn next_moves_target_denied() -> Vec<NextMove> {
        vec![
            NextMove::new(
                "list_targets",
                "list configured inventory targets",
                json!({}),
            ),
            NextMove::new(
                "enable_unlisted_targets",
                "dynamic FQDN targets require restarting the server with --allow-unlisted-targets or WINHOST_MCP_ALLOW_UNLISTED_TARGETS=true",
                json!({}),
            ),
        ]
    }

    /// Static next moves for invalid input.
    pub fn next_moves_invalid_input() -> Vec<NextMove> {
        vec![NextMove::new(
            "fix_parameters",
            "correct the rejected parameter values and retry",
            json!({}),
        )]
    }

    /// Choose next moves for a pre-dispatch validation error.
    pub fn next_moves_for_error(error: &Error) -> Vec<NextMove> {
        match error {
            Error::ExecutionDisabled { .. } => Self::next_moves_execution_disabled(),
            Error::TargetNotAllowed { .. } => Self::next_moves_target_denied(),
            _ => Self::next_moves_invalid_input(),
        }
    }

    /// Choose next moves for a post-dispatch error by kind.
    pub fn next_moves_for_kind(kind: ErrorKind, target: &str, _filter_key: &str) -> Vec<NextMove> {
        match kind {
            ErrorKind::InvalidInput => Self::next_moves_invalid_input(),
            ErrorKind::Auth => Self::next_moves_auth(),
            ErrorKind::Unavailable => Self::next_moves_unavailable(),
            ErrorKind::Busy => Self::next_moves_busy(target),
            ErrorKind::Deadline => Self::next_moves_deadline(),
            ErrorKind::OutputLimit => Self::next_moves_overflow(),
            ErrorKind::Cancelled => vec![NextMove::new(
                "retry_or_narrow",
                "the operation was stopped before completion; inspect the target's current state with read-only diagnostics before re-running, and treat non-idempotent scripts as potentially half-applied",
                json!({}),
            )],
            ErrorKind::RemoteFailed => vec![NextMove::new(
                "inspect_error_stream",
                "the remote pipeline reported errors; inspect the returned error stream data before retrying",
                json!({}),
            )],
            ErrorKind::Unknown => Self::next_moves_unknown(),
        }
    }
}

impl Envelope {
    /// Serialize to the JSON value used as MCP structuredContent, with a
    /// bounded fallback envelope if serialization itself fails.
    pub fn into_json(self) -> Value {
        serde_json::to_value(&self).unwrap_or_else(|_| {
            json!({
                "version": ENVELOPE_VERSION,
                "error": {
                    "code": "outcome_unknown",
                    "message": "failed to serialize the response envelope",
                }
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_envelope_has_result_not_error() {
        let envelope = Envelope::success(
            "alpha".into(),
            "req-1".into(),
            ExecutionState::Completed,
            true,
            Duration::from_millis(120),
            json!({"items": []}),
            vec![],
        );
        let value = serde_json::to_value(&envelope).unwrap();
        assert!(value.get("result").is_some());
        assert!(value.get("error").is_none());
        assert_eq!(value["version"], ENVELOPE_VERSION);
        assert_eq!(value["execution_state"], "completed");
        assert_eq!(value["complete"], true);
    }

    #[test]
    fn failure_envelope_has_error_not_result() {
        let error = Error::TargetNotAllowed { alias: "x".into() };
        let envelope = Envelope::failure(
            "x".into(),
            "req-2".into(),
            ExecutionState::NotStarted,
            Duration::from_millis(1),
            &error,
            vec![],
        );
        let value = serde_json::to_value(&envelope).unwrap();
        assert!(value.get("error").is_some());
        assert!(value.get("result").is_none());
        assert_eq!(value["error"]["code"], "invalid_input");
        assert_eq!(value["execution_state"], "not_started");
    }

    #[test]
    fn unknown_state_serializes_and_next_moves_are_static() {
        let moves = Envelope::next_moves_unknown();
        let value = serde_json::to_value(&moves).unwrap();
        assert_eq!(value[0]["action"], "verify_state");
        // No next move carries target-controlled text.
        assert!(
            serde_json::to_string(&moves)
                .unwrap()
                .contains("read-only diagnostics")
        );
    }

    #[test]
    fn next_moves_state_matrix_covers_every_error_kind() {
        let hostile = "TARGET-CONTROLLED-MARKER";
        let cases = [
            (
                ErrorKind::InvalidInput,
                "invalid_input",
                "fix_parameters",
                "correct the rejected parameter values and retry",
                ExecutionState::NotStarted,
                Error::InvalidParameter {
                    name: "x",
                    reason: hostile.into(),
                },
            ),
            (
                ErrorKind::Auth,
                "auth_failed",
                "check_credentials",
                "strict Kerberos is required; verify the operator-side credential cache (Linux) or domain join (Windows) is valid for this target",
                ExecutionState::NotStarted,
                Error::AuthFailed {
                    alias: hostile.into(),
                },
            ),
            (
                ErrorKind::Unavailable,
                "target_unavailable",
                "check_target_capability",
                "the command or endpoint may be absent on this target; use get_target_info to inspect observed capabilities",
                ExecutionState::NotStarted,
                Error::Connect {
                    alias: hostile.into(),
                },
            ),
            (
                ErrorKind::Busy,
                "target_busy",
                "retry_later",
                "the target is busy; retry after the current operation finishes",
                ExecutionState::NotStarted,
                Error::TargetBusy {
                    alias: hostile.into(),
                },
            ),
            (
                ErrorKind::Deadline,
                "deadline_exceeded",
                "retry_with_shorter_scope",
                "retry with a narrower time window or fewer items, or ask the operator to raise limits.deadline_secs in the configuration",
                ExecutionState::Cancelled,
                Error::Deadline {
                    alias: hostile.into(),
                    deadline_secs: 1,
                },
            ),
            (
                ErrorKind::OutputLimit,
                "output_limit_exceeded",
                "retry_with_larger_limit",
                "raise the limit parameter (up to 500) or add filters to narrow the result set",
                ExecutionState::Completed,
                Error::ResponseOverflow { limit_bytes: 10 },
            ),
            (
                ErrorKind::Cancelled,
                "cancelled",
                "retry_or_narrow",
                "the operation was stopped before completion; inspect the target's current state with read-only diagnostics before re-running, and treat non-idempotent scripts as potentially half-applied",
                ExecutionState::Cancelled,
                Error::Cancelled,
            ),
            (
                ErrorKind::RemoteFailed,
                "remote_failed",
                "inspect_error_stream",
                "the remote pipeline reported errors; inspect the returned error stream data before retrying",
                ExecutionState::Completed,
                Error::RemotePipelineFailed,
            ),
            (
                ErrorKind::Unknown,
                "outcome_unknown",
                "verify_state",
                "the terminal state is unknown; inspect the target's current state with read-only diagnostics before deciding anything, and treat non-idempotent scripts as potentially half-applied",
                ExecutionState::Unknown,
                Error::UnknownOutcome {
                    alias: hostile.into(),
                },
            ),
        ];

        for (kind, code, action, hint, state, error) in cases {
            assert_eq!(kind.code(), code);
            let moves = Envelope::next_moves_for_kind(kind, hostile, hostile);
            assert_eq!(
                moves.iter().map(|item| item.action).collect::<Vec<_>>(),
                vec![action]
            );
            assert_eq!(moves[0].hint, hint, "{kind:?} hint");
            let moves_json = serde_json::to_string(&moves).unwrap();
            if matches!(kind, ErrorKind::Busy) {
                // The busy move suggests retrying the same target alias; that
                // alias is the envelope's own target value, not new
                // target-controlled text.
                assert_eq!(moves[0].args["target"], json!(hostile));
            } else {
                assert!(
                    !moves_json.contains(hostile),
                    "{kind:?} moves must be static"
                );
            }

            let envelope = Envelope::failure(
                "safe-alias".into(),
                "req-matrix".into(),
                state,
                Duration::ZERO,
                &error,
                moves,
            );
            let value = serde_json::to_value(envelope).unwrap();
            assert_eq!(value["error"]["code"], code);
            assert_eq!(
                value["execution_state"],
                serde_json::to_value(state).unwrap()
            );
            assert_eq!(value["next_moves"][0]["action"], action);
        }
    }

    #[test]
    fn all_states_serialize_snake_case() {
        for (state, name) in [
            (ExecutionState::NotStarted, "not_started"),
            (ExecutionState::Completed, "completed"),
            (ExecutionState::Failed, "failed"),
            (ExecutionState::Cancelled, "cancelled"),
            (ExecutionState::Unknown, "unknown"),
        ] {
            assert_eq!(serde_json::to_value(state).unwrap(), json!(name));
        }
    }
}
