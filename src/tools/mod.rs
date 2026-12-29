//! Shared tool dispatch: target resolution, admission, runtime execution,
//! and envelope mapping shared by every tool handler.

pub mod diagnostics;
pub mod execution;

use std::sync::Arc;
use std::time::Instant;

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, ContentBlock, ErrorCode};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::backend::adapter::{InvokeOutcome, ParamValue, PipelineKind, StreamData, Transport};
use crate::backend::runtime::{OperationRunner, OperationSpec, RunVerdict, StopCause};
use crate::config::Config;
use crate::error::Error;
use crate::response::{Envelope, ExecutionState};

/// Build one MCP result carrying the envelope as both structured content and
/// an identical JSON text block (same serialization, no divergence).
pub fn envelope_result(envelope: Value) -> CallToolResult {
    let mut result = call_tool_result(&envelope);
    if response_exceeds_budget(&result) {
        result = call_tool_result(&response_overflow_envelope(&envelope));
        if response_exceeds_budget(&result) {
            result = call_tool_result(&minimal_response_overflow_envelope());
        }
    }
    result
}

fn response_exceeds_budget(result: &CallToolResult) -> bool {
    serde_json::to_vec(result)
        .expect("MCP tool result serializes to JSON")
        .len()
        .saturating_add(crate::limits::RESPONSE_FRAME_OVERHEAD_BYTES)
        > crate::limits::MAX_RESPONSE_BYTES
}

fn call_tool_result(envelope: &Value) -> CallToolResult {
    let text = envelope.to_string();
    let mut result = if envelope.get("error").is_some() {
        CallToolResult::structured_error(envelope.clone())
    } else {
        CallToolResult::structured(envelope.clone())
    };
    result.content = vec![ContentBlock::text(text)];
    result
}

fn response_overflow_envelope(original: &Value) -> Value {
    let error = Error::ResponseOverflow {
        limit_bytes: crate::limits::MAX_RESPONSE_BYTES,
    };
    let next_moves = Envelope::next_moves_for_kind(error.kind(), "local", default_filter_key())
        .into_iter()
        .map(|movement| {
            json!({
                "action": movement.action,
                "hint": movement.hint,
                "args": movement.args,
            })
        })
        .collect::<Vec<_>>();
    let execution_state = original
        .get("execution_state")
        .and_then(Value::as_str)
        .filter(|state| {
            matches!(
                *state,
                "not_started" | "completed" | "failed" | "cancelled" | "unknown"
            )
        })
        .unwrap_or("unknown");
    json!({
        "version": crate::response::ENVELOPE_VERSION,
        "target": bounded_identity(original.get("target"), "local"),
        "request_id": bounded_identity(original.get("request_id"), "response-overflow"),
        "execution_state": execution_state,
        "complete": false,
        "elapsed_ms": 0,
        "next_moves": next_moves,
        "error": {
            "code": error.kind().code(),
            "message": format!(
                "the serialized response exceeded the {} byte response budget",
                crate::limits::MAX_RESPONSE_BYTES
            ),
            "partial_output": false,
        },
    })
}

fn bounded_identity(value: Option<&Value>, fallback: &str) -> String {
    value
        .and_then(Value::as_str)
        .map(|identity| identity.chars().take(64).collect())
        .unwrap_or_else(|| fallback.to_owned())
}

fn minimal_response_overflow_envelope() -> Value {
    json!({
        "version": crate::response::ENVELOPE_VERSION,
        "target": "<oversized>",
        "request_id": "<oversized>",
        "execution_state": "unknown",
        "complete": false,
        "elapsed_ms": 0,
        "error": {
            "code": "output_limit_exceeded",
            "message": "the serialized response exceeded the response budget",
            "partial_output": false,
        },
    })
}

/// Map the startup-disabled execution-gate denial to a standard MCP
/// invalid-parameter error, with safe next moves attached as structured
/// error data. The gated tool is absent from the catalogue, so calling it
/// follows the unknown-tool precedent and stays a protocol error rather
/// than a tool execution error.
pub fn invalid_parameter_with_moves(error: &Error) -> McpError {
    let next_moves: Vec<Value> = Envelope::next_moves_for_error(error)
        .iter()
        .map(|m| json!({ "action": m.action, "hint": m.hint, "args": m.args }))
        .collect();
    McpError::new(
        ErrorCode::INVALID_PARAMS,
        error.to_string(),
        Some(json!({ "next_moves": next_moves })),
    )
}

/// Build the isError tool result for a rejected but well-formed call to an
/// available tool: per the MCP specification, input validation and
/// target-policy failures are tool execution errors, not JSON-RPC protocol
/// errors. The envelope carries the caller's target string verbatim; the
/// response budget enforced by [`envelope_result`] bounds hostile values.
pub fn validation_error_result(tool: &str, target: &str, error: &Error) -> CallToolResult {
    let envelope = Envelope::failure(
        target.to_string(),
        tool.to_string(),
        ExecutionState::NotStarted,
        std::time::Duration::ZERO,
        error,
        Envelope::next_moves_for_error(error),
    )
    .into_json();
    envelope_result(envelope)
}

/// Serialize retained streams for envelope error data.
pub fn streams_to_value(streams: &StreamData) -> Value {
    serde_json::to_value(streams).unwrap_or(Value::Null)
}

/// Generate a server-assigned operation identifier.
pub fn new_request_id() -> String {
    format!("op-{}", uuid::Uuid::new_v4())
}

/// Map a [`RunVerdict`] to the response envelope with truthful state and
/// exactly one of result/error.
pub fn verdict_to_envelope(
    target_alias: &str,
    request_id: &str,
    started: Instant,
    verdict: RunVerdict,
    filter_key: &'static str,
    deadline: std::time::Duration,
) -> Value {
    let elapsed = started.elapsed();
    match verdict {
        RunVerdict::Terminal(outcome) => {
            terminal_envelope(target_alias, request_id, elapsed, outcome, filter_key)
        }
        RunVerdict::Stopped { cause, partial } => {
            stopped_envelope(target_alias, request_id, elapsed, deadline, cause, partial)
        }
        RunVerdict::Uncertain { cause } => {
            let error = match cause {
                StopCause::Deadline => Error::Deadline {
                    alias: target_alias.to_string(),
                    deadline_secs: deadline.as_secs(),
                },
                StopCause::ClientCancellation | StopCause::Shutdown => Error::StopUncertain {
                    alias: target_alias.to_string(),
                },
            };
            failure_envelope(
                target_alias,
                request_id,
                elapsed,
                ExecutionState::Unknown,
                &error,
                None,
                filter_key,
            )
        }
        RunVerdict::TransportFailed(error) => {
            let state = if error.is_uncertain() {
                ExecutionState::Unknown
            } else {
                ExecutionState::NotStarted
            };
            failure_envelope(
                target_alias,
                request_id,
                elapsed,
                state,
                &error,
                None,
                filter_key,
            )
        }
    }
}

/// Envelope for a pipeline that reached a terminal state on its own.
fn terminal_envelope(
    target_alias: &str,
    request_id: &str,
    elapsed: std::time::Duration,
    outcome: InvokeOutcome,
    filter_key: &'static str,
) -> Value {
    let state = outcome.state;
    let streams = streams_to_value(&outcome.streams);
    if let Some(kind) = outcome.overflow {
        let error = Error::kind_overflow(kind);
        return failure_envelope(
            target_alias,
            request_id,
            elapsed,
            state,
            &error,
            Some(streams),
            filter_key,
        );
    }
    match state {
        ExecutionState::Completed if outcome.streams.has_nonterminating_error() => {
            // Completed with visible nonterminating errors: error envelope
            // carrying the retained streams, so errors are visible AND the
            // partial data is preserved.
            failure_envelope(
                target_alias,
                request_id,
                elapsed,
                ExecutionState::Completed,
                &Error::RemotePipelineFailed,
                Some(streams),
                filter_key,
            )
        }
        ExecutionState::Completed => Envelope::success(
            target_alias.to_string(),
            request_id.to_string(),
            ExecutionState::Completed,
            true,
            elapsed,
            json!({ "streams": streams }),
            vec![],
        )
        .into_json(),
        ExecutionState::Failed => failure_envelope(
            target_alias,
            request_id,
            elapsed,
            ExecutionState::Failed,
            &Error::RemotePipelineFailed,
            Some(streams),
            filter_key,
        ),
        _ => failure_envelope(
            target_alias,
            request_id,
            elapsed,
            ExecutionState::Unknown,
            &Error::UnknownOutcome {
                alias: target_alias.to_string(),
            },
            None,
            filter_key,
        ),
    }
}

/// Envelope for a stop that was acknowledged within the grace period.
fn stopped_envelope(
    target_alias: &str,
    request_id: &str,
    elapsed: std::time::Duration,
    deadline: std::time::Duration,
    cause: StopCause,
    partial: Option<InvokeOutcome>,
) -> Value {
    let data = partial.as_ref().map(|o| streams_to_value(&o.streams));
    let error = match cause {
        StopCause::Deadline => Error::Deadline {
            alias: target_alias.to_string(),
            deadline_secs: deadline.as_secs(),
        },
        StopCause::ClientCancellation | StopCause::Shutdown => Error::Cancelled,
    };
    failure_envelope(
        target_alias,
        request_id,
        elapsed,
        ExecutionState::Cancelled,
        &error,
        data,
        "filter",
    )
}

/// Build the failure envelope with kind-appropriate next moves.
fn failure_envelope(
    target_alias: &str,
    request_id: &str,
    elapsed: std::time::Duration,
    state: ExecutionState,
    error: &Error,
    data: Option<Value>,
    filter_key: &'static str,
) -> Value {
    let moves = Envelope::next_moves_for_kind(error.kind(), target_alias, filter_key);
    Envelope::failure_with_data(
        target_alias.to_string(),
        request_id.to_string(),
        state,
        elapsed,
        error,
        moves,
        data,
    )
    .into_json()
}

/// Default filter key suggested on overflow (per-tool handlers may override
/// by pre-building moves; shared path keeps one generic key).
fn default_filter_key() -> &'static str {
    "filter"
}

/// Execute one diagnostic through the shared lifecycle and produce the
/// envelope result.
pub async fn run_diagnostic<T: Transport>(
    runner: &OperationRunner<T>,
    config: &Config,
    tool: &'static str,
    target_name: &str,
    script: String,
    parameters: Vec<(String, ParamValue)>,
    cancel: CancellationToken,
) -> Result<CallToolResult, McpError> {
    let target = match config.resolve_target(target_name) {
        Ok(target) => target,
        // Input validation and target-policy rejections for a well-formed
        // call to an available tool are tool execution errors.
        Err(error @ (Error::TargetNotAllowed { .. } | Error::InvalidParameter { .. })) => {
            return Ok(validation_error_result(tool, target_name, &error));
        }
        Err(error) => {
            let envelope = failure_envelope(
                target_name,
                &new_request_id(),
                std::time::Duration::ZERO,
                ExecutionState::NotStarted,
                &error,
                None,
                "filter",
            );
            return Ok(envelope_result(envelope));
        }
    };
    let request_id = new_request_id();
    let normalized_target = target_name.trim().to_ascii_lowercase();
    let safe_target = if config.targets.contains_key(&normalized_target) {
        normalized_target.as_str()
    } else {
        "unlisted"
    };
    let spec = OperationSpec {
        request_id: request_id.clone(),
        target,
        kind: PipelineKind::Diagnostic,
        script,
        parameters,
        deadline: config.limits.diagnostic_deadline,
    };
    let started = Instant::now();
    let verdict = runner.run(spec, cancel).await;
    let status = if matches!(verdict, RunVerdict::Terminal(_)) {
        "completed"
    } else {
        "failed"
    };
    crate::log_operation!(
        tool,
        safe_target,
        request_id,
        started.elapsed().as_millis() as u64,
        status
    );
    let envelope = verdict_to_envelope(
        target_name,
        &request_id,
        started,
        verdict,
        default_filter_key(),
        config.limits.diagnostic_deadline,
    );
    Ok(envelope_result(envelope))
}

/// Shared runner construction.
pub fn make_runner<T: Transport>(transport: Arc<T>) -> OperationRunner<T> {
    OperationRunner::new(
        transport,
        Arc::new(crate::backend::admission::OperationGate::new()),
    )
}

impl Error {
    /// Overflow error by retained-budget kind.
    pub fn kind_overflow(kind: crate::backend::adapter::OverflowKind) -> Error {
        match kind {
            crate::backend::adapter::OverflowKind::CumulativeBytes => Error::CumulativeOverflow {
                limit_bytes: crate::limits::MAX_PIPELINE_CUMULATIVE_BYTES,
            },
            crate::backend::adapter::OverflowKind::Records => Error::RecordOverflow {
                limit: crate::limits::MAX_RETAINED_RECORDS,
            },
            crate::backend::adapter::OverflowKind::StringBytes => Error::StringOverflow {
                limit_bytes: crate::limits::MAX_STRING_VALUE_BYTES,
            },
            crate::backend::adapter::OverflowKind::Nesting => Error::NestingOverflow {
                depth: crate::limits::MAX_NESTING_DEPTH,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn emitted_text(result: &CallToolResult) -> &str {
        result.content[0]
            .as_text()
            .expect("envelope result has text content")
            .text
            .as_str()
    }

    fn wire_size(result: &CallToolResult) -> usize {
        serde_json::to_vec(result)
            .expect("call-tool result serializes to JSON")
            .len()
    }

    #[test]
    fn envelope_result_replaces_oversized_serialization() {
        let envelope = json!({"execution_state": "completed", "target":"alias-a", "request_id":"req-1", "result": "x".repeat(700_000)});
        let result = envelope_result(envelope);
        let text = emitted_text(&result);
        assert!(wire_size(&result) <= crate::limits::MAX_RESPONSE_BYTES);
        let value: Value = serde_json::from_str(text).unwrap();
        assert_eq!(value["execution_state"], "completed");
        assert_eq!(value["complete"], false);
        assert_eq!(value["error"]["code"], "output_limit_exceeded");
        assert_eq!(value["target"], "alias-a");
        assert_eq!(value["request_id"], "req-1");
        assert_eq!(
            serde_json::to_value(&result).unwrap()["isError"],
            json!(true),
            "overflow envelope must be a protocol error"
        );
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("serialized response exceeded")
        );
        assert_eq!(value["next_moves"][0]["action"], "retry_with_larger_limit");
    }

    #[test]
    fn overflow_fallback_preserves_only_valid_execution_states() {
        for (state, expected) in [
            (Some("not_started"), "not_started"),
            (Some("completed"), "completed"),
            (Some("failed"), "failed"),
            (Some("cancelled"), "cancelled"),
            (Some("unknown"), "unknown"),
            (Some("unexpected"), "unknown"),
            (None, "unknown"),
        ] {
            let mut original = json!({
                "execution_state": state,
                "target": "alias-a",
                "request_id": "req-1",
                "result": "x".repeat(700_000)
            });
            if state.is_none() {
                original.as_object_mut().unwrap().remove("execution_state");
            }

            let fallback = response_overflow_envelope(&original);

            assert_eq!(fallback["execution_state"], expected);
            assert_eq!(fallback["complete"], false);
            assert_eq!(fallback["error"]["code"], "output_limit_exceeded");
        }
    }

    #[test]
    fn envelope_result_replaces_quote_heavy_wire_overflow() {
        let value = json!({
            "target": "alias-a",
            "request_id": "req-quotes",
            "result": "\"".repeat(190_000)
        });
        assert!(value.to_string().len().saturating_mul(2) < crate::limits::MAX_RESPONSE_BYTES);
        let result = envelope_result(value);
        let wire: Value = serde_json::to_value(&result).unwrap();
        assert_eq!(wire["isError"], json!(true));
        let envelope: Value = serde_json::from_str(emitted_text(&result)).unwrap();
        assert_eq!(envelope["error"]["code"], "output_limit_exceeded");
        assert_eq!(envelope["target"], "alias-a");
        assert_eq!(envelope["request_id"], "req-quotes");
        assert!(wire_size(&result) <= crate::limits::MAX_RESPONSE_BYTES);
    }

    #[test]
    fn envelope_result_accepts_exact_wire_representation_limit() {
        let empty_envelope = json!({"x": ""});
        let empty_text = empty_envelope.to_string();
        let mut empty_result = CallToolResult::structured(empty_envelope);
        empty_result.content = vec![ContentBlock::text(empty_text)];
        let result_budget =
            crate::limits::MAX_RESPONSE_BYTES - crate::limits::RESPONSE_FRAME_OVERHEAD_BYTES;
        let padding_size = (result_budget - wire_size(&empty_result)) / 2;
        let envelope = json!({"x": "x".repeat(padding_size)});
        let result = envelope_result(envelope);
        let text = emitted_text(&result);
        assert_eq!(wire_size(&result), result_budget);
        let value: Value = serde_json::from_str(text).unwrap();
        assert!(value["x"].is_string());
        assert!(value.get("error").is_none());
    }

    #[test]
    fn envelope_result_replaces_one_byte_over_full_response_budget() {
        let empty_envelope = json!({"x": ""});
        let empty_text = empty_envelope.to_string();
        let mut empty_result = CallToolResult::structured(empty_envelope);
        empty_result.content = vec![ContentBlock::text(empty_text)];
        let result_budget =
            crate::limits::MAX_RESPONSE_BYTES - crate::limits::RESPONSE_FRAME_OVERHEAD_BYTES;
        let padding_size = (result_budget - wire_size(&empty_result)) / 2 + 1;
        let envelope = json!({"x": "x".repeat(padding_size)});

        let result = envelope_result(envelope);

        let wire: Value = serde_json::to_value(&result).unwrap();
        assert_eq!(wire["isError"], json!(true));
        assert!(
            wire_size(&result) + crate::limits::RESPONSE_FRAME_OVERHEAD_BYTES
                <= crate::limits::MAX_RESPONSE_BYTES
        );
    }

    #[test]
    fn overflow_fallback_bounds_untrusted_identity_metadata() {
        let envelope = json!({
            "target": "t".repeat(600_000),
            "request_id": "r".repeat(600_000),
            "execution_state": "unknown",
            "result": "output"
        });

        let result = envelope_result(envelope);

        let result_wire: Value = serde_json::to_value(&result).unwrap();
        let fallback: Value = serde_json::from_str(emitted_text(&result)).unwrap();
        assert_eq!(result_wire["isError"], json!(true));
        assert!(fallback["target"].as_str().unwrap().len() <= 64);
        assert!(fallback["request_id"].as_str().unwrap().len() <= 64);
        assert!(
            wire_size(&result) + crate::limits::RESPONSE_FRAME_OVERHEAD_BYTES
                <= crate::limits::MAX_RESPONSE_BYTES
        );
    }

    #[test]
    fn envelope_result_sets_is_error_from_failure_envelope() {
        let envelope = json!({"error": {"code": "invalid_input"}, "result": null});
        let result = envelope_result(envelope.clone());
        let wire = serde_json::to_value(&result).unwrap();
        assert_eq!(wire["isError"], json!(true));
        assert_eq!(wire["structuredContent"], envelope);
        assert_eq!(wire["content"][0]["text"], envelope.to_string());
    }

    #[test]
    fn envelope_result_leaves_success_without_is_error() {
        let envelope = json!({"result": {"ok": true}});
        let result = envelope_result(envelope.clone());
        let wire = serde_json::to_value(&result).unwrap();
        assert_ne!(wire.get("isError"), Some(&json!(true)));
        assert_eq!(wire["structuredContent"], envelope);
        assert_eq!(wire["content"][0]["text"], envelope.to_string());
    }

    #[test]
    fn validation_error_result_carries_not_started_invalid_input_envelope() {
        let error = Error::TargetNotAllowed {
            alias: "ghost.example.com".to_string(),
        };
        let result = validation_error_result("get_system_info", "ghost.example.com", &error);
        let wire: Value = serde_json::to_value(&result).unwrap();
        assert_eq!(wire["isError"], json!(true));
        let envelope = wire["structuredContent"].clone();
        assert_eq!(envelope["target"], "ghost.example.com");
        assert_eq!(envelope["execution_state"], "not_started");
        assert_eq!(envelope["error"]["code"], "invalid_input");
        assert!(!envelope["next_moves"].as_array().unwrap().is_empty());
        // The text block mirrors the structured content exactly.
        let text: Value = serde_json::from_str(emitted_text(&result)).unwrap();
        assert_eq!(text, envelope);
    }

    #[test]
    fn validation_error_result_bounds_hostile_target_values() {
        let hostile = "t".repeat(600_000);
        let error = Error::TargetNotAllowed {
            alias: hostile.clone(),
        };
        let result = validation_error_result("get_system_info", &hostile, &error);
        let wire: Value = serde_json::to_value(&result).unwrap();
        assert_eq!(wire["isError"], json!(true));
        assert!(
            wire_size(&result) + crate::limits::RESPONSE_FRAME_OVERHEAD_BYTES
                <= crate::limits::MAX_RESPONSE_BYTES,
            "hostile target must not exceed the response budget"
        );
    }
}
