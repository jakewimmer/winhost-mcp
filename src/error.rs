//! Error model for configuration, tool input validation, transport, and
//! execution lifecycle.
//!
//! Redaction property: no variant ever carries credential values, script
//! bodies, remote event/message text, raw library error chains, or
//! credential-bearing URLs. Messages are lowercase sentence fragments suitable
//! for composing as "failed to {message}".

use std::time::Duration;

/// Coarse failure categories used by the response envelope and next-move
/// guidance. Each maps to exactly one documented error code family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    /// Caller-supplied input or scope was rejected before any connection.
    InvalidInput,
    /// Authentication or authorization against the target failed.
    Auth,
    /// The target rejected the operation: unreachable endpoint, missing
    /// cmdlet, or missing capability.
    Unavailable,
    /// The target or operation is busy at the admission boundary.
    Busy,
    /// The operation exceeded its deadline.
    Deadline,
    /// Output exceeded a retention or serialization budget.
    OutputLimit,
    /// A stop was requested and acknowledged (deadline or client
    /// cancellation); the operation did not complete.
    Cancelled,
    /// The remote pipeline reached a failed terminal state.
    RemoteFailed,
    /// Dispatch happened but the terminal outcome could not be determined.
    Unknown,
}

impl ErrorKind {
    /// Stable machine-readable code for the response envelope.
    pub fn code(self) -> &'static str {
        match self {
            ErrorKind::InvalidInput => "invalid_input",
            ErrorKind::Auth => "auth_failed",
            ErrorKind::Unavailable => "target_unavailable",
            ErrorKind::Busy => "target_busy",
            ErrorKind::Deadline => "deadline_exceeded",
            ErrorKind::OutputLimit => "output_limit_exceeded",
            ErrorKind::Cancelled => "cancelled",
            ErrorKind::RemoteFailed => "remote_failed",
            ErrorKind::Unknown => "outcome_unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    // Configuration (startup).
    #[error("invalid configuration: {reason}")]
    InvalidConfig { reason: String },

    #[error("invalid configuration file {path}: {reason}")]
    ConfigParse { path: String, reason: String },

    #[error("failed to read configuration file {path}")]
    ConfigRead { path: String },

    #[error("invalid boolean for {name}: {value}; expected true or false")]
    InvalidBoolean { name: &'static str, value: String },

    #[error("target {alias} and host {host} collide with an existing inventory entry")]
    TargetCollision { alias: String, host: String },

    // Tool input validation (before connection).
    #[error("invalid parameter {name}: {reason}")]
    InvalidParameter { name: &'static str, reason: String },

    #[error(
        "unknown target {alias}; it is not in the configured inventory and unlisted targets are disabled"
    )]
    TargetNotAllowed { alias: String },

    #[error("tool {tool} is disabled; arbitrary execution requires the allow-execution opt-in")]
    ExecutionDisabled { tool: &'static str },

    // Admission and lifecycle.
    #[error("the server is shutting down and rejects new operations")]
    ShuttingDown,

    #[error(
        "target {alias} already has an operation in flight; one operation per target at a time"
    )]
    TargetBusy { alias: String },

    #[error("the server is at its concurrency limit of {limit} operations; retry later")]
    AdmissionOverflow { limit: usize },

    #[error("rate limit exceeded ({limit} operations/minute); retry later")]
    RateLimited { limit: usize },

    // Transport and execution failures (payload-free).
    #[error("failed to establish a Kerberos-authenticated session to {alias}")]
    Connect { alias: String },

    #[error("authentication to {alias} failed under strict Kerberos; no fallback is attempted")]
    AuthFailed { alias: String },

    #[error(
        "transport protection is unavailable for {alias}; refusing to send unprotected application traffic"
    )]
    ProtectionUnavailable { alias: String },

    #[error(
        "transport configuration for {alias} is not supported by the remoting library: {reason}"
    )]
    TransportUnsupported { alias: String, reason: String },

    #[error("operation on {alias} exceeded the deadline of {deadline_secs}s")]
    Deadline { alias: String, deadline_secs: u64 },

    #[error(
        "pipeline stop on {alias} did not reach a terminal acknowledgement within the grace period; the connection was discarded"
    )]
    StopUncertain { alias: String },

    #[error("the remote pipeline ended in an unknown terminal state on {alias}")]
    UnknownOutcome { alias: String },

    // Output limits.
    #[error(
        "output exceeded the cumulative byte budget of {limit_bytes} bytes; results are incomplete"
    )]
    CumulativeOverflow { limit_bytes: usize },

    #[error("output exceeded the {limit} record retention budget; results are incomplete")]
    RecordOverflow { limit: usize },

    #[error(
        "a decoded value exceeded the {limit_bytes} byte string budget; results are incomplete"
    )]
    StringOverflow { limit_bytes: usize },

    #[error("decoded payload nesting exceeded the maximum depth of {depth}")]
    NestingOverflow { depth: usize },

    #[error("the serialized response exceeded the {limit_bytes} byte response budget")]
    ResponseOverflow { limit_bytes: usize },

    // Capability.
    #[error("{command} is not available on this target or endpoint: {reason}")]
    CommandUnavailable { command: String, reason: String },

    // Post-dispatch remote outcomes (payload-free messages; remote error
    // text travels in the envelope error data, never in these messages).
    #[error("the remote pipeline reported errors; see the error stream data")]
    RemotePipelineFailed,

    #[error("the operation was cancelled before completion")]
    Cancelled,
}

impl Error {
    /// Coarse category for the response envelope.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Error::InvalidConfig { .. }
            | Error::ConfigParse { .. }
            | Error::ConfigRead { .. }
            | Error::InvalidBoolean { .. }
            | Error::TargetCollision { .. }
            | Error::InvalidParameter { .. }
            | Error::TargetNotAllowed { .. }
            | Error::ExecutionDisabled { .. } => ErrorKind::InvalidInput,
            Error::AuthFailed { .. } => ErrorKind::Auth,
            Error::Connect { .. }
            | Error::ProtectionUnavailable { .. }
            | Error::TransportUnsupported { .. }
            | Error::CommandUnavailable { .. } => ErrorKind::Unavailable,
            Error::ShuttingDown => ErrorKind::Busy,
            Error::TargetBusy { .. }
            | Error::AdmissionOverflow { .. }
            | Error::RateLimited { .. } => ErrorKind::Busy,
            Error::Deadline { .. } => ErrorKind::Deadline,
            Error::RemotePipelineFailed => ErrorKind::RemoteFailed,
            Error::Cancelled => ErrorKind::Cancelled,
            Error::CumulativeOverflow { .. }
            | Error::RecordOverflow { .. }
            | Error::StringOverflow { .. }
            | Error::NestingOverflow { .. }
            | Error::ResponseOverflow { .. } => ErrorKind::OutputLimit,
            Error::StopUncertain { .. } | Error::UnknownOutcome { .. } => ErrorKind::Unknown,
        }
    }

    /// Whether this error means "the caller's request was rejected before any
    /// connection or dispatch". These surface as MCP INVALID_PARAMS protocol
    /// errors; everything else becomes a tool error result after dispatch.
    pub fn is_pre_dispatch(&self) -> bool {
        matches!(
            self,
            Error::InvalidParameter { .. }
                | Error::TargetNotAllowed { .. }
                | Error::ExecutionDisabled { .. }
                | Error::ShuttingDown
        )
    }

    /// Whether execution state after this error is genuinely unknown (as
    /// opposed to a clean, locally observed terminal state).
    pub fn is_uncertain(&self) -> bool {
        matches!(
            self,
            Error::StopUncertain { .. } | Error::UnknownOutcome { .. }
        )
    }

    /// Deadline value for deadline errors, for envelope reporting.
    pub fn deadline(&self) -> Option<Duration> {
        match self {
            Error::Deadline { deadline_secs, .. } => Some(Duration::from_secs(*deadline_secs)),
            _ => None,
        }
    }
}
