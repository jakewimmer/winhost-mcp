//! Fixed operational limits and constants.
//!
//! Startup-configured limits (`config::Limits`) must stay within these
//! ceilings; tool-requested values are bounded by the effective startup
//! configuration. These are application and decoder retention limits, not a
//! hard process-memory guarantee.

use std::time::Duration;

/// Maximum decoded size of a single WSMan/PSRP message.
pub const MAX_DECODED_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum cumulative decoded bytes for one pipeline lifetime.
pub const MAX_PIPELINE_CUMULATIVE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum serialized size of one MCP response, including both structured and
/// text representations and JSON escaping.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum serialized size of a JSON-RPC request ID accepted by the server.
///
/// This is an implementation limit bounding response-frame size, not a
/// protocol constraint: the MCP specification imposes no limit on request-ID
/// length. IDs above this bound are rejected with a JSON-RPC error frame that
/// still echoes the oversized ID, so that rejected error frame can be
/// inflated by the client's own input.
pub const MAX_REQUEST_ID_BYTES: usize = 128;

/// Bytes reserved for the JSON-RPC wrapper around an MCP tool result.
///
/// This covers a maximum-length accepted serialized request ID, JSON-RPC
/// fields, punctuation, and a margin. Oversized IDs are rejected before tool
/// routing or listing; rmcp's error envelope still echoes the ID as described
/// above.
pub const RESPONSE_FRAME_OVERHEAD_BYTES: usize = 192;

/// Maximum size of one individual decoded string value.
pub const MAX_STRING_VALUE_BYTES: usize = 64 * 1024;

/// Maximum number of records retained across all streams for one pipeline.
pub const MAX_RETAINED_RECORDS: usize = 1000;

/// Maximum JSON nesting depth accepted in decoded PSRP payloads.
pub const MAX_NESTING_DEPTH: usize = 32;

/// Maximum accepted PowerShell script size for arbitrary execution.
pub const MAX_SCRIPT_BYTES: usize = 64 * 1024;

/// Default deadline for one diagnostic tool operation.
pub const DEFAULT_DIAGNOSTIC_DEADLINE: Duration = Duration::from_secs(30);

/// Default deadline for one arbitrary-execution operation.
pub const DEFAULT_EXECUTION_DEADLINE: Duration = Duration::from_secs(60);

/// Largest operator-configurable operation deadline.
pub const MAX_CONFIGURED_DEADLINE: Duration = Duration::from_secs(300);

/// Grace period to drain a pipeline to terminal acknowledgement after a stop
/// request before the connection is closed or quarantined.
pub const CANCELLATION_GRACE: Duration = Duration::from_secs(5);

/// Maximum concurrent operations across all targets.
pub const MAX_ACTIVE_OPERATIONS: usize = 4;

/// Maximum one operation per target at a time.
pub const MAX_OPERATIONS_PER_TARGET: usize = 1;

/// Maximum admitted operations per rolling rate-limit window (sliding
/// window). The MCP specification requires servers to rate-limit tool
/// invocations; admissions are counted when they start, not when they finish.
pub const MAX_OPERATIONS_PER_MINUTE: usize = 60;

/// Length of the admission rate-limit sliding window.
pub const OPERATION_RATE_WINDOW: Duration = Duration::from_secs(60);

/// Maximum number of cached diagnostic connection pools.
pub const MAX_CACHED_POOLS: usize = 8;

/// Idle timeout for a cached connection pool entry.
pub const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default number of list items returned by list diagnostics.
pub const DEFAULT_LIST_ITEMS: usize = 100;

/// Maximum number of items any list diagnostic will return.
pub const MAX_LIST_ITEMS: usize = 500;

/// Default number of event records returned by a query.
pub const DEFAULT_EVENT_COUNT: usize = 50;

/// Maximum number of event records a single query may return.
pub const MAX_EVENT_COUNT: usize = 500;

/// Default event query look-back window when no explicit range is given.
pub const DEFAULT_EVENT_WINDOW_HOURS: u32 = 24;

/// Maximum distinct counter paths accepted per get_performance_counters call.
pub const MAX_COUNTER_PATHS: usize = 16;

/// Minimum counter samples per get_performance_counters call.
pub const MIN_COUNTER_SAMPLES: u32 = 1;

/// Maximum counter samples per get_performance_counters call.
pub const MAX_COUNTER_SAMPLES: u32 = 10;

/// Minimum interval between counter samples, in seconds.
pub const MIN_COUNTER_INTERVAL_SECONDS: u32 = 1;

/// Maximum interval between counter samples, in seconds.
pub const MAX_COUNTER_INTERVAL_SECONDS: u32 = 10;

/// Standard WinRM HTTP port.
pub const DEFAULT_HTTP_PORT: u16 = 5985;

/// Standard WinRM HTTPS port.
pub const DEFAULT_HTTPS_PORT: u16 = 5986;

/// Fixed WSMan endpoint path for WinRM remoting.
pub const WS_MAN_PATH: &str = "/wsman";

/// Longest accepted canonical FQDN.
pub const MAX_HOSTNAME_LEN: usize = 253;

/// The aggregate extra-item read used to detect that a target holds more
/// matching records than the requested limit, without fetching them.
pub const OVERFLOW_PROBE_ITEMS: usize = 1;

/// Exit code for normal, locally verified cleanup.
pub const EXIT_OK: i32 = 0;

/// Exit code for a runtime failure or locally uncertain cleanup.
pub const EXIT_RUNTIME: i32 = 1;

/// Exit code for a startup/configuration failure before serving.
pub const EXIT_STARTUP: i32 = 2;
