// pattern: Imperative Shell
//! MCP tool wiring: two discovery tools, thirteen diagnostic tools, and the
//! explicitly gated execute_powershell tool.
//!
//! Input validation and target-policy rejections for a well-formed call to
//! an available tool surface as isError tool results carrying the standard
//! envelope (execution_state not_started, error code invalid_input, next
//! moves) before any connection: per the MCP specification, input
//! validation errors are tool execution errors. Post-dispatch failures
//! surface as envelope-carrying tool results with truthful execution
//! state. Malformed requests, unknown tools, and the startup-disabled
//! execute_powershell remain JSON-RPC protocol errors. Scripts, remote
//! bodies, and credentials never enter protocol errors or logs. Client
//! cancellation arrives through the rmcp SDK: each request's `context.ct`
//! is cancelled by the SDK on notifications/cancelled, and handlers pass
//! that token to the runner.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ErrorCode, Implementation, ServerCapabilities, ServerConfig};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData as McpError, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::backend::adapter::Transport;
use crate::backend::admission::OperationGate;
use crate::backend::runtime::OperationRunner;
use crate::config::{Config, Transport as WireTransport};
use crate::error::Error;
use crate::response::ExecutionState;
use crate::tools::diagnostics as diag;
use crate::tools::execution as exec;
use crate::tools::{
    envelope_result, invalid_parameter_with_moves, run_diagnostic, validation_error_result,
    verdict_to_envelope,
};

/// Parse an RFC 3339 UTC timestamp, requiring an explicit offset so the
/// instant is unambiguous.
fn parse_utc_timestamp(
    name: &'static str,
    raw: &str,
) -> Result<chrono::DateTime<chrono::Utc>, Error> {
    chrono::DateTime::parse_from_rfc3339(raw.trim())
        .map(|parsed| parsed.into())
        .map_err(|_| Error::InvalidParameter {
            name,
            reason: format!(
                "\"{}\" is not a valid RFC 3339 timestamp; use e.g. 2026-01-02T03:04:05Z",
                raw.trim()
            ),
        })
}

pub struct WinHostServer<T: Transport> {
    config: Arc<Config>,
    runner: Arc<OperationRunner<T>>,
    tool_router: ToolRouter<Self>,
}

impl<T: Transport> WinHostServer<T> {
    pub fn new(config: Config, transport: Arc<T>) -> Self {
        let runner = Arc::new(OperationRunner::new(
            transport,
            Arc::new(OperationGate::new()),
        ));
        let mut tool_router = Self::tool_router();
        if !config.allow_execution {
            // Absent from tool listing AND rejected by the router on call;
            // the method-level gate below remains as defense in depth.
            tool_router.disable_route("execute_powershell");
        }
        Self {
            config: Arc::new(config),
            runner,
            tool_router,
        }
    }

    // -- shared tool plumbing -------------------------------------------------

    /// Validate and assemble SortBy/Order parameters for a list tool.
    fn sort_params(
        tool: &'static str,
        sort_by: Option<String>,
        order: Option<String>,
    ) -> Result<Vec<(String, crate::backend::adapter::ParamValue)>, Error> {
        let mut parameters = diag::tool_sort_by(tool, sort_by)?;
        let default_order = diag::tool_sort_keys(tool)
            .map(|(_, default)| default)
            .unwrap_or("asc");
        // Numeric ranking keys default to descending; identity keys ascending.
        let sort_key = parameters
            .iter()
            .find(|(name, _)| name == "SortBy")
            .and_then(|(_, value)| match value {
                crate::backend::adapter::ParamValue::Text(text) => Some(text.as_str()),
                _ => None,
            })
            .unwrap_or("")
            .to_string();
        let effective_default: &'static str =
            if sort_key == "record_count" || sort_key.ends_with("_bytes") || sort_key == "cpu" {
                "desc"
            } else {
                default_order
            };
        parameters.extend(diag::sort_order(order, effective_default)?);
        Ok(parameters)
    }

    /// Assemble and validate the shared limit/sort parameters used by every
    /// list-shaped diagnostic (target, limit, sort_by, order).
    fn list_tool_params(
        tool: &'static str,
        params: &TargetListParams,
    ) -> Result<Vec<(String, crate::backend::adapter::ParamValue)>, Error> {
        let limit = diag::list_limit("limit", params.limit)?;
        let mut parameters = Self::sort_params(tool, params.sort_by.clone(), params.order.clone())?;
        parameters.push((
            "Limit".to_string(),
            crate::backend::adapter::ParamValue::Integer(i64::from(limit)),
        ));
        Ok(parameters)
    }

    /// Assemble and validate the parameters for query_event_logs.
    fn query_event_logs_params(
        params: &QueryEventLogsParams,
    ) -> Result<Vec<(String, crate::backend::adapter::ParamValue)>, Error> {
        let max_events = diag::event_limit("max_events", params.max_events)?;
        let (start, end) = match (params.start_utc.as_deref(), params.end_utc.as_deref()) {
            // Explicit range: any history the target retains (no lookback cap).
            (Some(raw_start), Some(raw_end)) => {
                let start = parse_utc_timestamp("start_utc", raw_start)?;
                let end = parse_utc_timestamp("end_utc", raw_end)?;
                if start > end {
                    return Err(Error::InvalidParameter {
                        name: "start_utc",
                        reason: "must not be after end_utc".into(),
                    });
                }
                (Some(start), Some(end))
            }
            // One explicit bound: honored as given (open-ended on the other side).
            (Some(raw_start), None) => (Some(parse_utc_timestamp("start_utc", raw_start)?), None),
            (None, Some(raw_end)) => (None, Some(parse_utc_timestamp("end_utc", raw_end)?)),
            // Default window: the last 24 hours.
            (None, None) => {
                let end = chrono::Utc::now();
                let start = end
                    - chrono::Duration::hours(i64::from(crate::limits::DEFAULT_EVENT_WINDOW_HOURS));
                (Some(start), Some(end))
            }
        };
        let channel = params.channel.trim().to_string();
        if channel.is_empty() {
            return Err(Error::InvalidParameter {
                name: "channel",
                reason: "must not be empty".into(),
            });
        }
        let mut parameters = vec![
            (
                "Channel".to_string(),
                crate::backend::adapter::ParamValue::Text(channel),
            ),
            (
                "MaxEvents".to_string(),
                crate::backend::adapter::ParamValue::Integer(i64::from(max_events)),
            ),
        ];
        if let Some(start) = start {
            parameters.push((
                "StartUtc".to_string(),
                crate::backend::adapter::ParamValue::Timestamp(start),
            ));
        }
        if let Some(end) = end {
            parameters.push((
                "EndUtc".to_string(),
                crate::backend::adapter::ParamValue::Timestamp(end),
            ));
        }
        if let Some(provider) = params
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            parameters.push((
                "Provider".to_string(),
                crate::backend::adapter::ParamValue::Text(provider.to_string()),
            ));
        }
        if let Some(ids) = &params.ids {
            parameters.push((
                "Ids".to_string(),
                crate::backend::adapter::ParamValue::List(
                    ids.iter()
                        .map(|id| crate::backend::adapter::ParamValue::Integer(i64::from(*id)))
                        .collect(),
                ),
            ));
        }
        parameters.extend(diag::event_levels(params.severity.clone())?);
        Ok(parameters)
    }

    /// Assemble and validate the parameters for list_services.
    fn list_services_params(
        params: &ListServicesParams,
    ) -> Result<Vec<(String, crate::backend::adapter::ParamValue)>, Error> {
        let limit = diag::list_limit("limit", params.limit)?;
        let mut parameters = diag::names_param("names", params.names.clone())?;
        parameters.extend(diag::service_status(params.status.clone())?);
        parameters.extend(Self::sort_params(
            "list_services",
            params.sort_by.clone(),
            params.order.clone(),
        )?);
        parameters.push((
            "Limit".to_string(),
            crate::backend::adapter::ParamValue::Integer(i64::from(limit)),
        ));
        Ok(parameters)
    }

    /// Assemble and validate the parameters for list_processes.
    fn list_processes_params(
        params: &ListProcessesParams,
    ) -> Result<Vec<(String, crate::backend::adapter::ParamValue)>, Error> {
        let limit = diag::list_limit("limit", params.limit)?;
        let mut parameters = diag::names_param("names", params.names.clone())?;
        parameters.extend(diag::pids_param(params.pids.clone())?);
        parameters.extend(diag::process_sort_by(params.sort_by.clone())?);
        let sort_key = parameters
            .iter()
            .find(|(name, _)| name == "SortBy")
            .and_then(|(_, value)| match value {
                crate::backend::adapter::ParamValue::Text(text) => Some(text.as_str()),
                _ => None,
            })
            .unwrap_or("pid")
            .to_string();
        let effective_default: &'static str = if sort_key == "cpu" || sort_key == "memory" {
            "desc"
        } else {
            "asc"
        };
        parameters.extend(diag::sort_order(params.order.clone(), effective_default)?);
        parameters.push((
            "Limit".to_string(),
            crate::backend::adapter::ParamValue::Integer(i64::from(limit)),
        ));
        Ok(parameters)
    }

    /// Assemble and validate the parameters for get_network_connections.
    fn network_connections_params(
        params: &GetNetworkConnectionsParams,
    ) -> Result<Vec<(String, crate::backend::adapter::ParamValue)>, Error> {
        let limit = diag::list_limit("limit", params.limit)?;
        let mut parameters = diag::tcp_states(params.states.clone())?;
        parameters.extend(diag::pids_param(params.pids.clone())?);
        parameters.extend(Self::sort_params(
            "get_network_connections",
            params.sort_by.clone(),
            params.order.clone(),
        )?);
        parameters.push((
            "Limit".to_string(),
            crate::backend::adapter::ParamValue::Integer(i64::from(limit)),
        ));
        Ok(parameters)
    }

    /// Assemble and validate the parameters for get_performance_counters.
    fn performance_counters_params(
        params: &GetPerformanceCountersParams,
    ) -> Result<Vec<(String, crate::backend::adapter::ParamValue)>, Error> {
        if params.paths.len() > crate::limits::MAX_COUNTER_PATHS {
            return Err(Error::InvalidParameter {
                name: "paths",
                reason: format!("accepts at most {} paths", crate::limits::MAX_COUNTER_PATHS),
            });
        }
        for path in &params.paths {
            if path.trim().is_empty() {
                return Err(Error::InvalidParameter {
                    name: "paths",
                    reason: "paths must not be empty".into(),
                });
            }
        }
        let samples = diag::counter_samples(params.sample_count)?;
        let interval = diag::counter_interval(params.interval_seconds)?;
        Ok(vec![
            (
                "Paths".to_string(),
                crate::backend::adapter::ParamValue::List(
                    params
                        .paths
                        .iter()
                        .map(|p| crate::backend::adapter::ParamValue::Text(p.clone()))
                        .collect(),
                ),
            ),
            (
                "SampleCount".to_string(),
                crate::backend::adapter::ParamValue::Integer(i64::from(samples)),
            ),
            (
                "IntervalSeconds".to_string(),
                crate::backend::adapter::ParamValue::Integer(i64::from(interval)),
            ),
        ])
    }

    /// Run one diagnostic tool end to end.
    async fn diagnostic(
        &self,
        tool: &'static str,
        target: &str,
        script: String,
        parameters: Vec<(String, crate::backend::adapter::ParamValue)>,
        cancel: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        run_diagnostic(
            &self.runner,
            &self.config,
            tool,
            target,
            script,
            parameters,
            cancel,
        )
        .await
    }

    /// The execute_powershell path: opt-in gate, then the shared lifecycle.
    async fn execute(
        &self,
        target: &str,
        script: &str,
        timeout_secs: Option<u64>,
        cancel: CancellationToken,
    ) -> Result<CallToolResult, McpError> {
        if !self.config.allow_execution {
            let error = Error::ExecutionDisabled {
                tool: "execute_powershell",
            };
            return Err(invalid_parameter_with_moves(&error));
        }
        // Validation failures for an available tool are isError tool results.
        let params = match exec::build_params(script) {
            Ok(params) => params,
            Err(error) => {
                return Ok(validation_error_result(
                    "execute_powershell",
                    target,
                    &error,
                ));
            }
        };
        let deadline = match exec::effective_deadline(
            timeout_secs.map(Duration::from_secs),
            self.config.limits.execution_deadline,
        ) {
            Ok(deadline) => deadline,
            Err(error) => {
                return Ok(validation_error_result(
                    "execute_powershell",
                    target,
                    &error,
                ));
            }
        };
        let resolved = match self.config.resolve_target(target) {
            Ok(resolved) => resolved,
            Err(error) => {
                return Ok(validation_error_result(
                    "execute_powershell",
                    target,
                    &error,
                ));
            }
        };
        let request_id = crate::tools::new_request_id();
        let normalized_target = target.trim().to_ascii_lowercase();
        let safe_target = if self.config.targets.contains_key(&normalized_target) {
            normalized_target.as_str()
        } else {
            "unlisted"
        };
        let spec = crate::backend::runtime::OperationSpec {
            request_id: request_id.clone(),
            target: resolved,
            kind: crate::backend::adapter::PipelineKind::Execution,
            script: script.to_string(),
            parameters: params,
            deadline,
        };
        let started = Instant::now();
        let verdict = self.runner.run(spec, cancel).await;
        let status = if matches!(verdict, crate::backend::runtime::RunVerdict::Terminal(_)) {
            "completed"
        } else {
            "failed"
        };
        crate::log_operation!(
            "execute_powershell",
            safe_target,
            request_id,
            started.elapsed().as_millis() as u64,
            status
        );
        let envelope =
            verdict_to_envelope(target, &request_id, started, verdict, "filter", deadline);
        Ok(envelope_result(envelope))
    }
}

// -- discovery parameters -----------------------------------------------------

/// Parameters for list_targets (empty object accepted).
#[derive(Debug, Default, serde::Deserialize, schemars::JsonSchema)]
pub struct ListTargetsParams {}

/// Parameters for get_target_info.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetTargetInfoParams {
    /// Configured inventory alias, or an FQDN when unlisted targets are
    /// enabled.
    pub target: String,
}

// -- diagnostic parameter sets ------------------------------------------------

/// Parameters for query_event_logs.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct QueryEventLogsParams {
    /// Configured target.
    pub target: String,
    /// Single event channel name, e.g. "System" or "Application".
    pub channel: String,
    /// Optional provider name filter.
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional event ID filters.
    #[serde(default)]
    pub ids: Option<Vec<u32>>,
    /// Optional severity filters (critical, error, warning, information,
    /// verbose).
    #[serde(default)]
    pub severity: Option<Vec<String>>,
    /// Optional UTC window start (RFC 3339). No historical lookback cap:
    /// any range retained by the target may be queried.
    #[serde(default)]
    pub start_utc: Option<String>,
    /// Optional UTC window end (RFC 3339).
    #[serde(default)]
    pub end_utc: Option<String>,
    /// Maximum events (default 50, max 500).
    #[serde(default)]
    pub max_events: Option<u32>,
}

/// Parameters for list_services.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ListServicesParams {
    pub target: String,
    /// Optional exact service name filters.
    #[serde(default)]
    pub names: Option<Vec<String>>,
    /// Optional status filter (Running, Stopped, Paused, StartPending,
    /// StopPending, PausePending, ContinuePending).
    #[serde(default)]
    pub status: Option<String>,
    /// Sort key: `name` (default), `display_name`, or `status`.
    #[serde(default)]
    pub sort_by: Option<String>,
    /// Sort order: `asc` (default) or `desc`.
    #[serde(default)]
    pub order: Option<String>,
    /// Maximum items (default 100, max 500).
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Parameters for list_processes.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ListProcessesParams {
    pub target: String,
    #[serde(default)]
    pub names: Option<Vec<String>>,
    #[serde(default)]
    pub pids: Option<Vec<u32>>,
    /// Sort key: `pid` (default), `name`, `cpu`, or `memory`.
    #[serde(default)]
    pub sort_by: Option<String>,
    /// Sort order: `asc` or `desc` (defaults: descending for cpu/memory,
    /// ascending for pid/name).
    #[serde(default)]
    pub order: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Parameters for get_network_connections.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetNetworkConnectionsParams {
    pub target: String,
    #[serde(default)]
    pub states: Option<Vec<String>>,
    #[serde(default)]
    pub pids: Option<Vec<u32>>,
    /// Sort key: `local_address` (default), `local_port`, `state`, or
    /// `owning_pid`.
    #[serde(default)]
    pub sort_by: Option<String>,
    /// Sort order: `asc` (default) or `desc`.
    #[serde(default)]
    pub order: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Parameters for get_performance_counters.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct GetPerformanceCountersParams {
    pub target: String,
    /// Counter paths (max 16), e.g. "\\Processor(_Total)\\% Processor Time".
    pub paths: Vec<String>,
    /// Samples per path (1..=10, default 1).
    #[serde(default)]
    pub sample_count: Option<u32>,
    /// Interval between samples in seconds (1..=10, default 1).
    #[serde(default)]
    pub interval_seconds: Option<u32>,
}

/// Parameters for tools with a target, optional limit, and optional
/// server-side ranking over the tool's projected fields.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct TargetListParams {
    pub target: String,
    /// Sort key (tool-specific: see the tool description).
    #[serde(default)]
    pub sort_by: Option<String>,
    /// Sort order: `asc` (default) or `desc`.
    #[serde(default)]
    pub order: Option<String>,
    /// Maximum items (default 100, max 500).
    #[serde(default)]
    pub limit: Option<u32>,
}

/// Parameters for execute_powershell.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct ExecutePowershellParams {
    pub target: String,
    /// PowerShell script to run noninteractively in a fresh runspace. The
    /// script can change the host; there is no replay or rollback.
    pub script: String,
    /// Optional timeout in seconds, bounded by the configured execution
    /// deadline.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[tool_router]
impl<T: Transport> WinHostServer<T> {
    #[tool(
        description = "List configured target aliases with nonsecret connection metadata (canonical FQDN, transport, port, endpoint), and whether unlisted FQDN targets and PowerShell execution are enabled. Requires no host connectivity.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_targets(
        &self,
        Parameters(_params): Parameters<ListTargetsParams>,
    ) -> Result<CallToolResult, McpError> {
        let targets: Vec<Value> = self
            .config
            .targets
            .iter()
            .map(|(alias, target)| {
                json!({
                    "alias": alias,
                    "host": target.host,
                    "transport": match target.transport {
                        WireTransport::Http => "http",
                        WireTransport::Https => "https",
                    },
                    "port": target.port,
                    "endpoint": target.endpoint,
                })
            })
            .collect();
        let envelope = crate::response::Envelope::success(
            "local".into(),
            "list_targets".into(),
            ExecutionState::NotStarted,
            true,
            Duration::ZERO,
            json!({
                "targets": targets,
                "allow_unlisted_targets": self.config.allow_unlisted_targets,
                "allow_execution": self.config.allow_execution,
            }),
            vec![],
        );
        Ok(envelope_result(envelope.into_json()))
    }

    #[tool(
        description = "Get configuration and observed identity for one target: connection settings, observed hostname, OS and PowerShell versions, and edition. Contacts the target with strict Kerberos. Capability availability for individual diagnostics is not preflighted; unavailable cmdlets surface as actionable per-tool errors. Output records carry: observed_hostname, dns_hostname, os_caption, os_version, os_build, architecture, powershell_version, powershell_edition.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_target_info(
        &self,
        Parameters(params): Parameters<GetTargetInfoParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.diagnostic(
            "get_target_info",
            &params.target,
            diag::GET_TARGET_INFO.to_string(),
            vec![],
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "System identity and resource summary: hostname, OS caption/version/build, architecture, last boot time (UTC), total and free physical memory in bytes, and PowerShell version. Output records carry: hostname, os_caption, os_version, os_build, architecture, last_boot_utc, total_memory_bytes, free_memory_bytes, powershell_version.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_system_info(
        &self,
        Parameters(params): Parameters<TargetListParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.diagnostic(
            "get_system_info",
            &params.target,
            diag::GET_SYSTEM_INFO.to_string(),
            vec![],
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "List event log channels with record counts and last write time. Bounded; more channels than the limit produce an explicit incomplete-output error rather than partial results. Output records carry: log_name, record_count, is_enabled, last_write_utc.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn list_event_logs(
        &self,
        Parameters(params): Parameters<TargetListParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_tool_params("list_event_logs", &params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "list_event_logs",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "list_event_logs",
            &params.target,
            diag::LIST_EVENT_LOGS.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Query one event channel with optional provider, IDs, severity, and an explicit UTC start/end range (RFC 3339). No historical lookback cap: any range retained by the target may be queried; deadlines and output budgets still apply. Newest first. Distinguishes no matches from inaccessible channels through the error stream. Output records carry: time_utc, id, provider, level, machine, message.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn query_event_logs(
        &self,
        Parameters(params): Parameters<QueryEventLogsParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::query_event_logs_params(&params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "query_event_logs",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "query_event_logs",
            &params.target,
            diag::QUERY_EVENT_LOGS.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "List services with name, display name, and status; optional exact name and status filters. Read-only: never starts or stops services. Output records carry: name, display_name, status.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn list_services(
        &self,
        Parameters(params): Parameters<ListServicesParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_services_params(&params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "list_services",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "list_services",
            &params.target,
            diag::LIST_SERVICES.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "List processes with PID, name, CPU duration in seconds, and working set in bytes; optional name and PID filters plus server-side ranking (sort_by: pid, name, cpu, memory; order: asc/desc — cpu and memory default to descending, identity keys to ascending). Top-N queries like 'top 5 by CPU' are a single call: sort_by=cpu with limit=5. Command lines and environment are not included. Output records carry: process_id, name, cpu_seconds, working_set_bytes.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn list_processes(
        &self,
        Parameters(params): Parameters<ListProcessesParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_processes_params(&params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "list_processes",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "list_processes",
            &params.target,
            diag::LIST_PROCESSES.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Volume and filesystem usage: drive letter, filesystem, label, health, and size/free bytes. Unsupported or absent fields are reported as null, never zero. Output records carry: drive_letter, filesystem, label, health, size_bytes, free_bytes.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_disk_usage(
        &self,
        Parameters(params): Parameters<TargetListParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_tool_params("get_disk_usage", &params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "get_disk_usage",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "get_disk_usage",
            &params.target,
            diag::GET_DISK_USAGE.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Network adapters: name, interface index and description, status, link speed in bits per second, and MAC address. Output records carry: name, interface_index, interface_description, status, link_speed_bits_per_second, mac_address.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_network_adapters(
        &self,
        Parameters(params): Parameters<TargetListParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_tool_params("get_network_adapters", &params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "get_network_adapters",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "get_network_adapters",
            &params.target,
            diag::GET_NETWORK_ADAPTERS.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "TCP connections: local/remote endpoints, state, and owning PID; optional state and PID filters. Output records carry: local_address, local_port, remote_address, remote_port, state, owning_pid.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_network_connections(
        &self,
        Parameters(params): Parameters<GetNetworkConnectionsParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::network_connections_params(&params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "get_network_connections",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "get_network_connections",
            &params.target,
            diag::GET_NETWORK_CONNECTIONS.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Installed quick-fix engineering updates (Get-HotFix): hotfix ID, description, install date, and installing account. This is not complete update history or patch-compliance evidence. Output records carry: hotfix_id, description, installed_on_utc, installed_by.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_installed_updates(
        &self,
        Parameters(params): Parameters<TargetListParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_tool_params("get_installed_updates", &params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "get_installed_updates",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "get_installed_updates",
            &params.target,
            diag::GET_INSTALLED_UPDATES.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Scheduled tasks: task path, name, state, and principal. Executable arguments and task XML are omitted by default. Output records carry: task_path, task_name, state, principal.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_scheduled_tasks(
        &self,
        Parameters(params): Parameters<TargetListParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_tool_params("get_scheduled_tasks", &params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "get_scheduled_tasks",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "get_scheduled_tasks",
            &params.target,
            diag::GET_SCHEDULED_TASKS.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Signed PnP drivers: device name, manufacturer, driver version and date, signature status, and provider. The catalog is large; use the limit and filters wisely. Output records carry: device_name, manufacturer, driver_version, driver_date_utc, is_signed, driver_provider.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_driver_info(
        &self,
        Parameters(params): Parameters<TargetListParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_tool_params("get_driver_info", &params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "get_driver_info",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "get_driver_info",
            &params.target,
            diag::GET_DRIVER_INFO.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Firewall rules: name, display name, enabled, direction, action, and profiles. Rule listing is not a full effective-policy analysis. Output records carry: name, display_name, enabled, direction, action, profile.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_firewall_rules(
        &self,
        Parameters(params): Parameters<TargetListParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::list_tool_params("get_firewall_rules", &params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "get_firewall_rules",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "get_firewall_rules",
            &params.target,
            diag::GET_FIREWALL_RULES.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Sample performance counter paths (max 16) with 1-10 samples at 1-10 second intervals, within the operation deadline. Localized or unavailable counters surface as errors explaining the condition rather than fabricated values. Output records carry: path, cooked_value, status, timestamp_utc.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_performance_counters(
        &self,
        Parameters(params): Parameters<GetPerformanceCountersParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let parameters = match Self::performance_counters_params(&params) {
            Ok(parameters) => parameters,
            Err(error) => {
                return Ok(validation_error_result(
                    "get_performance_counters",
                    &params.target,
                    &error,
                ));
            }
        };
        self.diagnostic(
            "get_performance_counters",
            &params.target,
            diag::GET_PERFORMANCE_COUNTERS.to_string(),
            parameters,
            context.ct.clone(),
        )
        .await
    }

    #[tool(
        description = "Run a PowerShell script noninteractively on the target. Only available when the server was started with the allow-execution opt-in; otherwise the tool is absent and calls are denied. Each call runs in a fresh runspace that is discarded afterwards: nothing persists between calls. All seven output streams are returned with the terminal execution state; progress records without user-meaningful content (including PowerShell's fixed \"Preparing modules for first use.\" housekeeping record) are suppressed. The script can change the host, contact other hosts, expose secrets, and spawn surviving child processes; there is no replay or rollback. Check the target's PowerShell version (get_system_info) before writing scripts: many fleet hosts run Windows PowerShell 5.1, where PS7-only syntax (ternary expressions, the && and || pipeline-chain operators, null-coalescing, and PS7-only cmdlet parameters) fails with parse errors.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn execute_powershell(
        &self,
        Parameters(params): Parameters<ExecutePowershellParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.execute(
            &params.target,
            &params.script,
            params.timeout_secs,
            context.ct.clone(),
        )
        .await
    }
}

fn validate_request_id(context: &RequestContext<RoleServer>) -> Result<(), McpError> {
    let serialized_id = serde_json::to_string(&context.id).map_err(|error| {
        McpError::new(
            ErrorCode::INTERNAL_ERROR,
            format!("failed to serialize the request id: {error}"),
            None,
        )
    })?;
    if serialized_id.len() > crate::limits::MAX_REQUEST_ID_BYTES {
        // Protocol errors echo the caller's id, so this frame may exceed the
        // tool-result envelope budget even though oversized ids are rejected.
        return Err(McpError::new(
            ErrorCode::INVALID_REQUEST,
            "request id exceeds the maximum length",
            None,
        ));
    }
    Ok(())
}

#[tool_handler(router = self.tool_router)]
impl<T: Transport> ServerHandler for WinHostServer<T> {
    async fn list_tools(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, McpError> {
        validate_request_id(&context)?;
        rmcp::handler::server::common::reject_cursor(request.as_ref())?;
        let supports_cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(rmcp::model::ListToolsResult {
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            tools: self.tool_router.list_all(),
            meta: None,
            next_cursor: None,
            ttl_ms: supports_cache_hints.then_some(0),
            cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Public),
        })
    }

    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"))
                    .with_title("Windows host diagnostics")
                    .with_description(
                        "Windows host diagnostics over strict-Kerberos PSRP with opt-in PowerShell execution",
                    ),
            )
            .with_instructions(
                "Diagnostics for Windows hosts reachable through WinRM/PSRP with strict \
                 Kerberos. Arbitrary PowerShell execution is disabled unless the server \
                 was started with the allow-execution opt-in. All outputs are bounded and \
                 report observed execution state truthfully; cancelled and uncertain \
                 outcomes are never presented as complete.",
            )
    }

    async fn call_tool(
        &self,
        request: rmcp::model::CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, McpError> {
        validate_request_id(&context)?;
        // Rich denial for the gated execution tool: the route is hidden from
        // listing, and a direct call explains the opt-in instead of a bare
        // "tool not found".
        if request.name.as_ref() == "execute_powershell" && !self.config.allow_execution {
            let error = Error::ExecutionDisabled {
                tool: "execute_powershell",
            };
            return Err(invalid_parameter_with_moves(&error));
        }
        self.tool_router
            .call(rmcp::handler::server::tool::ToolCallContext::new(
                self, request, context,
            ))
            .await
    }
}

/// Serve the configured server over stdio until EOF, then perform bounded
/// shutdown cleanup: reject admission, stop active work, and close cached
/// transport state.
fn shutdown_exit_code(shutdown_is_uncertain: bool) -> i32 {
    if shutdown_is_uncertain {
        crate::limits::EXIT_RUNTIME
    } else {
        crate::limits::EXIT_OK
    }
}

/// Serve the configured server over stdio until EOF, then perform bounded
/// shutdown cleanup: reject admission, stop active work, and close cached
/// transport state.
pub async fn serve(config: Config) -> Result<(), McpError> {
    let transport = Arc::new(crate::backend::psrp::PsrpTransport::new());
    serve_over(config, transport, rmcp::transport::stdio()).await
}

/// Serve over an injected backend transport and byte transport — the
/// production serving path with only the transports injectable. The
/// production binary passes the PSRP backend and process stdio; the serving
/// path itself (EOF handling, active-work shutdown, exit classification) is
/// identical for both, which is what the boundary tests exercise.
pub async fn serve_over<S, E, A, T: Transport>(
    config: Config,
    transport: Arc<T>,
    byte_transport: S,
) -> Result<(), McpError>
where
    S: rmcp::transport::IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let server = WinHostServer::new(config, transport);
    let runner = server.runner.clone();
    let running = server.serve(byte_transport).await.map_err(|error| {
        McpError::new(
            ErrorCode::INTERNAL_ERROR,
            format!("MCP server failed to start: {error}"),
            None,
        )
    })?;
    let result = running.waiting().await;
    runner.request_shutdown();
    runner.finish_shutdown().await;
    result.map_err(|error| {
        McpError::new(
            ErrorCode::INTERNAL_ERROR,
            format!("MCP server terminated: {error}"),
            None,
        )
    })?;
    match shutdown_exit_code(runner.shutdown_is_uncertain()) {
        crate::limits::EXIT_OK => Ok(()),
        crate::limits::EXIT_RUNTIME => Err(McpError::new(
            ErrorCode::INTERNAL_ERROR,
            "MCP server shutdown could not verify cleanup of active operations",
            None,
        )),
        _ => unreachable!("shutdown exit mapping returns only runtime or success"),
    }
}

/// Serve over an injected byte transport — the production serving path with
/// the transport choice as the only difference. The production binary passes
/// the PSRP transport; the serving path itself (EOF handling, active-work
/// shutdown, exit classification) is identical for both, which is what the
/// boundary tests exercise.
pub async fn serve_with_transport<T: Transport>(
    config: Config,
    transport: Arc<T>,
) -> Result<(), McpError> {
    serve_over(config, transport, rmcp::transport::stdio()).await
}

#[cfg(test)]
mod shutdown_tests {
    use super::shutdown_exit_code;

    #[test]
    fn tool_descriptions_document_projected_fields() {
        use crate::config::Config;
        use crate::server::WinHostServer;
        use std::sync::Arc as StdArc;
        // Every diagnostic tool's description must name its projected output
        // fields so clients can prepare filters before calling. This is the
        // plan's documentation_contract test: descriptions and the scripts'
        // projections stay in sync through PROJECTED_FIELDS.
        let server = WinHostServer::new(
            Config::from_file_body("t", "").unwrap(),
            StdArc::new(crate::backend::psrp::PsrpTransport::new()),
        );
        for (tool, fields) in crate::tools::diagnostics::PROJECTED_FIELDS {
            let route = server
                .tool_router
                .map
                .get(*tool)
                .unwrap_or_else(|| panic!("tool {tool} missing from router"));
            let description = route
                .attr
                .description
                .as_deref()
                .unwrap_or_else(|| panic!("tool {tool} has no description"));
            for field in *fields {
                assert!(
                    description.contains(field),
                    "{tool} description must document output field `{field}`: {description}"
                );
            }
        }
    }

    #[test]
    fn shutdown_uncertainty_maps_to_runtime_exit() {
        assert_eq!(shutdown_exit_code(true), crate::limits::EXIT_RUNTIME);
        assert_eq!(shutdown_exit_code(false), crate::limits::EXIT_OK);
    }
}
