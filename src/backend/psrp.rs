// pattern: Imperative Shell
//! Production PSRP transport: strict Kerberos over WinRM via `psrp-rs` and
//! `winrm-rs`, with message protection required, no authentication fallback,
//! no proxy use, and no insecure TLS.
//!
//! Security contract enforced here:
//! - `AuthMethod::Kerberos` only. The `Negotiate` variant is never selected
//!   because it falls back to NTLMv2 when no ticket is available.
//! - Credentials come from the process ticket cache (Linux: externally
//!   managed `kinit`; Windows: SSPI). No password is ever configured, and
//!   `kerberos_password_auth` is never enabled.
//! - HTTP requires `EncryptionMode::Always` (Kerberos sealing). HTTPS uses
//!   TLS with platform certificate validation (`accept_invalid_certs` is
//!   always false). `EncryptionMode::Never` is never configured, so the
//!   adapter cannot send unprotected application traffic.
//! - No proxy: `WinrmConfig::proxy` stays `None` and environment proxy
//!   discovery is never enabled, so inherited proxy variables cannot route
//!   authenticated requests.
//! - The WSMan endpoint is the library-fixed `/wsman`; inventory entries
//!   requesting a different endpoint or PowerShell resource URI are rejected
//!   rather than silently substituted.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use psrp_rs::clixml::PsValue;
use psrp_rs::pipeline::{Command, Pipeline, PipelineEvent, PipelineHandle, PipelineState};
use psrp_rs::records::{FromPsObject, ProgressRecord};
use psrp_rs::runspace::pool::{ReceiveLimits, RunspacePool, RunspacePoolBuilder};
use psrp_rs::transport::WinrmPsrpTransport;
use serde_json::Value as JsonValue;
use tokio::sync::OwnedMutexGuard;
use winrm_rs::{
    AuthMethod, EncryptionMode, WinrmClient, WinrmConfig, WinrmCredentials, WinrmError,
};

use crate::backend::adapter::{
    ErrorRecord, InvokeOutcome, InvokeRequest, OverflowKind, ParamValue, PipelineKind, Record,
    StopState, StreamData, Transport,
};
use crate::config::{TargetConfig, Transport as ConfigTransport};
use crate::error::Error;
use crate::limits;
use crate::response::ExecutionState;

/// A cached authenticated client guarded for the duration of one operation.
type GuardedClient = Arc<tokio::sync::Mutex<WinrmClient>>;

/// One cache entry with its last-use timestamp for idle eviction.
struct CacheEntry {
    client: GuardedClient,
    last_used: Instant,
}

pub struct PsrpTransport {
    clients: Mutex<HashMap<String, CacheEntry>>,
}

impl Default for PsrpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl PsrpTransport {
    pub fn new() -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Build the strict-Kerberos WinRM configuration for one target.
    fn build_config(target: &TargetConfig) -> Result<WinrmConfig, Error> {
        // The remoting library fixes the WSMan endpoint path and the PSRP
        // resource URI; a non-default configured endpoint cannot be honored.
        if !target.endpoint.eq_ignore_ascii_case(limits::WS_MAN_PATH) {
            return Err(Error::TransportUnsupported {
                alias: target.host.clone(),
                reason: format!(
                    "endpoint {} is not supported; the remoting library uses {}",
                    target.endpoint,
                    limits::WS_MAN_PATH
                ),
            });
        }
        if target.power_shell_endpoint.is_some() {
            return Err(Error::TransportUnsupported {
                alias: target.host.clone(),
                reason: "a custom PowerShell endpoint resource URI is not supported by the remoting library".into(),
            });
        }
        let mut config = match target.transport {
            ConfigTransport::Http => WinrmConfig::http(),
            ConfigTransport::Https => WinrmConfig::https(),
        };
        config.port = Some(target.port);
        config.auth_method = AuthMethod::Kerberos;
        // HTTP: require Kerberos message sealing. HTTPS: TLS protects the
        // channel; Auto seals only when the library needs it.
        config.encryption = match target.transport {
            ConfigTransport::Http => EncryptionMode::Always,
            ConfigTransport::Https => EncryptionMode::Auto,
        };
        // Certificates validate against platform roots; no insecure override.
        config.accept_invalid_certs = false;
        // No proxy configuration and no environment proxy discovery.
        config.proxy = None;
        config.connect_timeout_secs = 30;
        config.operation_timeout_secs = 60;
        Ok(config)
    }

    /// Get or build the authenticated client for one target's canonical
    /// connection identity, honoring the pool cache bounds. The caller holds
    /// the returned guard for the whole operation.
    fn client_for(&self, target: &TargetConfig) -> Result<GuardedClient, Error> {
        let key = crate::backend::admission::target_key(target);
        let mut clients = self.clients.lock().unwrap();
        Self::evict(&mut clients);
        if let Some(cached) = clients.get_mut(&key) {
            cached.last_used = Instant::now();
            return Ok(cached.client.clone());
        }
        let config = Self::build_config(target)?;
        // Strict Kerberos uses the process ticket cache; the credentials
        // struct is intentionally empty and never carries a password. The
        // library ignores it for Kerberos without password-based acquisition.
        let client = WinrmClient::new(config, WinrmCredentials::new("", "", ""))
            .map_err(|error| Self::map_client_error(error, &target.host))?;
        let guarded = Arc::new(tokio::sync::Mutex::new(client));
        clients.insert(
            key,
            CacheEntry {
                client: guarded.clone(),
                last_used: Instant::now(),
            },
        );
        Ok(guarded)
    }

    /// Evict entries idle beyond the timeout and enforce the maximum cached
    /// pool count. Checked-out entries stay alive through their guard even
    /// when evicted from the map.
    fn evict(clients: &mut HashMap<String, CacheEntry>) {
        clients.retain(|_, cached| cached.last_used.elapsed() < limits::POOL_IDLE_TIMEOUT);
        while clients.len() >= limits::MAX_CACHED_POOLS {
            let oldest = clients
                .iter()
                .min_by_key(|(_, cached)| cached.last_used)
                .map(|(key, _)| key.clone());
            match oldest {
                Some(key) => {
                    clients.remove(&key);
                }
                None => break,
            }
        }
    }

    /// Map a client-construction failure to a payload-free error.
    fn map_client_error(error: WinrmError, alias: &str) -> Error {
        match error {
            WinrmError::Config(_) => Error::TransportUnsupported {
                alias: alias.to_string(),
                reason: "the transport configuration was rejected".into(),
            },
            WinrmError::AuthRejected(_) | WinrmError::Authentication(_) => Error::AuthFailed {
                alias: alias.to_string(),
            },
            _ => Error::Connect {
                alias: alias.to_string(),
            },
        }
    }

    /// Map a PSRP error to a payload-free error, classifying connect-time
    /// failures from operation failures. Library error text is never kept.
    fn map_psrp_error(error: &psrp_rs::PsrpError, alias: &str, after_open: bool) -> Error {
        use psrp_rs::PsrpError;
        match error {
            PsrpError::Winrm(WinrmError::AuthRejected(_) | WinrmError::Authentication(_)) => {
                Error::AuthFailed {
                    alias: alias.to_string(),
                }
            }
            PsrpError::Winrm(_) | PsrpError::Protocol(_) | PsrpError::Fragment(_) => {
                if after_open {
                    Error::UnknownOutcome {
                        alias: alias.to_string(),
                    }
                } else {
                    Error::Connect {
                        alias: alias.to_string(),
                    }
                }
            }
            PsrpError::BadState { .. } => Error::UnknownOutcome {
                alias: alias.to_string(),
            },
            PsrpError::Cancelled | PsrpError::Stopped => Error::StopUncertain {
                alias: alias.to_string(),
            },
            PsrpError::PipelineFailed(_) => Error::UnknownOutcome {
                alias: alias.to_string(),
            },
            PsrpError::Clixml(_) => Error::ResponseOverflow {
                limit_bytes: limits::MAX_RESPONSE_BYTES,
            },
        }
    }

    /// Convert a typed parameter into a PSRP value.
    fn to_ps_value(value: &ParamValue) -> PsValue {
        match value {
            ParamValue::Text(text) => PsValue::String(text.clone()),
            ParamValue::Integer(number) => PsValue::I64(*number),
            ParamValue::Boolean(flag) => PsValue::Bool(*flag),
            ParamValue::Real(number) => PsValue::Double(*number),
            ParamValue::Timestamp(stamp) => PsValue::DateTime(stamp.to_rfc3339()),
            ParamValue::List(items) => PsValue::List(items.iter().map(Self::to_ps_value).collect()),
        }
    }

    /// Map a terminal-event-loop error to a truthful outcome when the error
    /// itself describes the pipeline's end. Returns `None` for errors that
    /// leave the outcome genuinely unknown (transport loss, decode failures).
    ///
    /// `PipelineFailed` carries the library's failure summary (state data
    /// plus the first error-stream descriptions): the remote parse or
    /// runtime failure is a known `Failed` outcome, and the summary becomes
    /// a terminating error record so callers can see why. `Stopped` and
    /// `Cancelled` are known cancelled outcomes.
    fn terminal_outcome_from_error(
        error: &psrp_rs::PsrpError,
        mut streams: StreamData,
    ) -> Option<InvokeOutcome> {
        use psrp_rs::PsrpError;
        match error {
            PsrpError::PipelineFailed(summary) => {
                streams.error.push(ErrorRecord {
                    message: summary.clone(),
                    fq_error_id: None,
                    category: None,
                    terminating: true,
                });
                Some(InvokeOutcome {
                    state: ExecutionState::Failed,
                    streams,
                    overflow: None,
                })
            }
            PsrpError::Stopped | PsrpError::Cancelled => Some(InvokeOutcome {
                state: ExecutionState::Cancelled,
                streams,
                overflow: None,
            }),
            _ => None,
        }
    }

    /// Convert a decoded PSRP value into JSON with app-level budgets:
    /// string size, nesting depth, and approximate retained size.
    fn to_json(value: &PsValue, depth: usize) -> Result<(JsonValue, usize), OverflowKind> {
        if depth > limits::MAX_NESTING_DEPTH {
            return Err(OverflowKind::Nesting);
        }
        let child_depth = depth + 1;
        let (json, size) = match value {
            PsValue::Null => (JsonValue::Null, 4),
            PsValue::Bool(flag) => (JsonValue::Bool(*flag), 5),
            PsValue::I8(v) => (json_number(*v as i64), 8),
            PsValue::U8(v) => (json_number(*v as i64), 8),
            PsValue::I16(v) => (json_number(*v as i64), 8),
            PsValue::U16(v) => (json_number(*v as i64), 8),
            PsValue::I32(v) => (json_number(*v as i64), 8),
            PsValue::U32(v) => (json_number(i64::from(*v)), 8),
            PsValue::I64(v) => (json_number(*v), 8),
            PsValue::U64(v) => (json_number(i64::try_from(*v).unwrap_or(i64::MAX)), 8),
            PsValue::F32(v) => (json_float(f64::from(*v)), 8),
            PsValue::Double(v) => (json_float(*v), 8),
            PsValue::Decimal(text)
            | PsValue::String(text)
            | PsValue::DateTime(text)
            | PsValue::Duration(text)
            | PsValue::Version(text)
            | PsValue::Uri(text)
            | PsValue::Xml(text)
            | PsValue::ScriptBlock(text)
            | PsValue::SecureString(text) => {
                if text.len() > limits::MAX_STRING_VALUE_BYTES {
                    return Err(OverflowKind::StringBytes);
                }
                (JsonValue::String(text.clone()), text.len() + 2)
            }
            PsValue::Char(character) => {
                let text = character.to_string();
                (JsonValue::String(text), 3)
            }
            PsValue::Guid(guid) => (JsonValue::String(guid.to_string()), 40),
            PsValue::Bytes(bytes) => {
                if bytes.len() > limits::MAX_STRING_VALUE_BYTES {
                    return Err(OverflowKind::StringBytes);
                }
                (
                    JsonValue::String(format!("<{} bytes>", bytes.len())),
                    bytes.len(),
                )
            }
            PsValue::List(items) => {
                let mut array = Vec::with_capacity(items.len());
                let mut total = 2;
                for item in items {
                    let (json, size) = Self::to_json(item, child_depth)?;
                    total += size + 1;
                    array.push(json);
                }
                (JsonValue::Array(array), total)
            }
            PsValue::Dict(pairs) => {
                let mut map = serde_json::Map::new();
                let mut total = 2;
                for (key, item) in pairs {
                    let key_text = key.as_str().unwrap_or_default().to_string();
                    let (json, size) = Self::to_json(item, child_depth)?;
                    total += key_text.len() + size + 4;
                    map.insert(key_text, json);
                }
                (JsonValue::Object(map), total)
            }
            PsValue::Object(object) => {
                let mut map = serde_json::Map::new();
                let mut total = 2;
                for (name, property) in &object.properties {
                    let (json, size) = Self::to_json(property, child_depth)?;
                    total += name.len() + size + 4;
                    map.insert(name.clone(), json);
                }
                (JsonValue::Object(map), total)
            }
        };
        Ok((json, size))
    }
}

fn json_number(number: i64) -> JsonValue {
    JsonValue::Number(number.into())
}

/// JSON number from a float; non-finite values become null (JSON cannot
/// represent them).
fn json_float(number: f64) -> JsonValue {
    serde_json::Number::from_f64(number)
        .map(JsonValue::Number)
        .unwrap_or(JsonValue::Null)
}

/// Running budget tracker for the event loop.
#[derive(Default)]
struct Budget {
    records: usize,
    cumulative_bytes: usize,
}

impl Budget {
    /// Account one retained record; report the first exceeded budget.
    fn charge(&mut self, size: usize) -> Option<OverflowKind> {
        self.records += 1;
        self.cumulative_bytes += size;
        if self.records > limits::MAX_RETAINED_RECORDS {
            return Some(OverflowKind::Records);
        }
        if self.cumulative_bytes > limits::MAX_PIPELINE_CUMULATIVE_BYTES {
            return Some(OverflowKind::CumulativeBytes);
        }
        None
    }
}

impl Transport for PsrpTransport {
    async fn invoke(&self, request: InvokeRequest) -> Result<InvokeOutcome, Error> {
        let alias = request.target.host.clone();
        let guarded = self.client_for(&request.target)?;
        // One operation per target is enforced upstream; the guard also
        // serializes any residual overlap on the shared client.
        let client: OwnedMutexGuard<WinrmClient> = guarded.lock_owned().await;

        let pool_result = RunspacePoolBuilder::new()
            .min_runspaces(1)
            .max_runspaces(1)
            .receive_limits(
                ReceiveLimits::default()
                    .with_max_message_size(limits::MAX_DECODED_MESSAGE_BYTES)
                    .with_max_pipeline_size(limits::MAX_PIPELINE_CUMULATIVE_BYTES),
            )
            .open_winrm(&client, &alias)
            .await;
        let mut pool = match pool_result {
            Ok(pool) => pool,
            Err(error) => return Err(Self::map_psrp_error(&error, &alias, false)),
        };

        let outcome = Self::run_pipeline(&mut pool, &request).await;

        // Close the pool with a bounded best-effort; either an explicit close
        // error or timeout quarantines the cached client without changing the
        // pipeline outcome.
        let close_status =
            match tokio::time::timeout(limits::CANCELLATION_GRACE, pool.close()).await {
                Ok(Ok(())) => PoolCloseStatus::Closed,
                Ok(Err(_close_error)) => PoolCloseStatus::Failed,
                Err(_elapsed) => PoolCloseStatus::TimedOut,
            };
        if let Some(classification) = pool_close_classification(close_status) {
            tracing::warn!("{classification}");
            self.close_target(&request.target).await;
        }

        outcome
    }

    async fn close_target(&self, target: &TargetConfig) {
        let key = crate::backend::admission::target_key(target);
        self.clients.lock().unwrap().remove(&key);
    }

    async fn close_all(&self) {
        self.clients.lock().unwrap().clear();
    }
}

impl PsrpTransport {
    /// Start the pipeline and drive its event loop to a truthful terminal
    /// outcome under the retention budgets and stop protocol.
    async fn run_pipeline(
        pool: &mut RunspacePool<WinrmPsrpTransport<'_>>,
        request: &InvokeRequest,
    ) -> Result<InvokeOutcome, Error> {
        let alias = request.target.host.clone();
        let mut command = Command::script(request.script.clone());
        for (name, value) in &request.parameters {
            command = command.with_parameter(name.clone(), Self::to_ps_value(value));
        }
        let pipeline = Pipeline::empty().add_command(command);
        let mut handle = match pipeline.start(pool).await {
            Ok(handle) => handle,
            Err(error) => {
                return Err(Self::map_psrp_error(&error, &alias, true));
            }
        };
        Self::drive_events(&mut handle, request).await
    }

    /// The event loop: stream all seven PS streams, observe the stop
    /// channel, enforce budgets, and map the terminal state truthfully.
    async fn drive_events(
        handle: &mut PipelineHandle<'_, WinrmPsrpTransport<'_>>,
        request: &InvokeRequest,
    ) -> Result<InvokeOutcome, Error> {
        let alias = request.target.host.clone();
        let mut streams = StreamData::default();
        let mut budget = Budget::default();
        let mut overflow: Option<OverflowKind> = None;
        let mut stop_sent = false;
        let mut terminal: Option<PipelineState> = None;

        let mut stop_rx = request.stop.clone();
        loop {
            tokio::select! {
                event = handle.next_event() => {
                    match event {
                        Ok(Some(event)) => {
                            if let Some(state) = Self::absorb_event(event, &mut streams, &mut budget, &mut overflow) {
                                terminal = Some(state);
                                break;
                            }
                            if overflow.is_some() {
                                // Stop the pipeline; drain the acknowledgement.
                                let _ = handle.stop().await;
                                stop_sent = true;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            // Pipeline failures and server-initiated stops are
                            // truthful terminal outcomes, not unknown ones:
                            // the error records absorbed into `streams` plus
                            // the library's failure summary describe exactly
                            // what happened (e.g. a script parse error).
                            match Self::terminal_outcome_from_error(&error, streams) {
                                Some(outcome) => return Ok(outcome),
                                None => {
                                    return Err(Self::map_psrp_error(&error, &alias, true));
                                }
                            }
                        }
                    }
                }
                changed = stop_rx.changed() => {
                    let _ = changed;
                    if !stop_sent && *stop_rx.borrow() == StopState::StopRequested {
                        // Request the documented stop; keep draining for the
                        // terminal acknowledgement within this call.
                        let _ = handle.stop().await;
                        stop_sent = true;
                    }
                }
            }
        }

        let state = match terminal {
            Some(PipelineState::Completed) => ExecutionState::Completed,
            Some(PipelineState::Failed) => ExecutionState::Failed,
            Some(PipelineState::Stopped) => ExecutionState::Cancelled,
            // Disconnected or absent terminal state: outcome unknown.
            _ => ExecutionState::Unknown,
        };
        if overflow.is_some() && !stop_sent {
            return Ok(InvokeOutcome {
                state,
                streams,
                overflow,
            });
        }
        Ok(InvokeOutcome {
            state,
            streams,
            overflow,
        })
    }

    /// Absorb one event into the stream data under budgets. Returns the
    /// terminal state when the event is a terminal transition.
    fn absorb_event(
        event: PipelineEvent,
        streams: &mut StreamData,
        budget: &mut Budget,
        overflow: &mut Option<OverflowKind>,
    ) -> Option<PipelineState> {
        match event {
            PipelineEvent::State(state) => {
                return matches!(
                    state,
                    PipelineState::Completed
                        | PipelineState::Failed
                        | PipelineState::Stopped
                        | PipelineState::Disconnected
                        | PipelineState::Unknown
                )
                .then_some(state);
            }
            PipelineEvent::Output(value) => {
                Self::retain(value, overflow, |json, size| {
                    if budget.charge(size).is_some() {
                        return false;
                    }
                    streams.output.push(json);
                    true
                });
            }
            PipelineEvent::Error(value) => {
                Self::retain_error(value, streams, budget, overflow);
            }
            PipelineEvent::Warning(ref value)
            | PipelineEvent::Verbose(ref value)
            | PipelineEvent::Debug(ref value) => {
                let text = value.as_str().unwrap_or_default().to_string();
                Self::retain_text(&text, overflow, |bounded| {
                    if budget.charge(bounded.len()).is_some() {
                        return false;
                    }
                    match event {
                        PipelineEvent::Warning(_) => streams.warning.push(bounded),
                        PipelineEvent::Verbose(_) => streams.verbose.push(bounded),
                        _ => streams.debug.push(bounded),
                    }
                    true
                });
            }
            PipelineEvent::Information(ref value) | PipelineEvent::Progress(ref value) => {
                let is_progress = matches!(event, PipelineEvent::Progress(_));
                // Progress records are structured objects, so they are
                // decoded and filtered before retention: suppressed records
                // must not be charged to the stream budget. A suppressed
                // record returns None (continue the event loop).
                let text = if is_progress {
                    Self::progress_text(value)?
                } else {
                    value.as_str().unwrap_or_default().to_string()
                };
                Self::retain_text(&text, overflow, |bounded| {
                    if budget.charge(bounded.len()).is_some() {
                        return false;
                    }
                    let record = Record {
                        text: bounded,
                        sequence: None,
                    };
                    if is_progress {
                        streams.progress.push(record);
                    } else {
                        streams.information.push(record);
                    }
                    true
                });
            }
        }
        None
    }

    /// Convert and retain one output value; on overflow stop retaining.
    fn retain(
        value: PsValue,
        overflow: &mut Option<OverflowKind>,
        keep: impl FnOnce(JsonValue, usize) -> bool,
    ) {
        if overflow.is_some() {
            return;
        }
        match Self::to_json(&value, 0) {
            Ok((json, size)) => {
                if !keep(json, size) {
                    *overflow = Some(OverflowKind::Records);
                }
            }
            Err(kind) => *overflow = Some(kind),
        }
    }

    /// Fixed activity text PowerShell emits while preloading modules for
    /// first use. With a blank status this record is engine housekeeping
    /// noise, not user payload.
    const MODULE_PRELOAD_ACTIVITY: &str = "Preparing modules for first use.";

    /// Resolve the reportable text for one progress record, or `None` when
    /// the record carries no user-meaningful content and must not be
    /// reported (it is also not charged to the stream budget).
    ///
    /// Progress records arrive as structured objects (activity, status
    /// description, current operation, percent complete), so a plain string
    /// extraction flattens every record to empty text. Decoding keeps real
    /// progress visible while suppressing the module-preload housekeeping
    /// record PowerShell emits for first-use pipelines and fully contentless
    /// records. Content decides, never activity identity alone.
    fn progress_text(value: &PsValue) -> Option<String> {
        if let Some(record) = ProgressRecord::from_ps_object(value) {
            let activity = record.activity.as_deref().unwrap_or_default().trim();
            let status = record
                .status_description
                .as_deref()
                .unwrap_or_default()
                .trim();
            let operation = record
                .current_operation
                .as_deref()
                .unwrap_or_default()
                .trim();
            if operation.is_empty()
                && status.is_empty()
                && (activity.is_empty() || activity == Self::MODULE_PRELOAD_ACTIVITY)
            {
                return None;
            }
            let text = [activity, status, operation]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(": ");
            let text = match record.percent_complete {
                Some(percent) if (0..=100).contains(&percent) => {
                    format!("{text} ({percent}%)")
                }
                _ => text,
            };
            if text.is_empty() {
                return None;
            }
            return Some(text);
        }
        // Non-object progress (a plain string value): report non-whitespace
        // text only.
        match value.as_str() {
            Some(text) if !text.trim().is_empty() => Some(text.to_string()),
            _ => None,
        }
    }

    /// Retain one text-bearing record (warning/verbose/debug/info/progress).
    fn retain_text(
        text: &str,
        overflow: &mut Option<OverflowKind>,
        keep: impl FnOnce(String) -> bool,
    ) {
        if overflow.is_some() {
            return;
        }
        if text.len() > limits::MAX_STRING_VALUE_BYTES {
            *overflow = Some(OverflowKind::StringBytes);
            return;
        }
        if !keep(text.to_string()) {
            *overflow = Some(OverflowKind::Records);
        }
    }

    /// Convert an Error-stream value into a typed error record.
    fn retain_error(
        value: PsValue,
        streams: &mut StreamData,
        budget: &mut Budget,
        overflow: &mut Option<OverflowKind>,
    ) {
        if overflow.is_some() {
            return;
        }
        let message = value.as_str().unwrap_or_default().to_string();
        if message.len() > limits::MAX_STRING_VALUE_BYTES {
            *overflow = Some(OverflowKind::StringBytes);
            return;
        }
        let fq_error_id = value
            .properties()
            .and_then(|props| props.get("FullyQualifiedErrorId"))
            .and_then(PsValue::as_str)
            .map(str::to_string);
        let record = ErrorRecord {
            message,
            fq_error_id,
            category: None,
            // Error-stream records are nonterminating by MS-PSRP semantics;
            // terminating errors end the pipeline (Failed terminal state).
            terminating: false,
        };
        if budget.charge(record.message.len()).is_some() {
            *overflow = Some(OverflowKind::Records);
            return;
        }
        streams.error.push(record);
    }
}

/// The diagnostic/execution kind is used by callers for runspace policy; the
/// production adapter opens one pool per operation, so execution runs are
/// isolated by construction and diagnostics never share a runspace across
/// operations either.
#[allow(dead_code)]
fn kind_isolated(kind: PipelineKind) -> bool {
    matches!(kind, PipelineKind::Execution | PipelineKind::Diagnostic)
}

/// Silence unused warnings for the connection-duration helper.
#[allow(dead_code)]
fn configured_deadline_ok(requested: Duration) -> bool {
    requested <= limits::MAX_CONFIGURED_DEADLINE
}

#[derive(Clone, Copy)]
enum PoolCloseStatus {
    Closed,
    Failed,
    TimedOut,
}

fn pool_close_classification(status: PoolCloseStatus) -> Option<&'static str> {
    match status {
        PoolCloseStatus::Closed => None,
        PoolCloseStatus::Failed => Some("pool close failed; cached client discarded"),
        PoolCloseStatus::TimedOut => Some("pool close timed out; cached client discarded"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_close_errors_and_timeouts_require_client_discard() {
        assert_eq!(pool_close_classification(PoolCloseStatus::Closed), None);
        assert_eq!(
            pool_close_classification(PoolCloseStatus::Failed),
            Some("pool close failed; cached client discarded")
        );
        assert_eq!(
            pool_close_classification(PoolCloseStatus::TimedOut),
            Some("pool close timed out; cached client discarded")
        );
    }

    #[test]
    fn pipeline_failure_maps_to_failed_outcome_with_error_record() {
        // A remote parse/runtime failure (PipelineFailed) is a known Failed
        // outcome: the failure summary becomes a terminating error record so
        // callers can see why. Regression for the live-found defect where a
        // script parse error surfaced as outcome_unknown with no diagnostics.
        let error = psrp_rs::PsrpError::PipelineFailed(
            "The term 'X' is not recognized as the name of a cmdlet".into(),
        );
        let outcome = PsrpTransport::terminal_outcome_from_error(
            &error,
            crate::backend::adapter::StreamData::default(),
        )
        .expect("PipelineFailed maps to a terminal outcome");
        assert_eq!(outcome.state, ExecutionState::Failed);
        assert_eq!(outcome.streams.error.len(), 1);
        assert!(outcome.streams.error[0].terminating);
        assert!(
            outcome.streams.error[0]
                .message
                .contains("not recognized as the name of a cmdlet")
        );
    }

    #[test]
    fn server_stopped_and_cancelled_map_to_cancelled_outcome() {
        for error in [psrp_rs::PsrpError::Stopped, psrp_rs::PsrpError::Cancelled] {
            let outcome = PsrpTransport::terminal_outcome_from_error(
                &error,
                crate::backend::adapter::StreamData::default(),
            )
            .expect("stop/cancel map to terminal outcomes");
            assert_eq!(outcome.state, ExecutionState::Cancelled);
        }
    }

    #[test]
    fn transport_and_decode_errors_stay_unknown() {
        for error in [
            psrp_rs::PsrpError::Protocol("decode failure".into()),
            psrp_rs::PsrpError::Clixml("malformed".into()),
            psrp_rs::PsrpError::Winrm(WinrmError::Connection("broken".into())),
        ] {
            assert!(
                PsrpTransport::terminal_outcome_from_error(
                    &error,
                    crate::backend::adapter::StreamData::default()
                )
                .is_none(),
                "genuinely unknown outcomes must not be fabricated"
            );
        }
    }

    // -- progress record handling ------------------------------------------------

    use crate::backend::adapter::{OverflowKind, StreamData};
    use psrp_rs::clixml::PsObject;

    /// Absorb one event and return the resulting streams for assertions.
    fn absorb(event: PipelineEvent) -> (StreamData, Budget, Option<OverflowKind>) {
        let mut streams = StreamData::default();
        let mut budget = Budget::default();
        let mut overflow = None;
        PsrpTransport::absorb_event(event, &mut streams, &mut budget, &mut overflow);
        (streams, budget, overflow)
    }

    /// The exact module-preload record observed on the wire from PowerShell
    /// 5.1: fixed engine activity, blank status, no operation.
    fn module_preload_event(status: &str) -> PipelineEvent {
        let object = PsObject::new()
            .with(
                "Activity",
                PsValue::String("Preparing modules for first use.".into()),
            )
            .with("ActivityId", PsValue::I32(0))
            .with("StatusDescription", PsValue::String(status.into()))
            .with("CurrentOperation", PsValue::Null)
            .with("ParentActivityId", PsValue::I32(-1))
            .with("PercentComplete", PsValue::I32(-1));
        PipelineEvent::Progress(PsValue::Object(object))
    }

    #[test]
    fn meaningful_progress_is_rendered_not_flattened_to_empty() {
        // Progress records are structured objects; a plain string extraction
        // flattens them to empty text. Decoded parts must be rendered.
        let object = PsObject::new()
            .with("Activity", PsValue::String("Loading wizard.".into()))
            .with("StatusDescription", PsValue::String("Step 1".into()))
            .with("PercentComplete", PsValue::I32(42));
        let (streams, _budget, overflow) = absorb(PipelineEvent::Progress(PsValue::Object(object)));
        assert!(overflow.is_none());
        assert_eq!(streams.progress.len(), 1);
        let text = &streams.progress[0].text;
        assert!(text.contains("Loading wizard."), "got: {text}");
        assert!(text.contains("Step 1"), "got: {text}");
        assert!(text.contains("42%"), "got: {text}");
    }

    #[test]
    fn contentless_progress_records_are_suppressed_without_budget_cost() {
        // Whitespace-only fields and no decodable text: the record is pure
        // noise and must not consume the retained-record budget.
        let object = PsObject::new()
            .with("Activity", PsValue::String(String::new()))
            .with("StatusDescription", PsValue::String(" ".into()))
            .with("PercentComplete", PsValue::I32(-1));
        let (streams, budget, overflow) = absorb(PipelineEvent::Progress(PsValue::Object(object)));
        assert!(streams.progress.is_empty());
        assert!(overflow.is_none());
        assert_eq!(budget.records, 0, "suppressed records must not be charged");
    }

    #[test]
    fn engine_module_preload_progress_is_suppressed() {
        // Regression for the live-found noise: PowerShell emits this fixed
        // housekeeping record (blank status) for every first-use pipeline.
        let (streams, _budget, overflow) = absorb(module_preload_event(" "));
        assert!(streams.progress.is_empty());
        assert!(overflow.is_none());
    }

    #[test]
    fn module_preload_activity_with_real_status_is_kept() {
        // The suppression is content-based, not activity-blacklisting: the
        // same activity carrying real status text is reported.
        let (streams, _budget, overflow) = absorb(module_preload_event("Loading module X"));
        assert!(overflow.is_none());
        assert_eq!(streams.progress.len(), 1);
        assert!(
            streams.progress[0].text.contains("Loading module X"),
            "got: {}",
            streams.progress[0].text
        );
    }

    #[test]
    fn string_valued_progress_keeps_nonempty_text_only() {
        let (kept, _budget, _) = absorb(PipelineEvent::Progress(PsValue::String(
            "custom progress".into(),
        )));
        assert_eq!(kept.progress.len(), 1);
        assert_eq!(kept.progress[0].text, "custom progress");

        let (dropped, _budget, _) = absorb(PipelineEvent::Progress(PsValue::String("  ".into())));
        assert!(dropped.progress.is_empty());
    }
}
