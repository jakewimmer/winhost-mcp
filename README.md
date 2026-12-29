# winhost-mcp

`winhost-mcp` is a Rust stdio MCP server for running read-only diagnostics against Windows hosts over native PSRP/WinRM, with an explicit opt-in for arbitrary PowerShell execution. Everything goes over strict Kerberos (no NTLM, no Negotiate fallback, no Basic, no CredSSP, and no local execution backend).

It ships as a single library crate with a thin stdio executable, targeting Linux x86_64 (GNU) and Windows x86_64 (MSVC).

## Fail-closed opt-ins

By default, the server only runs built-in read-only diagnostics against hosts listed in your TOML inventory. Two independent flags open that up, and both default to `false`:

| Capability | CLI flag | Environment variable | Default |
| --- | --- | --- | --- |
| Arbitrary PowerShell (`execute_powershell`) | `--allow-execution [BOOL]` | `WINHOST_MCP_ALLOW_EXECUTION` | `false` |
| Dynamic FQDN targets outside the inventory | `--allow-unlisted-targets [BOOL]` | `WINHOST_MCP_ALLOW_UNLISTED_TARGETS` | `false` |

A few details worth knowing up front:

- When `--allow-execution` is `false`, `execute_powershell` isn't even listed by `tools/list`. If a client tries to call it directly anyway, the server rejects the call with an error explaining that the opt-in is required.
- The two flags are completely independent; turning on execution doesn't allow unlisted targets, and turning on unlisted targets doesn't enable execution.
- Boolean parsing is strict: only `true` or `false` (case-insensitive) is accepted. Anything else is a startup error (exit code `2`).
- CLI flags beat environment variables, including an explicit `--allow-execution false` overriding `WINHOST_MCP_ALLOW_EXECUTION=true`. Tool calls can't change either setting at runtime.

## Setup and configuration

Point the server at a TOML file with `--config PATH` (or `WINHOST_MCP_CONFIG`). If you omit both, it starts with an empty inline config; nothing is reachable until you add targets or turn on `--allow-unlisted-targets`, though `list_targets` still works and reports the active settings.

```toml
# Optional default endpoint settings (used by targets that omit them and by
# dynamic FQDN targets when --allow-unlisted-targets is enabled).
[defaults]
transport = "http"   # "http" or "https"
port = 5985          # defaults to 5985 for http, 5986 for https

# Optional operation deadlines in seconds (1 to 300).
[limits]
diagnostic_deadline_secs = 30   # default 30, max 300
execution_deadline_secs = 60    # default 60, max 300

[targets.dc01]
host = "dc01.corp.example.com"   # canonical FQDN; normalized to lowercase
# transport = "http"             # optional; inherits [defaults]
# port = 5985                    # optional; defaults to 5985 (http) or 5986 (https)
# endpoint = "/wsman"            # optional; must be "/wsman"

[targets.build01]
host = "build01.corp.example.com"
transport = "https"
port = 5986
```

All configuration is validated before stdio opens or any network connection happens. Bad config exits immediately with code `2`:

- Every target host must be a bare canonical FQDN (at least two labels, max 253 characters). Schemes, ports, paths, credentials, single-label names, and IP literals are rejected.
- Target collisions are rejected: two aliases pointing at the same host, an alias matching another target's host, or a host matching an existing alias.
- Unknown TOML fields, port `0`, malformed booleans, and deadlines outside `1` to `300` seconds are rejected.
- The underlying remoting library fixes the WSMan path to `/wsman` and does not support custom PowerShell endpoint resource URIs; configuring a different `endpoint` or a `power_shell_endpoint` fails explicitly instead of being silently ignored.

### Running the server

On Linux, you handle Kerberos tickets outside the server (for example, `kinit` in the same session or a desktop credential cache):

```bash
# Read-only diagnostics against configured inventory targets only:
kinit admin@CORP.EXAMPLE.COM
winhost-mcp --config /etc/winhost-mcp/targets.toml

# With arbitrary execution and dynamic FQDN targets enabled:
winhost-mcp --config /etc/winhost-mcp/targets.toml --allow-execution --allow-unlisted-targets
```

On Windows (including launching the Windows binary from WSL), run it the same way; SSPI picks up the launching process's domain identity. Side note: verify which account is actually launching the executable before assuming it has (or doesn't have) elevated rights on the target.

## Authentication, transport protection, and access boundaries

The transport (`psrp-rs` over `winrm-rs`) is pinned to `AuthMethod::Kerberos`. `Negotiate` is intentionally never used because it falls back to NTLMv2 when no Kerberos ticket is available. If authentication fails or a ticket expires, the operation fails closed with `auth_failed`.

- **Linux credentials:** read from the process ticket cache. The server never invokes `kinit`, never reads or prompts for passwords, and never mutates process-global Kerberos environment variables.
- **Windows credentials:** handled via SSPI using the process identity.
- **HTTP (5985):** requires Kerberos message sealing (`EncryptionMode::Always`). If sealing can't be negotiated, the call fails; unprotected application traffic is never sent.
- **HTTPS (5986):** relies on TLS (`EncryptionMode::Auto`) with platform root certificate validation and hostname checks (`accept_invalid_certs = false`; there is no skip-verification flag).
- **Proxies:** disabled (`proxy = None`), and environment proxy variables aren't read, so inherited proxy settings can't redirect authenticated WinRM traffic.

Keep the boundary straight: the inventory file and the two opt-in flags only constrain what *this server* will send. They don't restrict what Windows lets the connecting account do. Remote ACLs (and any JEA endpoint restrictions) are authoritative on the target host.

## Tools

### Discovery

| Tool | What it does | Notes |
| --- | --- | --- |
| `list_targets` | Returns configured aliases, nonsecret connection metadata (`host`, `transport`, `port`, `endpoint`), and the current `allow_unlisted_targets` / `allow_execution` settings. | Runs locally with no host connectivity. |
| `get_target_info` | Connects over strict Kerberos and returns connection settings plus observed hostname, OS version, and PowerShell version/edition. | Doesn't preflight individual diagnostic cmdlets; missing cmdlets or JEA restrictions surface as per-tool errors. |

### Read-only diagnostics

All 13 diagnostic tools run fixed, module-qualified PowerShell scripts with typed parameters bound on the target side; caller input is never interpolated into script text.

| Tool | What it returns | Notes |
| --- | --- | --- |
| `get_system_info` | Hostname, OS caption/version/build, architecture, last boot time (UTC), total/free physical memory in bytes, and PowerShell version. | - |
| `list_event_logs` | Event log channels with record counts and last write time. | - |
| `query_event_logs` | Events from a single channel (newest first), with optional provider, event IDs, severity, and RFC 3339 UTC `start_utc`/`end_utc` bounds. | Defaults to 50 events over the last 24 hours (see below). Empty results and inaccessible channels are distinguished through the error stream. |
| `list_services` | Service name, display name, and status, with optional exact-name and status filters. | Never starts or stops services. |
| `list_processes` | PID, name, CPU duration (seconds), and working set (bytes), with optional name and PID filters. | Command lines and environment variables aren't included. |
| `get_disk_usage` | Drive letter, filesystem, label, health, and size/free bytes. | Unsupported or absent fields come back as `null`, never `0`. |
| `get_network_adapters` | Interface name, index, description, status, link speed (bits/s), and MAC address. | - |
| `get_network_connections` | TCP local/remote endpoints, state, and owning PID, with optional state and PID filters. | - |
| `get_installed_updates` | Quick-fix engineering updates via `Get-HotFix` (ID, description, install date, installing account). | Useful for quick triage, not complete update history or patch-compliance proof. |
| `get_scheduled_tasks` | Task path, name, state, and principal. | Executable arguments and task XML are omitted by default. |
| `get_driver_info` | Signed PnP drivers (device name, manufacturer, version, date, signature status, provider). | - |
| `get_firewall_rules` | Rule name, display name, enabled state, direction, action, and profiles. | Listing rules is not a full effective-policy analysis. |
| `get_performance_counters` | Up to 16 counter paths sampled 1-10 times at 1-10 second intervals within the operation deadline. | Localized or unavailable counters return explanatory errors instead of fabricated numbers. |

List diagnostics default to `100` items, while `query_event_logs` defaults to `50` events; both cap at `500`. Rather than silently truncating or inventing pagination, the server probes `+1` item; if the target has more matching records than the requested limit, you get an explicit `output_limit_exceeded` error so you can narrow your filter and retry. For `query_event_logs`, omitting both timestamps defaults to the last 24 hours, passing a single bound leaves the other side open-ended, and an explicit `start_utc`/`end_utc` range queries whatever history the target retains (no lookback cap, though deadlines and output budgets still apply).

All 10 list diagnostics (`list_event_logs`, `list_services`, `list_processes`, `get_disk_usage`, `get_network_adapters`, `get_network_connections`, `get_installed_updates`, `get_scheduled_tasks`, `get_driver_info`, and `get_firewall_rules`) also support server-side ranking via `sort_by` and `order` (`asc` or `desc`). Each tool validates `sort_by` against its own whitelist of projected fields (for example, `list_processes` accepts `pid`/`name`/`cpu`/`memory`, `list_event_logs` accepts `log_name`/`record_count`/`last_write_utc`, `get_disk_usage` accepts `drive_letter`/`size_bytes`/`free_bytes`, and `list_services` accepts `name`/`display_name`/`status`). Numeric ranking keys (`cpu`, `memory`, `record_count`, and `*_bytes`) default to `desc`; identity keys default to `asc`. Sorting runs on the target through typed PSRP parameters rather than string interpolation, so caller input never becomes script text, and top-N queries like "top 5 processes by CPU" are a single `list_processes` call (`sort_by: "cpu"`, `limit: 5`) with no raw PowerShell needed.

### Arbitrary PowerShell execution (opt-in)

| Tool | What it does | Notes |
| --- | --- | --- |
| `execute_powershell` | Runs a PowerShell `script` (up to 64 KiB) noninteractively on `target`, with an optional `timeout_secs` capped by the configured execution deadline. | Disabled and absent from `tools/list` unless started with `--allow-execution`; direct calls are denied until enabled. |

Key behavior and risks when `--allow-execution` is enabled:

- **Noninteractive:** host prompts fail explicitly rather than hanging indefinitely.
- **Fresh runspace per call:** each invocation opens a fresh single-runspace `RunspacePool` and closes it when done. Variables, functions, and working directory don't carry over between calls, and a script can't redefine cmdlets for later diagnostics. That isolates calls from each other; it is **not** a sandbox.
- **Windows PowerShell 5.1 compatibility:** check the target's PowerShell version first (via `get_system_info` or `get_target_info`). Many Windows hosts still run PowerShell 5.1, where PS7-only syntax (ternary expressions, `&&`/`||` pipeline-chain operators, null-coalescing, and PS7-only cmdlet parameters) fails with parse errors.
- **Full stream visibility:** returns bounded output along with `error`, `warning`, `verbose`, `debug`, `information`, and `progress` streams plus the observed terminal state. Nonterminating PowerShell errors are preserved and produce an error result even if the pipeline itself finishes. Progress records are decoded from their structured form (activity, status, operation, percent); records with no user-meaningful content — including PowerShell's fixed "Preparing modules for first use." housekeeping record emitted on first-use pipelines — are suppressed rather than reported as empty noise.
- **Risks you accept by turning it on:** scripts can modify the host, reach other hosts (second hop), return secrets, and spawn child processes that outlive the pipeline. There is no replay and no rollback; a completed or cancelled pipeline doesn't guarantee child processes exited, and the TOML inventory doesn't constrain where a script can connect.
- **No universal secret redaction:** if a script prints a secret, it comes back in the tool response. The server doesn't try to scrub requested command output.

## Response format, errors, and limits

Every tool call returns a single JSON envelope (`version: 1`) delivered identically in MCP structured content and text content. Fields: `version`, `target`, `request_id`, `execution_state`, `complete`, `elapsed_ms`, `next_moves` (static, state-derived hints; never derived from remote output), and exactly one of `result` or `error`.

- **Execution states:** `not_started`, `completed`, `failed`, `cancelled`, `unknown`.
- **Stable error codes:** `invalid_input`, `auth_failed`, `target_unavailable`, `target_busy`, `deadline_exceeded`, `output_limit_exceeded`, `cancelled`, `remote_failed`, `outcome_unknown`.

Operational bounds are enforced in `src/limits.rs` (these are application and decoder retention budgets, not hard OS process-memory guarantees):

- **Concurrency:** max `4` active operations globally and `1` per target. Extra requests fail immediately with `target_busy` instead of queueing indefinitely.
- **Client caching:** up to `8` cached `WinrmClient` entries, expiring after `60` seconds idle, keyed by canonical target connection identity (no cross-target or cross-endpoint reuse). Each operation still opens and closes its own single-runspace `RunspacePool`.
- **Deadlines:** default `30s` for diagnostics and `60s` for execution (configurable up to `300s`); `5s` grace period for stop draining and pool close.
- **Payload budgets:** `4 MiB` per decoded WSMan/PSRP message, `16 MiB` cumulative per pipeline, `64 KiB` per decoded string, `1,000` retained records across all streams, JSON nesting depth `32`, `64 KiB` script size, and `1 MiB` for the serialized MCP tool-result envelope (both structured and text content, including escaping).
- **Request IDs:** JSON-RPC request IDs are capped at `128` bytes serialized. Note that when an oversized ID is rejected, the protocol error frame still echoes the caller's ID by JSON-RPC/MCP design, so that rejected frame can exceed the normal response budget.
- **No silent truncation:** hitting a retention or serialization budget returns an incomplete-output error (`output_limit_exceeded`); partial output is never marked `complete: true`.

## Cancellation, shutdown, and exit codes

When a client cancels a request, a deadline expires, a budget overflows, or the server begins shutting down, the runner requests a pipeline stop and drains for up to `5` seconds waiting for terminal acknowledgement. If acknowledgement doesn't arrive within that grace period (or the transport task fails during drain), the server evicts/quarantines the cached client for that target and reports `execution_state: "unknown"` (`outcome_unknown`). There are no automatic retries; once a call is dispatched, cancellation or transport loss doesn't guarantee the remote host saw no side effects.

On stdio EOF, the server stops admitting new work, signals active operations to stop, waits through bounded grace, and closes cached client state. Exit codes:

- `0`: normal shutdown with locally verified cleanup.
- `1`: runtime failure or locally uncertain shutdown cleanup.
- `2`: startup or configuration error (before serving).

To be clear about what "locally verified cleanup" actually means: it means the local invocation finished and cached client state was released or evicted; it does **not** prove remote shell or runspace teardown succeeded. A pool-close error or timeout quarantines the cached client without changing an already-observed pipeline outcome, and forced termination (`SIGKILL`, crash, OS teardown) can leave remote pipelines running with no way for the server to report their fate.

## Logging and codebase layout

Stdout carries only MCP protocol frames. Stderr gets payload-free application events (`tool`, safe `target` alias or `"unlisted"`, `request_id`, `duration_ms`, and `status`). Scripts, event bodies, credentials, raw library errors, and protocol frames are never logged. `RUST_LOG` only accepts `off` or a bare tracing level (defaulting to `info`) for `winhost_mcp` itself; per-target directives are ignored so dependency crates can't emit payload-bearing trace output.

Layout of the crate (Rust edition 2024, MSRV `1.100`):

- `src/main.rs`: CLI argument parsing, config loading, tracing setup, and process exit mapping.
- `src/config.rs`: TOML parsing, FQDN canonicalization, collision checks, and flag precedence.
- `src/limits.rs`: fixed operational ceilings, defaults, and exit codes.
- `src/server.rs`: MCP tool definitions, request-ID validation, cancellation plumbing, and stdio serving.
- `src/tools/`: fixed read-only diagnostic scripts (`diagnostics.rs`) and the gated execution path.
- `src/backend/`: transport boundary (`adapter.rs`), strict-Kerberos PSRP transport (`psrp.rs`), admission gate (`admission.rs`), and deadline/cancellation/quarantine lifecycle (`runtime.rs`).
- `src/response.rs`, `src/error.rs`, `src/logging.rs`: response envelope, payload-free error model, and stderr tracing filter.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for build prerequisites, test layout, and verification commands. The default test suite is entirely synthetic and never contacts domain hosts; live interoperability tests are opt-in.

## License

Dual-licensed under [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE).
