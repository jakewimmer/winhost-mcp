# winhost-mcp

A focused Rust stdio MCP server for **Windows host diagnostics** with
**explicitly enabled** arbitrary PowerShell execution. All Windows targets are
reached with native PSRP over WinRM using **strict Kerberos** — no NTLM, no
Negotiate fallback, no Basic, no CredSSP, and no local execution backend.

Supported executables: Linux x86_64 (GNU) and Windows x86_64 (MSVC).

## Architecture

One library crate with a thin stdio executable:

- `src/backend/adapter.rs` — the external transport boundary (typed pipeline
  requests, all seven PS output streams, retention budgets, terminal
  outcomes).
- `src/backend/psrp.rs` — the production transport: PSRP over WinRM via
  [`psrp-rs`](https://crates.io/crates/psrp-rs) and
  [`winrm-rs`](https://crates.io/crates/winrm-rs) with strict Kerberos.
- `src/backend/admission.rs`, `src/backend/runtime.rs` — admission control
  (max four operations globally, one per target), deadlines, stop/grace
  draining, and quarantine of uncertain sessions.
- `src/tools/` — fixed diagnostic scripts with typed parameter binding and
  the gated execution tool.
- `src/server.rs` — MCP tool wiring; `src/config.rs` — validated TOML
  configuration; `src/response.rs` — the response envelope.

Every tool result is a single JSON envelope carried identically as MCP
structured content and text content: `version`, `target`, `request_id`,
`execution_state` (`not_started`, `completed`, `failed`, `cancelled`,
`unknown`), `complete`, `elapsed_ms`, `next_moves`, and exactly one of
`result` or `error` (with a stable `code`: `invalid_input`, `auth_failed`,
`target_unavailable`, `target_busy`, `deadline_exceeded`,
`output_limit_exceeded`, `cancelled`, `remote_failed`, `outcome_unknown`).

## Security model

### Strict Kerberos

The transport is configured with `AuthMethod::Kerberos` only. The `Negotiate`
variant is never used because it falls back to NTLMv2 when no ticket is
available. Authentication failures fail closed; there is no fallback.

- **Linux**: credentials come from the process ticket cache. The server never
  runs `kinit`, never reads or asks for passwords, and never mutates
  process-global Kerberos environment. You manage tickets externally, for
  example `kinit user@REALM` in the same session that launches the server, or
  a credential cache supplied by your desktop environment. Expired tickets
  surface as `auth_failed` errors.
- **Windows**: authentication uses SSPI with the process identity (domain
  join). The process identity is whatever account launches the executable —
  verify it during authorized testing rather than assuming it is privileged.

### Message protection

- **HTTP (5985)**: Kerberos message sealing is required
  (`EncryptionMode::Always`). If sealing cannot be established, the operation
  fails; the server never sends unprotected application traffic. The existing
  fleet runs HTTP/5985 with this sealing.
- **HTTPS (5986)**: TLS protects the channel. Certificates validate against
  platform roots with hostname verification; there is no insecure-skip
  option.
- No proxy is configured or discovered from the environment, so inherited
  proxy variables cannot route authenticated requests.

### Host access scope

The inventory and the two opt-ins constrain what **this server** will do;
they do not constrain Windows permissions. The connecting account's rights
are authoritative on the host.

## Setup

### Configuration file

`--config PATH` (or `WINHOST_MCP_CONFIG`) points to a TOML file:

```toml
# Optional default endpoint settings for targets and dynamic FQDN targets.
[defaults]
transport = "http"   # http | https
port = 5985          # defaults: 5985 for http, 5986 for https

# Optional shared limits (seconds).
[limits]
diagnostic_deadline_secs = 30   # default 30, max 300
execution_deadline_secs = 60    # default 60, max 300

[targets.fleet-dc]
host = "fleet-dc.corp.example.com"   # canonical FQDN; normalized
# transport = "http"                  # optional; defaults from [defaults]
# port = 5985                         # optional
# endpoint = "/wsman"                 # fixed by the remoting library

[targets.build-w10]
host = "build-w10.corp.example.com"
transport = "https"
port = 5986
```

Rules enforced at startup (before stdio opens or any connection happens):

- Targets are alias → canonical FQDN plus HTTP/HTTPS, port, endpoint.
- Collisions are rejected: two aliases with one host, an alias equal to
  another entry's host, and a host equal to an existing alias.
- Empty inventory is allowed: the server starts and explains configuration,
  but no target is reachable until you add one or enable unlisted targets.
- Malformed booleans, deadlines outside 1–300 seconds, unknown fields, and
  non-FQDN hosts are startup errors (exit code 2).
- The WSMan endpoint is fixed at `/wsman` by the remoting library; entries
  with other endpoints are rejected rather than silently substituted.

### Independent opt-ins

| Setting | CLI | Environment | Default |
| --- | --- | --- | --- |
| Arbitrary PowerShell execution | `--allow-execution [BOOL]` | `WINHOST_MCP_ALLOW_EXECUTION` | false |
| Unlisted (dynamic FQDN) targets | `--allow-unlisted-targets [BOOL]` | `WINHOST_MCP_ALLOW_UNLISTED_TARGETS` | false |

Only `true`/`false` (case-insensitive) are accepted; anything else is a
startup error. An explicit CLI `false` overrides an environment `true`. Tool
calls cannot change either setting. The two flags are independent: enabling
execution does not enable unlisted targets and vice versa.

### Running

```bash
# Diagnostics only, inventory targets only:
kinit admin@CORP.EXAMPLE.COM   # you manage tickets; the server never does
winhost-mcp --config /etc/winhost-mcp/targets.toml

# With arbitrary execution and dynamic FQDN targets (deliberate choices):
winhost-mcp --config targets.toml --allow-execution --allow-unlisted-targets
```

On Windows (including from WSL), launch the native executable the same way;
tickets come from SSPI and the domain join.

## Tools

Discovery:

- `list_targets` — configured aliases and nonsecret connection metadata; no
  host connectivity required.
- `get_target_info` — connection settings plus observed hostname, OS and
  PowerShell versions and edition.

Diagnostics (all read-only; module-qualified cmdlets; typed parameters bound
target-side; user input never becomes script text):

- `get_system_info` — OS caption/version/build, hostname, boot time (UTC),
  memory in explicit byte units, PowerShell version.
- `list_event_logs` — channel metadata (bounded).
- `query_event_logs` — one channel, optional provider/IDs/severity, explicit
  UTC start/end (RFC 3339), default 50 / max 500 events, newest first. There
  is no historical lookback cap when you supply start/end; deadlines and byte
  budgets still apply. No-match and inaccessible-channel conditions are
  distinguished through the error stream.
- `list_services` — name/display/status with exact-name and status filters.
- `list_processes` — PID/name, CPU duration, working set bytes; command
  lines and environment are not included.
- `get_disk_usage` — volume/filesystem, health, size/free bytes; unsupported
  fields are `null`, never zero.
- `get_network_adapters` — interface identity, status, link speed (bits/s),
  MAC.
- `get_network_connections` — endpoints, state, owning PID; state/PID
  filters.
- `get_installed_updates` — hotfix ID/description/install date. This is not
  complete update history or patch-compliance evidence.
- `get_scheduled_tasks` — path/name/state/principal; executable arguments
  and task XML omitted by default.
- `get_driver_info` — signed PnP drivers: device, vendor/version/date,
  signature status.
- `get_firewall_rules` — rule names, enabled/direction/action/profile. Rule
  listing is not a full effective-policy analysis.
- `get_performance_counters` — bounded paths (max 16), 1–10 samples at 1–10 s
  intervals within the deadline; localized or unavailable counters produce
  explanatory errors, never fabricated values.

List tools default to 100 items and cap at 500. If a target holds more
matching records than the requested limit, the server returns an explicit
`output_limit_exceeded` error (with a bounded +1 probe) rather than a
partial list or invented pagination — narrow the filter and retry.

### Arbitrary execution (opt-in)

`execute_powershell` — target, script, optional bounded timeout.

- Absent from tool listing by default; direct calls are denied with guidance
  until the server is restarted with the opt-in.
- Runs **noninteractively**: host prompts fail explicitly instead of hanging
  for input.
- Each call runs in a **fresh runspace that is discarded afterwards**:
  variables, functions, and location never persist across calls, and
  execution never reuses diagnostic runspaces (so a script cannot replace
  cmdlets used by later diagnostics). This isolates calls from each other;
  **it is not a sandbox**.
- Returns bounded structured output plus distinct `error`, `warning`,
  `verbose`, `debug`, `information`, and `progress` streams and the terminal
  execution state. Nonterminating PowerShell errors are visible and yield an
  error result even when the pipeline reports completed.
- **Risks you accept by enabling it**: the script can change the host,
  contact other hosts (second hop), expose secrets, and spawn child processes
  that survive the call. There is **no replay and no rollback**. A pipeline's
  terminal state does not prove spawned descendants stopped, and inventory
  restrictions do not constrain destinations a script can contact.
- **No universal secret redaction**: if you ask the tool to print a secret,
  it will be returned to you in the response. The server does not scan your
  requested command output for sensitive data.
- **Windows ACLs**: access follows the connecting account; JEA endpoints may
  expose a reduced cmdlet set, in which case tools surface capability errors
  instead of claiming broad cmdlet support.

## Limits and lifecycle

- Max 4 active operations globally, 1 per target; further requests are
  rejected with `target_busy` / admission errors (no unbounded waiting).
- Idle diagnostic pools expire after 60 seconds; at most 8 cached pools; no
  cross-target or cross-endpoint reuse.
- Default deadlines: 30 s diagnostics, 60 s execution; operator-configurable
  up to 300 s; 5 s stop/cleanup grace.
- Retention budgets (application/decoder limits, not hard process-memory
  guarantees): 4 MiB per decoded message, 16 MiB cumulative per pipeline,
  64 KiB per string, 1000 records, nesting depth 32, 64 KiB script size, and
  the serialized tool-result envelope (structured + text content, including
  escaping) is bounded to 1 MiB; protocol error frames for rejected oversized
  request ids echo the client's own id, which can exceed the tool-result budget
  by protocol design. Budget overruns produce explicit incomplete-output errors;
  a partial collection is never presented as complete.
- On client cancellation, deadline, overflow, or shutdown, the server
  requests a pipeline stop, drains to terminal acknowledgement within the
  grace period, then closes; if the acknowledgement never arrives the
  target's sessions are quarantined and the outcome is reported as
  `unknown`. Cancellation or transport loss after dispatch may still have
  side effects on the host; there are no automatic retries.
- On shutdown, admission is rejected and active work is stopped with bounded
  grace. Exit codes: `0` normal verified local cleanup, `1` runtime failure
  or locally uncertain cleanup, `2` startup errors. **"Verified local
  cleanup" means the local invocation finished and the cached client state
  was released or evicted; it does not confirm remote shell or pool
  teardown. A pool-close error or timeout quarantines the cached client but
  can leave remote resources unverified even when the pipeline's observed
  outcome is known. Forced termination (SIGKILL, crash, OS teardown) cannot
  guarantee remote cleanup and may leave remote pipelines running; the
  server cannot report their fate.**

## Logging

Stderr logging is restricted to application-owned payload-free events:
operation name, safe configured alias or request id, duration, status. No
scripts, event bodies, credentials, raw library errors, protocol frames, or
unrestricted target text are logged, and `RUST_LOG` cannot enable dependency
crates' events (their trace output can carry payloads). stdout carries only
MCP protocol frames.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for build dependencies, test
organization (synthetic vs live), and verification commands. Live tests are
opt-in and never run by default; default tests never contact domain hosts.

## License

Dual-licensed under [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE).
