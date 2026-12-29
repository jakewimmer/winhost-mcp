# Contributing to winhost-mcp

## Build

Rust 1.100.1 (pinned in `rust-toolchain.toml`).

**Linux**: the strict-Kerberos transport needs the system Kerberos/GSSAPI
development headers at build time:

```bash
sudo apt install libkrb5-dev pkg-config   # Debian/Ubuntu
cargo build
```

**Windows**: no extra system dependencies; authentication uses SSPI. Build
with the MSVC toolchain. To exercise the Windows executable from WSL, run the
built `winhost-mcp.exe` from a WSL shell with `WINHOST_MCP_CONFIG` pointing at
a configuration file visible to both sides.

## Test organization

Two separated layers:

- **Synthetic/default tests** (`cargo test`): pure configuration and
  validation logic, the deterministic transport fake behind the non-default
  `test-fake` feature, lifecycle barriers over that fake, and stdio
  subprocess tests against the real binary with a cleared environment. They
  never contact domain hosts and never use credentials.
- **Live tests** (opt-in `#[ignore]` tests): real PSRP interoperability
  against an authorized test FQDN you supply explicitly (no default host,
  nothing read from the environment without you setting it). Run them only
  with authorization and a reachable host:

  ```bash
  cargo test --features test-fake -- --ignored live_kerberos_linux --test-fqdn host.example.com
  ```

  These tests verify observed remote identity, strict Kerberos selection,
  stream semantics, deadlines, and cleanup. A green synthetic suite does not
  substitute for them.

The `test-fake` feature is not part of default builds and cannot be selected
through the CLI or environment: the production binary wires only the PSRP
transport.

## Lint and format

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

## Releases

Release contracts (asset names, checksums, gate order, tap updates) are
enforced by the Python tests in `tests/release/` and the scripts in
`scripts/release/`. Local changes must keep `tests/release` passing:

```bash
python3 -m pytest tests/release -q
```

Publishing, tagging, and tap notification are operator-authorized actions and
are never performed by tests.

## Review expectations

- No credentials, hostnames from real deployments, or secret values in code,
  docs, examples, or logs. Example configurations use `example.com` FQDNs.
- Keep the two opt-ins fail-closed and independent; any change must preserve
  the denial matrix in `tests/config_and_targets.rs`.
- Keep fakes out of production code paths; keep default tests network-free.
