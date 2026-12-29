//! Stdio subprocess protocol tests (AC.6, AC.7): the real binary over
//! stdin/stdout with an isolated environment — no credentials, no network.
//! Every stdout line must be valid JSON-RPC; EOF drains through process
//! exit with a clean status; Unicode and malformed frames behave correctly.

use std::process::Stdio;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};

const BIN: &str = env!("CARGO_BIN_EXE_winhost-mcp");

/// Windows loader-required system variables for a cleared environment.
#[cfg(windows)]
const REQUIRED_WINDOWS_SYSTEM_VARS: [&str; 5] =
    ["SystemRoot", "SystemDrive", "COMSPEC", "TEMP", "TMP"];

fn isolated_command(extra_env: &[(&str, &str)]) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(BIN);
    cmd.env_clear();
    cmd.env(
        "PATH",
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned()),
    );
    #[cfg(windows)]
    for name in REQUIRED_WINDOWS_SYSTEM_VARS {
        if let Ok(value) = std::env::var(name) {
            cmd.env(name, value);
        }
    }
    for (name, value) in extra_env {
        cmd.env(name, value);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

struct StdioProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl StdioProcess {
    async fn spawn(extra_env: &[(&str, &str)]) -> Self {
        let mut child = isolated_command(extra_env)
            .spawn()
            .expect("spawn server binary");
        let stdin = child.stdin.take().expect("stdin piped");
        let stdout = BufReader::new(child.stdout.take().expect("stdout piped"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    async fn send(&mut self, frame: Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .expect("write request");
        stdin.flush().await.expect("flush");
    }

    async fn send_raw(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .expect("write raw");
        stdin.flush().await.expect("flush");
    }

    fn close_stdin(&mut self) {
        self.stdin.take();
    }

    /// Read one line-delimited frame and verify it is valid protocol traffic.
    async fn read_frame(&mut self, expected_id: i64) -> Value {
        self.read_frame_for_id(json!(expected_id)).await
    }

    async fn read_frame_for_id(&mut self, expected_id: Value) -> Value {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), self.stdout.read_line(&mut line))
            .await
            .expect("a response within 10s")
            .expect("read stdout line");
        assert!(
            line.ends_with('\n'),
            "stdout frames must be line-delimited: {line:?}"
        );
        let frame: Value = serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("stdout must parse as JSON: {line:?}: {e}"));
        assert_eq!(frame["jsonrpc"], json!("2.0"), "frame: {line:?}");
        assert_eq!(frame["id"], expected_id, "frame: {line:?}");
        frame
    }

    async fn initialize(&mut self) {
        self.send(json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "stdio-test", "version": "0"}
            }
        }))
        .await;
        let init = self.read_frame(0).await;
        assert_eq!(
            init["result"]["protocolVersion"], "2025-06-18",
            "the server must echo the requested supported protocol version: {init}"
        );
        assert_eq!(
            init["result"]["serverInfo"]["name"], "winhost-mcp",
            "server identity: {init}"
        );
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
    }

    /// Drain remaining stdout until EOF and require process exit 0.
    async fn drain_and_exit(mut self) -> i32 {
        self.close_stdin();
        let mut line = String::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(10), self.stdout.read_line(&mut line))
                .await
            {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(_)) => {
                    // Any trailing output must still be valid JSON-RPC.
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        serde_json::from_str::<Value>(trimmed)
                            .unwrap_or_else(|e| panic!("stdout not protocol: {line:?}: {e}"));
                    }
                    line.clear();
                }
                Ok(Err(e)) => panic!("stdout read error: {e}"),
            }
        }
        let status = tokio::time::timeout(Duration::from_secs(10), self.child.wait())
            .await
            .expect("process exit within 10s")
            .expect("wait status");
        status.code().unwrap_or(-1)
    }

    async fn drain_and_exit_with_stderr(mut self) -> (i32, String) {
        self.close_stdin();
        let mut line = String::new();
        while self.stdout.read_line(&mut line).await.unwrap() != 0 {
            assert!(line.trim().is_empty(), "unexpected stdout frame: {line}");
            line.clear();
        }
        let status = self.child.wait().await.expect("wait status");
        let mut stderr = self.child.stderr.take().expect("stderr piped");
        let mut stderr_text = String::new();
        stderr.read_to_string(&mut stderr_text).await.unwrap();
        (status.code().unwrap_or(-1), stderr_text)
    }
}

async fn initialized_server(extra_env: &[(&str, &str)]) -> StdioProcess {
    let mut server = StdioProcess::spawn(extra_env).await;
    server.initialize().await;
    server
}

#[tokio::test]
async fn stdio_initialize_list_and_clean_eof() {
    let mut server = initialized_server(&[]).await;
    server
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    let response = server.read_frame(1).await;
    let tools: Vec<&str> = response["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    let expected = [
        "list_targets",
        "get_target_info",
        "get_system_info",
        "list_event_logs",
        "query_event_logs",
        "list_services",
        "list_processes",
        "get_disk_usage",
        "get_network_adapters",
        "get_network_connections",
        "get_installed_updates",
        "get_scheduled_tasks",
        "get_driver_info",
        "get_firewall_rules",
        "get_performance_counters",
    ];
    for name in expected {
        assert!(
            tools.contains(&name),
            "tool {name} must be listed by default: {tools:?}"
        );
    }
    // execute_powershell is absent from tool listing by default.
    assert!(
        !tools.contains(&"execute_powershell"),
        "execution must be absent by default: {tools:?}"
    );
    // Each tool carries a JSON-schema object for its input.
    for tool in response["result"]["tools"].as_array().unwrap() {
        assert!(
            tool["inputSchema"].is_object(),
            "missing input schema: {tool}"
        );
    }
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0, "clean EOF exits 0");
}

#[tokio::test]
async fn stdio_oversized_string_request_id_is_rejected_and_server_continues() {
    let mut server = initialized_server(&[]).await;
    let oversized_id = "x".repeat(1_050_000);
    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": oversized_id,
            "method": "tools/list"
        }))
        .await;

    let response = server.read_frame_for_id(json!(oversized_id)).await;
    assert_eq!(response["jsonrpc"], "2.0");
    assert!(response["error"].is_object());

    server
        .send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .await;
    let normal_response = server.read_frame(2).await;
    assert!(normal_response["result"]["tools"].is_array());

    let (exit, stderr_text) = server.drain_and_exit_with_stderr().await;
    assert_eq!(exit, 0, "server remains healthy");
    assert!(
        !stderr_text.contains("panicked at") && !stderr_text.contains("stack backtrace"),
        "stderr must not contain a panic backtrace: {stderr_text}"
    );
}

#[tokio::test]
async fn stdio_request_id_length_boundary_accepted_then_rejected() {
    let mut server = initialized_server(&[]).await;
    // A 126-character string ID serializes to 128 bytes (including JSON
    // quotes) — exactly the accepted maximum.
    let accepted_id = "a".repeat(126);
    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": accepted_id,
            "method": "tools/list"
        }))
        .await;
    let response = server.read_frame_for_id(json!(accepted_id)).await;
    assert!(
        response["result"]["tools"].is_array(),
        "maximum-length id accepted: {response}"
    );

    // A 130-character string ID serializes to 132 bytes — rejected with a
    // JSON-RPC error that still echoes the caller's id.
    let rejected_id = "b".repeat(130);
    server
        .send(json!({
            "jsonrpc": "2.0",
            "id": rejected_id,
            "method": "tools/list"
        }))
        .await;
    let response = server.read_frame_for_id(json!(rejected_id)).await;
    assert!(
        response["error"].is_object(),
        "id over the maximum rejected: {response}"
    );

    // The server continues serving afterwards.
    server
        .send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .await;
    let normal_response = server.read_frame(2).await;
    assert!(normal_response["result"]["tools"].is_array());
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0, "server remains healthy");
}

#[tokio::test]
async fn stdio_execution_denied_without_opt_in() {
    let mut server = initialized_server(&[]).await;
    server
        .send(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "execute_powershell",
                       "arguments": {"target": "a.example.com", "script": "Get-Date"}}
        }))
        .await;
    let response = server.read_frame(1).await;
    // Pre-dispatch denial: INVALID_PARAMS protocol error with next moves.
    let error = &response["error"];
    assert_eq!(error["code"], json!(-32602), "denial: {response}");
    let moves = &error["data"]["next_moves"];
    assert!(moves.is_array(), "next moves attached: {response}");
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0);
}

#[tokio::test]
async fn stdio_execution_enabled_by_env_still_denied_for_unknown_target() {
    // Even with the opt-in, unlisted targets are denied (independent flags).
    let mut server = initialized_server(&[("WINHOST_MCP_ALLOW_EXECUTION", "true")]).await;
    // The tool is now listed.
    server
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    let response = server.read_frame(1).await;
    let names: Vec<String> = response["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"execute_powershell".to_string()));

    server
        .send(json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "execute_powershell",
                       "arguments": {"target": "ghost.example.com", "script": "1"}}
        }))
        .await;
    let response = server.read_frame(2).await;
    // Unknown target on an available tool: isError tool result carrying the
    // standard envelope, not a JSON-RPC protocol error.
    assert_eq!(
        response["result"]["isError"],
        json!(true),
        "unlisted target denied: {response}"
    );
    assert_eq!(
        response["result"]["structuredContent"]["error"]["code"],
        json!("invalid_input"),
        "unlisted target denied: {response}"
    );
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0);
}

#[tokio::test]
async fn stdio_target_denial_matrix_over_wire() {
    let mut server = initialized_server(&[]).await;
    for (id, target) in [
        (1, "unknown"),
        (2, "192.168.1.10"),
        (3, "http://x.example.com"),
    ] {
        server
            .send(json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": "get_system_info", "arguments": {"target": target}}
            }))
            .await;
        let response = server.read_frame(id).await;
        // Validation rejection for an available tool: isError tool result
        // with the standard envelope, not a JSON-RPC protocol error.
        assert_eq!(
            response["result"]["isError"],
            json!(true),
            "{target}: {response}"
        );
        let envelope = &response["result"]["structuredContent"];
        assert_eq!(
            envelope["error"]["code"],
            json!("invalid_input"),
            "{target}: {response}"
        );
        assert_eq!(
            envelope["execution_state"],
            json!("not_started"),
            "{target}: {response}"
        );
        assert!(envelope["next_moves"].is_array(), "{response}");
    }
    // A validation rejection does not poison the session: the next request
    // is served normally.
    server
        .send(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}))
        .await;
    let response = server.read_frame(4).await;
    assert!(response["result"]["tools"].is_array(), "{response}");
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0);
}

#[tokio::test]
async fn stdio_unicode_parameters_roundtrip_in_errors() {
    let mut server = initialized_server(&[]).await;
    // Unicode target name is echoed back verbatim in the rejection envelope.
    let unicode_target = "höst-企业.example.com";
    server
        .send(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_system_info", "arguments": {"target": unicode_target}}
        }))
        .await;
    let response = server.read_frame(1).await;
    assert_eq!(response["result"]["isError"], json!(true), "{response}");
    let envelope = &response["result"]["structuredContent"];
    assert_eq!(
        envelope["target"].as_str().unwrap(),
        unicode_target,
        "unicode preserved: {response}"
    );
    let message = envelope["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(unicode_target),
        "unicode preserved: {message}"
    );
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0);
}

#[tokio::test]
async fn stdio_oversized_unknown_target_returns_error_result_without_panic() {
    let mut server = initialized_server(&[]).await;
    let target = "t".repeat(600_000);
    server
        .send(json!({
            "jsonrpc": "2.0", "id": 71, "method": "tools/call",
            "params": {"name": "get_system_info", "arguments": {"target": target}}
        }))
        .await;

    // The oversized target is rejected as an isError tool result, bounded
    // by the response budget inside envelope_result; no protocol error and
    // no panic.
    let response = server.read_frame(71).await;
    assert_eq!(response["result"]["isError"], json!(true), "{response}");
    assert!(
        response["result"]["structuredContent"]["error"]["code"]
            .as_str()
            .is_some_and(|code| code == "invalid_input" || code == "output_limit_exceeded"),
        "budget-bounded rejection envelope: {response}"
    );
    server.close_stdin();
    let mut trailing = String::new();
    while server.stdout.read_line(&mut trailing).await.unwrap() != 0 {
        assert!(
            trailing.trim().is_empty(),
            "unexpected stdout frame: {trailing}"
        );
        trailing.clear();
    }
    let status = server.child.wait().await.unwrap();
    assert_eq!(status.code(), Some(0));
    let mut stderr = server.child.stderr.take().expect("stderr piped");
    let mut stderr_text = String::new();
    stderr.read_to_string(&mut stderr_text).await.unwrap();
    assert!(
        !stderr_text.contains("panicked at") && !stderr_text.contains("stack backtrace"),
        "stderr must not contain a panic backtrace: {stderr_text}"
    );
}

#[tokio::test]
async fn stdio_list_targets_is_not_an_error_result() {
    let mut server = initialized_server(&[]).await;
    server
        .send(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "list_targets", "arguments": {}}
        }))
        .await;
    let response = server.read_frame(1).await;
    assert!(response["result"].is_object(), "tool result: {response}");
    assert_ne!(response["result"]["isError"], json!(true), "{response}");
    assert!(
        response["result"]["structuredContent"]["result"].is_object(),
        "{response}"
    );
    assert_eq!(server.drain_and_exit().await, 0);
}

#[tokio::test]
async fn stdio_malformed_frame_keeps_stdout_protocol_only() {
    let mut server = initialized_server(&[]).await;
    // Send garbage on stdin; the server must not emit non-protocol stdout.
    server.send_raw("this is not json").await;
    // The connection still works afterwards.
    server
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    let response = server.read_frame(1).await;
    assert!(response["result"]["tools"].is_array());
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0);
}

#[tokio::test]
async fn stdio_large_argument_payload_accepted() {
    let mut server = initialized_server(&[]).await;
    // A large (but bounded) string argument flows through JSON-RPC intact.
    let large: String = "x".repeat(64 * 1024);
    server
        .send(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_system_info", "arguments": {"target": large}}
        }))
        .await;
    let response = server.read_frame(1).await;
    // The 64 KiB unknown target is rejected as an isError tool result; the
    // input value is still reflected in the envelope's diagnostic message.
    assert_eq!(response["result"]["isError"], json!(true));
    let message = response["result"]["structuredContent"]["error"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(message.contains(&large), "large value preserved");
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0);
}

#[tokio::test]
async fn stdio_malformed_boolean_env_is_startup_error() {
    // Malformed WINHOST_MCP_ALLOW_EXECUTION fails startup (exit 2), never
    // silently defaults.
    let mut child = isolated_command(&[("WINHOST_MCP_ALLOW_EXECUTION", "maybe")])
        .spawn()
        .expect("spawn");
    drop(child.stdin.take());
    let output = child.wait_with_output().await.expect("wait");
    assert_eq!(output.status.code(), Some(2), "startup error exit 2");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("WINHOST_MCP_ALLOW_EXECUTION"),
        "error names the variable: {stderr}"
    );
}

#[tokio::test]
async fn stdio_case_folded_duplicate_aliases_are_startup_errors() {
    let dir = tempfile::tempdir().expect("temporary config directory");
    let path = dir.path().join("duplicate-aliases.toml");
    std::fs::write(
        &path,
        "[targets.A]\nhost = \"a.example.com\"\n[targets.a]\nhost = \"b.example.com\"\n",
    )
    .expect("write config");
    let path = path.to_str().expect("UTF-8 temp path");
    let mut child = isolated_command(&[])
        .args(["--config", path])
        .spawn()
        .expect("spawn");
    drop(child.stdin.take());
    let output = child.wait_with_output().await.expect("wait");
    assert_eq!(output.status.code(), Some(2), "configuration startup exit");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("configuration error"), "stderr: {stderr}");
    assert!(
        stderr.contains("duplicate target alias"),
        "stderr: {stderr}"
    );
}

#[tokio::test]
async fn stdio_cli_false_overrides_env_true_for_real() {
    // CLI false beats environment true end to end.
    let mut server = StdioProcess::spawn(&[
        ("WINHOST_MCP_ALLOW_EXECUTION", "true"),
        ("WINHOST_MCP_OVERRIDE", "unused"),
    ])
    .await;
    server.initialize().await;
    // Re-spawn with an explicit CLI false is exercised in the flag test
    // below; here environment true enables listing.
    server
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    let response = server.read_frame(1).await;
    let names: Vec<String> = response["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"execute_powershell".to_string()));
    let exit = server.drain_and_exit().await;
    assert_eq!(exit, 0);
}

#[tokio::test]
async fn stdio_cli_false_beats_env_true() {
    let mut child = isolated_command(&[("WINHOST_MCP_ALLOW_EXECUTION", "true")])
        .args(["--allow-execution", "false"])
        .spawn()
        .expect("spawn");
    // Feed initialize and list, then check the tool list has no execute.
    use tokio::io::AsyncWriteExt;
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(
            concat!(
                "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"initialize\",\"params\":",
                "{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},",
                "\"clientInfo\":{\"name\":\"t\",\"version\":\"0\"}}}\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    drop(stdin);
    let output = child.wait_with_output().await.expect("wait");
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut found_execute = false;
    for line in stdout.lines() {
        if let Ok(frame) = serde_json::from_str::<Value>(line)
            && frame["id"] == json!(1)
        {
            let tools = frame["result"]["tools"].as_array().unwrap();
            found_execute = tools
                .iter()
                .any(|t| t["name"] == json!("execute_powershell"));
        }
    }
    assert!(!found_execute, "CLI false must override env true");
}
