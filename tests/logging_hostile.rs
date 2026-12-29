//! Logging policy tests (AC.6): payload-free application events even under
//! RUST_LOG trace. The positive control for the harness (that a
//! non-restricting filter admits foreign-crate events) lives in the logging
//! unit tests.

use std::process::Stdio;

use serde_json::json;
use tokio::io::AsyncWriteExt;

const BIN: &str = env!("CARGO_BIN_EXE_winhost-mcp");

#[tokio::test]
async fn logging_hostile_markers_stay_out_of_stderr() {
    // Run the real binary at trace level with a dynamic target admitted by
    // configuration flags; stderr must not echo caller-controlled target text.
    let target_marker = "host-invalid-resolution-test.example.com";
    let script_marker = "HOSTILE-SCRIPT-MARKER-9d1c";
    let mut child = tokio::process::Command::new(BIN)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "trace")
        .env("WINHOST_MCP_ALLOW_UNLISTED_TARGETS", "true")
        .env("WINHOST_MCP_ALLOW_EXECUTION", "true")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut stdin = child.stdin.take().unwrap();
    let frames = format!(
        "{}\n{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},
            "clientInfo":{"name":"t","version":"0"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
            "name":"get_system_info","arguments":{"target": target_marker}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
            "name":"execute_powershell","arguments":{
                "target": target_marker, "script": script_marker}}}),
    );
    stdin.write_all(frames.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();
    drop(stdin);

    let output = child.wait_with_output().await.expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"isError\":true"),
        "the failed dynamic-target operation should return an error response: {stdout}"
    );
    assert!(
        !stderr.contains(target_marker),
        "target marker leaked to stderr: {stderr}"
    );
    assert!(
        !stderr.contains(script_marker),
        "script marker leaked to stderr: {stderr}"
    );
    // Execution is enabled and reaches the unavailable dynamic target; the
    // caller's script must not be echoed even when transport setup fails.
    assert!(!stdout.contains(script_marker), "script echoed to stdout");
    // stderr may contain payload-free operation events only; require at least
    // one event and verify its complete safe field set.
    let op_events: Vec<&str> = stderr
        .lines()
        .filter(|line| {
            line.contains("winhost_mcp::op") && line.contains("target") && line.contains("unlisted")
        })
        .collect();
    assert!(
        !op_events.is_empty(),
        "expected a safe unlisted-target operation event in stderr: {stderr}"
    );
    for line in op_events {
        for field in ["tool", "target", "request_id", "duration_ms", "status"] {
            assert!(line.contains(field), "op event missing {field}: {line}");
        }
        for forbidden in ["script", "output", "stdout", "stderr", "error"] {
            assert!(
                !line.contains(forbidden),
                "op event contains {forbidden}: {line}"
            );
        }
    }
}
