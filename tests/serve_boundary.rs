//! Process-boundary shutdown evidence (F1/TS-05): the production serving
//! path (`server::serve_over`) with the fake backend and in-memory byte
//! transports — identical serving code to the stdio binary, only the
//! transports injected. Covers active-EOF acknowledged shutdown (clean exit),
//! active-EOF uncertain shutdown (bounded grace, quarantine, error result),
//! and clean idle EOF.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncWriteExt, BufReader};
use winhost_mcp::backend::fake::FakeTransport;
use winhost_mcp::config::Config;

fn config_allowing_unlisted() -> Config {
    let mut config = Config::from_file_body("test.toml", "").unwrap();
    config.allow_unlisted_targets = true;
    config
}

/// A client half of an in-memory MCP session plus the serve task.
struct Boundary<W, R> {
    client_write: Option<W>,
    reader: Option<BufReader<R>>,
    serve: tokio::task::JoinHandle<Result<(), rmcp::ErrorData>>,
}

type ClientWriteHalf = tokio::io::WriteHalf<tokio::io::DuplexStream>;
type ClientReadHalf = tokio::io::ReadHalf<tokio::io::DuplexStream>;

async fn start_serving(fake: Arc<FakeTransport>) -> Boundary<ClientWriteHalf, ClientReadHalf> {
    start_serving_with_config(config_allowing_unlisted(), fake).await
}

async fn start_serving_with_config(
    config: Config,
    fake: Arc<FakeTransport>,
) -> Boundary<ClientWriteHalf, ClientReadHalf> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server);
    let (client_read, client_write) = tokio::io::split(client);
    let byte_transport =
        rmcp::transport::async_rw::AsyncRwTransport::new_server(server_read, server_write);
    let serve = tokio::spawn(winhost_mcp::server::serve_over(
        config,
        fake,
        byte_transport,
    ));
    Boundary {
        client_write: Some(client_write),
        reader: Some(BufReader::new(client_read)),
        serve,
    }
}

impl Boundary<ClientWriteHalf, ClientReadHalf> {
    async fn send(&mut self, frame: serde_json::Value) {
        self.client_write
            .as_mut()
            .expect("client write open")
            .write_all(format!("{frame}\n").as_bytes())
            .await
            .expect("write frame");
        self.client_write
            .as_mut()
            .expect("client write open")
            .flush()
            .await
            .expect("flush");
    }

    async fn read_frame(&mut self, want_id: i64) -> serde_json::Value {
        use tokio::io::AsyncBufReadExt;
        let reader = self.reader.as_mut().expect("reader open");
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .expect("frame within 10s")
            .expect("read line");
        let frame: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(frame["id"], json!(want_id), "frame: {line:?}");
        frame
    }

    async fn initialize(&mut self) {
        self.send(json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "boundary", "version": "0"}}
        }))
        .await;
        let init = self.read_frame(0).await;
        assert_eq!(init["result"]["serverInfo"]["name"], "winhost-mcp");
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
    }

    /// Close the client write half: EOF at the server. Also drops the reader
    /// so the duplex fully winds down.
    async fn eof(&mut self) {
        if let Some(mut writer) = self.client_write.take() {
            writer.shutdown().await.expect("shutdown write");
        }
        self.reader.take();
    }

    async fn serve_result(self) -> Result<(), rmcp::ErrorData> {
        self.serve.await.expect("serve task joins")
    }
}

#[tokio::test]
async fn boundary_eof_with_active_operation_receives_stop_and_exits_clean_when_acknowledged() {
    let fake = Arc::new(FakeTransport::new());
    // The fake blocks until a stop is requested, then acknowledges with
    // Cancelled — exactly the EOF-shutdown flow.
    fake.set_outcome_gated_until_stop_cancel();
    let mut boundary = start_serving(fake.clone()).await;
    boundary.initialize().await;

    // Start one active operation against a dynamic target (unlisted enabled).
    boundary
        .send(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_system_info",
                       "arguments": {"target": "gated.example.com"}}
        }))
        .await;
    // The fake signals dispatch; the response never arrives before EOF.
    fake.wait_started().await;

    // EOF with active work: the server must request a stop, the fake must
    // observe and acknowledge it, and cleanup must be verified locally.
    let started = std::time::Instant::now();
    boundary.eof().await;
    let result = tokio::time::timeout(Duration::from_secs(15), boundary.serve_result())
        .await
        .expect("serve completes within the aggregate grace and margin");
    let elapsed = started.elapsed();

    assert!(
        result.is_ok(),
        "acknowledged active shutdown must be verified cleanup: {result:?}"
    );
    assert_eq!(fake.stop_requests().len(), 1, "stop reached the active op");
    assert!(
        elapsed >= Duration::from_millis(1) && elapsed < Duration::from_secs(10),
        "shutdown completed within the aggregate grace, took {elapsed:?}"
    );
}

#[tokio::test]
async fn boundary_eof_with_unacknowledged_active_shutdown_is_uncertain_and_errors() {
    let fake = Arc::new(FakeTransport::new());
    // The fake blocks until released; nobody releases it, so the stop is
    // never acknowledged: the runner must quarantine and report uncertainty.
    fake.set_outcome_gated(vec![]);
    let mut boundary = start_serving(fake.clone()).await;
    boundary.initialize().await;

    boundary
        .send(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_system_info",
                       "arguments": {"target": "gated.example.com"}}
        }))
        .await;
    fake.wait_started().await;

    boundary.eof().await;
    let started = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(15), boundary.serve_result())
        .await
        .expect("serve completes within the aggregate grace and margin");
    let elapsed = started.elapsed();

    assert!(
        result.is_err(),
        "unacknowledged active shutdown must surface as a runtime error: {result:?}"
    );
    let message = result.unwrap_err().to_string();
    assert!(
        message.contains("could not verify cleanup"),
        "error names the cleanup uncertainty: {message}"
    );
    assert_eq!(fake.stop_requests().len(), 1, "stop was requested");
    // The uncertain target was quarantined — once by the runner's uncertain
    // outcome and possibly again by shutdown's close-all. Discard is
    // idempotent; the property is that it happened at least once.
    assert!(
        fake.closed_targets()
            .iter()
            .any(|key| key.contains("gated.example.com")),
        "the uncertain target was quarantined: {:?}",
        fake.closed_targets()
    );
    // The whole drain is bounded: the runner's own stop drain plus the
    // shutdown wait each take at most CANCELLATION_GRACE, so the observed
    // bound is 2x grace plus margin.
    assert!(
        elapsed < Duration::from_secs(2 * 5 + 2),
        "uncertain shutdown is bounded by 2x grace, took {elapsed:?}"
    );
}

#[tokio::test]
async fn boundary_idle_eof_is_verified_clean_exit() {
    let fake = Arc::new(FakeTransport::new());
    let mut boundary = start_serving(fake).await;
    boundary.initialize().await;
    boundary
        .send(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    let response = boundary.read_frame(1).await;
    assert!(response["result"]["tools"].is_array());

    boundary.eof().await;
    let result = tokio::time::timeout(Duration::from_secs(10), boundary.serve_result())
        .await
        .expect("serve completes promptly");
    assert!(result.is_ok(), "idle EOF is verified clean: {result:?}");
}

#[tokio::test]
async fn boundary_validation_rejection_dispatches_zero_operations() {
    let fake = Arc::new(FakeTransport::new());
    // Default config: unlisted targets disabled, so any unknown target is
    // rejected at validation time.
    let config = Config::from_file_body("test.toml", "").unwrap();
    let mut boundary = start_serving_with_config(config, fake.clone()).await;
    boundary.initialize().await;

    boundary
        .send(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "get_system_info",
                       "arguments": {"target": "ghost.example.com"}}
        }))
        .await;
    let response = boundary.read_frame(1).await;
    // Validation rejection for an available tool: isError tool result with
    // the standard envelope, not a JSON-RPC protocol error.
    assert_eq!(response["result"]["isError"], json!(true), "{response}");
    let envelope = &response["result"]["structuredContent"];
    assert_eq!(
        envelope["error"]["code"],
        json!("invalid_input"),
        "{response}"
    );
    assert_eq!(
        envelope["execution_state"],
        json!("not_started"),
        "{response}"
    );
    assert_eq!(
        fake.operation_count(),
        0,
        "a rejected call must not reach the transport"
    );

    boundary.eof().await;
    let result = tokio::time::timeout(Duration::from_secs(10), boundary.serve_result())
        .await
        .expect("serve completes promptly");
    assert!(
        result.is_ok(),
        "idle EOF after rejection is clean: {result:?}"
    );
}
