//! Production decoder-limit tests (AC.5 `production_decoder_limits`): hostile
//! and boundary PSRP wire input driven through the real
//! `RunspacePoolBuilder` → open-handshake → receive/decode path with the
//! server's configured `ReceiveLimits` — not through pre-decoded fake events.
//!
//! These exercise the library's enforced decode bounds (per-message size,
//! cumulative pipeline size, CLIXML nesting depth) exactly as production
//! configures them, using a fixture transport modeled on psrp-rs's own
//! end-to-end tests. No network I/O.

use psrp_rs::clixml::{PsObject, PsValue, to_clixml};
use psrp_rs::fragment::encode_message;
use psrp_rs::message::{Destination, MessageType, PsrpMessage};
use psrp_rs::pipeline::PipelineState;
use psrp_rs::runspace::pool::ReceiveLimits;
use psrp_rs::{Pipeline, PsrpTransport, RunspacePoolBuilder, RunspacePoolState};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

type PipelineResponder = Box<dyn FnOnce(Uuid, Uuid) -> Vec<Vec<u8>> + Send>;

/// A transport backed by two in-memory queues, mirroring psrp-rs's own
/// end-to-end fixture so the real pool state machine drives everything.
#[derive(Clone, Default)]
struct FixtureTransport {
    inbox: Arc<Mutex<VecDeque<Vec<u8>>>>,
    outbox: Arc<Mutex<Vec<Vec<u8>>>>,
    responders: Arc<Mutex<VecDeque<PipelineResponder>>>,
}

impl FixtureTransport {
    fn new() -> Self {
        Self::default()
    }

    fn push(&self, bytes: Vec<u8>) {
        self.inbox.lock().unwrap().push_back(bytes);
    }

    fn on_pipeline<F>(&self, respond: F)
    where
        F: FnOnce(Uuid, Uuid) -> Vec<Vec<u8>> + Send + 'static,
    {
        self.responders.lock().unwrap().push_back(Box::new(respond));
    }
}

#[async_trait::async_trait]
impl PsrpTransport for FixtureTransport {
    async fn send_fragment(&self, bytes: &[u8]) -> psrp_rs::Result<()> {
        self.outbox.lock().unwrap().push(bytes.to_vec());
        Ok(())
    }

    async fn execute_pipeline(
        &mut self,
        fragment_bytes: &[u8],
        _pipeline_id: Uuid,
    ) -> psrp_rs::Result<()> {
        let mut reassembler = psrp_rs::fragment::Reassembler::new();
        let payloads = reassembler.feed(fragment_bytes)?;
        let msg = PsrpMessage::decode(&payloads[0])?;
        if let Some(respond) = self.responders.lock().unwrap().pop_front() {
            let mut inbox = self.inbox.lock().unwrap();
            for chunk in respond(msg.rpid, msg.pid) {
                inbox.push_back(chunk);
            }
        }
        Ok(())
    }

    // Non-blocking, mirroring psrp-rs's own end-to-end fixture: the pool
    // treats an empty inbox as an empty long poll and re-polls.
    async fn recv_chunk(&mut self) -> psrp_rs::Result<Vec<u8>> {
        self.inbox
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| psrp_rs::PsrpError::Protocol("inbox empty".into()))
    }

    async fn signal_stop(&self) -> psrp_rs::Result<()> {
        Ok(())
    }

    async fn close_shell(&mut self) -> psrp_rs::Result<()> {
        Ok(())
    }
}

fn wire_msg_with(message_type: MessageType, body: String, rpid: Uuid, pid: Uuid) -> Vec<u8> {
    let msg = PsrpMessage {
        destination: Destination::Client,
        message_type,
        rpid,
        pid,
        data: body,
    };
    msg.encode()
}

fn opened_state_message() -> Vec<u8> {
    let body = to_clixml(&PsValue::Object(PsObject::new().with(
        "RunspaceState",
        PsValue::I32(RunspacePoolState::Opened as i32),
    )));
    wire_msg_with(
        MessageType::RunspacePoolState,
        body,
        Uuid::nil(),
        Uuid::nil(),
    )
}

fn pipeline_state_message_body(state: PipelineState) -> String {
    to_clixml(&PsValue::Object(
        PsObject::new().with("PipelineState", PsValue::I32(state as i32)),
    ))
}

fn pipeline_state_message(state: PipelineState, rpid: Uuid, pid: Uuid) -> Vec<u8> {
    wire_msg_with(
        MessageType::PipelineState,
        pipeline_state_message_body(state),
        rpid,
        pid,
    )
}

async fn open_pool(
    transport: FixtureTransport,
    limits: ReceiveLimits,
) -> psrp_rs::RunspacePool<FixtureTransport> {
    RunspacePoolBuilder::new()
        .receive_limits(limits)
        .open(transport.clone())
        .await
        .expect("pool opens against the fixture handshake")
}

#[tokio::test]
async fn decoder_rejects_reassembled_message_over_configured_limit() {
    // A 4 KiB per-message limit: a single PipelineOutput whose reassembled
    // message exceeds it must fail the pipeline, never buffer or decode it.
    let transport = FixtureTransport::new();
    transport.push(encode_message(1, &opened_state_message()));
    let limits = ReceiveLimits::default()
        .with_max_message_size(4 * 1024)
        .with_max_pipeline_size(64 * 1024);
    let mut pool = open_pool(transport.clone(), limits).await;
    assert_eq!(pool.state(), RunspacePoolState::Opened);

    transport.on_pipeline(move |rpid, pid| {
        // ~64 KiB of string value inside one PipelineOutput message.
        let big = "x".repeat(64 * 1024);
        vec![encode_message(
            10,
            &wire_msg_with(
                MessageType::PipelineOutput,
                format!("<S>{big}</S>"),
                rpid,
                pid,
            ),
        )]
    });

    let pipeline = Pipeline::new("whatever");
    let result = pipeline.run_all_streams(&mut pool).await;
    assert!(
        matches!(&result, Err(psrp_rs::PsrpError::Fragment(_))),
        "oversized reassembled message must fail as a fragment error, got: {result:?}"
    );
    let _ = pool.close().await;
}

#[tokio::test]
async fn decoder_rejects_cumulative_pipeline_over_configured_limit() {
    // Many small messages whose cumulative decoded size crosses the
    // configured pipeline budget must fail, never accumulate silently.
    let transport = FixtureTransport::new();
    transport.push(encode_message(1, &opened_state_message()));
    let limits = ReceiveLimits::default()
        .with_max_message_size(4 * 1024)
        .with_max_pipeline_size(16 * 1024);
    let mut pool = open_pool(transport.clone(), limits).await;

    transport.on_pipeline(move |rpid, pid| {
        let mut chunks = Vec::new();
        // 32 KiB of small messages: each under 4 KiB, cumulative over 16 KiB.
        for index in 0..64 {
            let value = "y".repeat(512);
            chunks.push(encode_message(
                10 + index as u64,
                &wire_msg_with(
                    MessageType::PipelineOutput,
                    format!("<S>{value}</S>"),
                    rpid,
                    pid,
                ),
            ));
        }
        chunks.push(encode_message(
            999,
            &pipeline_state_message(PipelineState::Completed, rpid, pid),
        ));
        chunks
    });

    let pipeline = Pipeline::new("whatever");
    let result = pipeline.run_all_streams(&mut pool).await;
    assert!(
        result.is_err(),
        "cumulative pipeline overflow must fail, got: {result:?}"
    );
    let _ = pool.close().await;
}

#[tokio::test]
async fn decoder_rejects_clixml_nesting_beyond_library_depth() {
    // A CLIXML payload nested deeper than the library's decode depth
    // (MAX_NESTING_DEPTH = 64) must fail as a Clixml error.
    let transport = FixtureTransport::new();
    transport.push(encode_message(1, &opened_state_message()));
    let limits = ReceiveLimits::default()
        .with_max_message_size(64 * 1024)
        .with_max_pipeline_size(256 * 1024);
    let mut pool = open_pool(transport.clone(), limits).await;

    transport.on_pipeline(move |rpid, pid| {
        // 100 nested <Objs> document layers: the decode-depth guard rejects
        // beyond the library's MAX_NESTING_DEPTH (64).
        let mut payload = String::from("<S>bottom</S>");
        for _ in 0..100 {
            payload = format!("<Objs>{payload}</Objs>");
        }
        vec![encode_message(
            10,
            &wire_msg_with(MessageType::PipelineOutput, payload, rpid, pid),
        )]
    });

    let pipeline = Pipeline::new("whatever");
    let result = pipeline.run_all_streams(&mut pool).await;
    assert!(
        matches!(&result, Err(psrp_rs::PsrpError::Clixml(_))),
        "deep nesting must fail as a Clixml error, got: {result:?}"
    );
    let _ = pool.close().await;
}

#[tokio::test]
async fn decoder_accepts_under_limit_message_and_ordinary_output() {
    // Boundary: a message under (not over) the configured limit decodes
    // normally, proving the limit rejects over-limit input rather than
    // everything.
    let transport = FixtureTransport::new();
    transport.push(encode_message(1, &opened_state_message()));
    let limits = ReceiveLimits::default()
        .with_max_message_size(64 * 1024)
        .with_max_pipeline_size(256 * 1024);
    let mut pool = open_pool(transport.clone(), limits).await;

    transport.on_pipeline(move |rpid, pid| {
        // ~30 KiB value: under the 64 KiB message budget.
        let value = "z".repeat(30 * 1024);
        vec![
            encode_message(
                10,
                &wire_msg_with(
                    MessageType::PipelineOutput,
                    format!("<S>{value}</S>"),
                    rpid,
                    pid,
                ),
            ),
            encode_message(
                11,
                &pipeline_state_message(PipelineState::Completed, rpid, pid),
            ),
        ]
    });

    let result = Pipeline::new("whatever")
        .run_all_streams(&mut pool)
        .await
        .expect("under-limit message decodes");
    assert_eq!(result.state, PipelineState::Completed);
    assert_eq!(result.output.len(), 1);
    let _ = pool.close().await;
}

#[tokio::test]
async fn decoder_handles_all_seven_streams_from_the_wire() {
    // One message per PSRP stream plus the terminal state, decoded through
    // the real path: the all-stream contract the adapter maps onto
    // StreamData.
    let transport = FixtureTransport::new();
    transport.push(encode_message(1, &opened_state_message()));
    let limits = ReceiveLimits::default()
        .with_max_message_size(64 * 1024)
        .with_max_pipeline_size(256 * 1024);
    let mut pool = open_pool(transport.clone(), limits).await;

    transport.on_pipeline(move |rpid, pid| {
        let stream = |message_type: MessageType, body: String, id: u64| {
            encode_message(id, &wire_msg_with(message_type, body, rpid, pid))
        };
        vec![
            stream(MessageType::PipelineOutput, "<S>out</S>".into(), 10),
            stream(MessageType::ErrorRecord, "<S>err</S>".into(), 11),
            stream(MessageType::WarningRecord, "<S>warn</S>".into(), 12),
            stream(MessageType::VerboseRecord, "<S>verbose</S>".into(), 13),
            stream(MessageType::DebugRecord, "<S>debug</S>".into(), 14),
            stream(MessageType::InformationRecord, "<S>info</S>".into(), 15),
            stream(MessageType::ProgressRecord, "<S>progress</S>".into(), 16),
            stream(
                MessageType::PipelineState,
                pipeline_state_message_body(PipelineState::Completed),
                17,
            ),
        ]
    });

    let result = Pipeline::new("whatever")
        .run_all_streams(&mut pool)
        .await
        .expect("all streams decode");
    assert_eq!(result.state, PipelineState::Completed);
    assert_eq!(result.output.len(), 1);
    assert_eq!(result.errors.len(), 1);
    assert_eq!(result.warnings.len(), 1);
    assert_eq!(result.verbose.len(), 1);
    assert_eq!(result.debug.len(), 1);
    assert_eq!(result.information.len(), 1);
    assert_eq!(result.progress.len(), 1);
    let _ = pool.close().await;
}
