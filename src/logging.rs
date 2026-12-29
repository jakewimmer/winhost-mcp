// pattern: Imperative Shell
//! Stderr tracing setup that emits only payload-free application diagnostics.
//!
//! Dependency library events are never enabled: dependency trace events can
//! format full request and result payloads, protocol frames, and raw library
//! error text. `RUST_LOG` controls only this application's own events as a
//! bare level; per-target directives are intentionally not honored. Only
//! application modules may emit structured payload fields, and those fields
//! are restricted to operation name, safe alias/request identifier, duration,
//! and status.

use tracing::Level;
use tracing_subscriber::EnvFilter;

/// Build a filter for this application's events, using `info` when the
/// supplied value is absent, empty, or not exactly a tracing level.
pub fn build_stderr_filter(rust_log: Option<&str>) -> EnvFilter {
    let Some(value) = rust_log.map(str::trim) else {
        return EnvFilter::new("winhost_mcp=info");
    };
    if value.eq_ignore_ascii_case("off") {
        return EnvFilter::new("off");
    }
    let level = value.parse::<Level>().unwrap_or(Level::INFO);
    let level = level.to_string().to_ascii_lowercase();
    EnvFilter::new(format!("winhost_mcp={level}"))
}

/// Install the stderr tracing subscriber for the process.
pub fn init_tracing() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(build_stderr_filter(
            std::env::var("RUST_LOG").ok().as_deref(),
        ))
        .init();
}

/// Emit the canonical application-owned operation event. Only these fields may
/// appear: `tool`, `target`, `request_id`, `duration_ms`, `status`. Callers
/// must never pass script bodies, remote text, or raw error chains into any
/// field value.
#[macro_export]
macro_rules! log_operation {
    ($tool:expr, $target:expr, $request_id:expr, $duration_ms:expr, $status:expr) => {
        tracing::info!(
            target: "winhost_mcp::op",
            tool = $tool,
            target = %$target,
            request_id = %$request_id,
            duration_ms = $duration_ms,
            status = $status,
            "operation"
        );
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Write};
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct TestWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for TestWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TestWriter {
        type Writer = Self;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn captured_event(filter: EnvFilter) -> String {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(TestWriter(bytes.clone()))
            .with_env_filter(filter)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "some_dependency", "HOSTILE-FOREIGN-MARKER");
        });
        String::from_utf8(bytes.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn bare_levels_configure_application_events() {
        assert_eq!(
            build_stderr_filter(Some("debug")).to_string(),
            "winhost_mcp=debug"
        );
        assert_eq!(build_stderr_filter(None).to_string(), "winhost_mcp=info");
        assert_eq!(
            build_stderr_filter(Some("off")).to_string(),
            EnvFilter::new("off").to_string()
        );
    }

    #[test]
    fn non_level_values_fall_back_to_info() {
        assert_eq!(
            build_stderr_filter(Some("winrm=trace")).to_string(),
            "winhost_mcp=info"
        );
    }

    #[test]
    fn no_directive_ever_enables_dependency_events() {
        // Every produced filter names winhost_mcp or is fully off; dependency
        // crates never get directives, so their events are suppressed.
        for input in [None, Some("trace"), Some("winrm=trace,psrp=trace")] {
            let filter = build_stderr_filter(input);
            let rendered = filter.to_string();
            assert!(
                rendered.starts_with("winhost_mcp=") || rendered == "off",
                "filter {rendered} must scope to winhost_mcp or off"
            );
        }
    }

    #[test]
    fn positive_control_unrestricted_filter_admits_foreign_events() {
        let unrestricted_output = captured_event(EnvFilter::new("trace"));
        assert!(unrestricted_output.contains("HOSTILE-FOREIGN-MARKER"));

        let restricted_output = captured_event(build_stderr_filter(Some("trace")));
        assert!(!restricted_output.contains("HOSTILE-FOREIGN-MARKER"));

        // Keep the string-level policy check as a secondary guard.
        let restrictive = build_stderr_filter(Some("trace")).to_string();
        assert_eq!(restrictive, "winhost_mcp=trace");
        assert!(
            !restrictive.split(',').any(|directive| directive == "trace"),
            "no global directive in the produced filter: {restrictive}"
        );
    }
}
