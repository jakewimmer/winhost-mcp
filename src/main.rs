// pattern: Imperative Shell
//! Stdio executable entry point: parse CLI arguments, load and validate
//! configuration, initialize stderr logging, and serve the MCP server over
//! stdio until EOF.

use clap::Parser;
use winhost_mcp::config::{self, Config};

/// Windows host diagnostics MCP server over strict-Kerberos PSRP, with
/// arbitrary PowerShell execution enabled only by explicit opt-in.
#[derive(Parser)]
#[command(name = "winhost-mcp", version, about)]
struct Cli {
    /// Path to the TOML configuration file. Overrides WINHOST_MCP_CONFIG.
    #[arg(long, value_name = "PATH")]
    config: Option<String>,

    /// Enable the execute_powershell tool (default false). Overrides
    /// WINHOST_MCP_ALLOW_EXECUTION, including an explicit --allow-execution
    /// false overriding an environment true.
    #[arg(long, value_name = "BOOL", num_args = 0..=1, default_missing_value = "true")]
    allow_execution: Option<bool>,

    /// Enable dynamically supplied FQDN targets beyond the configured
    /// inventory (default false). Overrides WINHOST_MCP_ALLOW_UNLISTED_TARGETS.
    #[arg(long, value_name = "BOOL", num_args = 0..=1, default_missing_value = "true")]
    allow_unlisted_targets: Option<bool>,
}

fn load_config(cli: &Cli) -> Result<Config, winhost_mcp::error::Error> {
    let config_path = cli
        .config
        .clone()
        .or_else(|| std::env::var(config::ENV_CONFIG).ok());
    let mut cfg = match config_path {
        Some(path) => Config::from_file(&path)?,
        None => Config::from_file_body("inline", "")?,
    };
    let env_execution = std::env::var(config::ENV_ALLOW_EXECUTION).ok();
    let env_unlisted = std::env::var(config::ENV_ALLOW_UNLISTED_TARGETS).ok();
    cfg.allow_execution = config::prefer_cli_bool(
        config::ENV_ALLOW_EXECUTION,
        cli.allow_execution,
        env_execution.as_deref(),
    )?;
    cfg.allow_unlisted_targets = config::prefer_cli_bool(
        config::ENV_ALLOW_UNLISTED_TARGETS,
        cli.allow_unlisted_targets,
        env_unlisted.as_deref(),
    )?;
    Ok(cfg)
}

fn main() {
    let cli = Cli::parse();
    let cfg = match load_config(&cli) {
        Ok(cfg) => cfg,
        Err(error) => {
            // The error message names the problem, never credential values.
            eprintln!("configuration error: {error}");
            std::process::exit(winhost_mcp::limits::EXIT_STARTUP);
        }
    };
    winhost_mcp::logging::init_tracing();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|error| {
            eprintln!("failed to start the async runtime: {error}");
            std::process::exit(winhost_mcp::limits::EXIT_RUNTIME);
        });

    let exit_code = runtime.block_on(async move {
        match winhost_mcp::server::serve(cfg).await {
            Ok(()) => winhost_mcp::limits::EXIT_OK,
            Err(error) => {
                eprintln!("MCP server error: {error}");
                winhost_mcp::limits::EXIT_RUNTIME
            }
        }
    });
    std::process::exit(exit_code);
}
