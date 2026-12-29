//! winhost-mcp: a Windows host diagnostics MCP server with explicitly enabled
//! PowerShell execution over PSRP.
//!
//! The crate is a single package: pure configuration, validation, envelope,
//! and lifecycle logic (functional core) plus the PSRP transport adapter, MCP
//! server, and stdio executable (imperative shell). Windows targets use
//! strict Kerberos with no authentication fallback and no local execution
//! backend.

pub mod backend;
pub mod config;
pub mod error;
pub mod limits;
pub mod logging;
pub mod response;
pub mod server;
pub mod tools;
