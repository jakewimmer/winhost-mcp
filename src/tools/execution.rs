//! The explicitly gated execute_powershell tool.
//!
//! Absent from tool listing by default and denied at dispatch unless the
//! server was started with the allow-execution opt-in. Each call runs in a
//! fresh, discarded runspace: no persistent variables, functions, or location
//! across calls, and no reuse by or from diagnostics. This isolates calls
//! from each other's state; it is not a sandbox against host-level changes.

use crate::backend::adapter::ParamValue;
use crate::error::Error;

/// Maximum accepted script size (fixed budget, also enforced here before
/// dispatch so oversized input never reaches the transport).
pub const MAX_SCRIPT_BYTES: usize = crate::limits::MAX_SCRIPT_BYTES;

/// Build parameters for one execution call.
pub fn build_params(script: &str) -> Result<Vec<(String, ParamValue)>, Error> {
    let trimmed = script.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidParameter {
            name: "script",
            reason: "must not be empty".into(),
        });
    }
    if script.len() > MAX_SCRIPT_BYTES {
        return Err(Error::InvalidParameter {
            name: "script",
            reason: format!("must not exceed {MAX_SCRIPT_BYTES} bytes"),
        });
    }
    Ok(vec![])
}

/// Validate an optional caller-requested timeout against the configured
/// execution deadline. Returns the effective deadline.
pub fn effective_deadline(
    requested: Option<std::time::Duration>,
    configured: std::time::Duration,
) -> Result<std::time::Duration, Error> {
    match requested {
        None => Ok(configured),
        Some(requested) => {
            if requested.is_zero() {
                return Err(Error::InvalidParameter {
                    name: "timeout_secs",
                    reason: "must be at least 1 second".into(),
                });
            }
            if requested > configured {
                return Err(Error::InvalidParameter {
                    name: "timeout_secs",
                    reason: format!(
                        "must not exceed the configured execution deadline of {}s",
                        configured.as_secs()
                    ),
                });
            }
            Ok(requested)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rejects_empty_and_oversized_scripts() {
        assert!(build_params("").is_err());
        assert!(build_params("   ").is_err());
        let oversized = "x".repeat(MAX_SCRIPT_BYTES + 1);
        assert!(build_params(&oversized).is_err());
        assert!(build_params("Get-Date").is_ok());
    }

    #[test]
    fn timeout_bounded_by_configured_deadline() {
        let configured = Duration::from_secs(60);
        assert!(effective_deadline(Some(Duration::from_secs(61)), configured).is_err());
        assert!(effective_deadline(Some(Duration::ZERO), configured).is_err());
        assert_eq!(
            effective_deadline(Some(Duration::from_secs(10)), configured).unwrap(),
            Duration::from_secs(10)
        );
        assert_eq!(effective_deadline(None, configured).unwrap(), configured);
    }
}
