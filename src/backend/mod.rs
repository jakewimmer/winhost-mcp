//! Backend layer: the external PSRP transport boundary, admission control,
//! and the shared operation runtime.

pub mod adapter;
pub mod admission;
#[cfg(feature = "test-fake")]
pub mod fake;
pub mod psrp;
pub mod runtime;
