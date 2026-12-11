//! Explicitly incomplete filesystem-only Landlock diagnostic collector.
//!
//! The implementation is isolated because its generated probe, decoder, and
//! inventory are substantial. The public module name intentionally matches
//! the collector ID required by the adapter ownership layout contract.
#[path = "landlock_filesystem_diagnostic/mod.rs"]
mod implementation;

pub(crate) use implementation::{ADAPTER, CORE_ADAPTER};
