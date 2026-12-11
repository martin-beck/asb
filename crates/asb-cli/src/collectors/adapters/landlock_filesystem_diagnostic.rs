//! Explicitly incomplete filesystem-only Landlock diagnostic collector.
//!
//! The implementation is owned by the complete `landlock` adapter because
//! both collector IDs share one protocol and session implementation. This
//! module retains the legacy diagnostic ID's explicit ownership boundary.
pub(crate) use super::landlock::DIAGNOSTIC_ADAPTER as ADAPTER;
