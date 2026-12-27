//! Complete bounded CO-RE Landlock collector.
//!
//! The complete collector and the legacy diagnostic share their substantial
//! protocol implementation, while retaining separate adapter ownership files
//! for the public collector IDs.
#[path = "landlock_filesystem_diagnostic/mod.rs"]
pub(crate) mod implementation;

pub(crate) use implementation::{
    ADAPTER as DIAGNOSTIC_ADAPTER, CORE_ADAPTER, failed_capture_diagnostic,
    verify_report_details_and_qualification,
};
