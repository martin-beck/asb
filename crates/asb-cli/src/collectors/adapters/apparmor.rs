//! AppArmor collector's public adapter ownership.
#[path = "apparmor/mod.rs"]
mod implementation;

pub(crate) use implementation::ADAPTER;
pub(crate) use implementation::reviewed_release;
pub(crate) use implementation::verify_report_details_with_lifecycle;
pub(crate) use implementation::{
    DETAIL_MAX_BYTES, DETAIL_MAX_PAGE_BYTES, DETAIL_MAX_PAGES, DETAIL_PAGE_EVENTS,
};
#[cfg(test)]
pub(crate) use implementation::{boundary_fixture_ready, validate_boundary_fixture};
#[cfg(test)]
pub(crate) use implementation::{publish_test_details, verify_report_details};
pub(crate) use implementation::{
    supervisor_finalization_ready, supervisor_hook_totals, supervisor_marker_observations,
    supervisor_mixed_stream,
};
