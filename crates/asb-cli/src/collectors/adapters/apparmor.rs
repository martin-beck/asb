//! AppArmor collector's public adapter ownership.
#[path = "apparmor/mod.rs"]
mod implementation;

pub(crate) use implementation::ADAPTER;
pub(crate) use implementation::verify_report_details;
