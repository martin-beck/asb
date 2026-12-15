//! AppArmor collector's public adapter ownership.
#[path = "apparmor/mod.rs"]
mod implementation;

pub(crate) use implementation::ADAPTER;
