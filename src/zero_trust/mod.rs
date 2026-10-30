//! Zero Trust access (docs/adr/0001-0011). Interfaces between the parts are frozen in
//! `docs/zt/contracts.md`; verification and policy logic live in the `zt` crate.

pub mod anchors;
pub mod keys;
