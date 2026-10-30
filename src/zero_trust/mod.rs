//! Zero Trust access (docs/adr/0001-0011). Interfaces between the parts are frozen in
//! `docs/zt/contracts.md`; verification and policy logic live in the `zt` crate.

pub mod anchors;
pub mod cm;
pub mod client;
pub mod device;
pub mod enroll;
pub mod keys;
pub mod kx;
pub mod material;
pub mod policy_store;
pub mod sync;
pub mod tls;
pub mod ui;

pub const MSG_UNENCRYPTED: &str = "Zero trust requires an encrypted connection";
pub const MSG_NOT_ENROLLED: &str = "This device is not enrolled for zero trust";
pub const MSG_NO_OPERATOR: &str = "Sign in with your operator account first";
pub const MSG_PEER_REJECTED: &str = "The remote device's certificate was rejected";

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

pub fn chain_bytes(chain: &[hbb_common::bytes::Bytes]) -> Vec<Vec<u8>> {
    chain.iter().map(|c| c.to_vec()).collect()
}
