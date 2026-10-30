//! Certificate chains on disk (docs/zt/contracts.md §4).

use std::path::PathBuf;

use hbb_common::{anyhow::anyhow, config::Config, ResultType};

pub const DEVICE_CHAIN: &str = "device.crt";
pub const OPERATOR_CHAIN: &str = "operator.crt";

pub fn path(name: &str) -> PathBuf {
    Config::path("zt").join(name)
}

/// The chain in `name`, leaf first, or `None` if the file doesn't exist.
pub fn read_chain(name: &str) -> ResultType<Option<Vec<Vec<u8>>>> {
    let pem = match std::fs::read(path(name)) {
        Ok(pem) => pem,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    zt::cert::chain_from_pem(&pem)
        .map(Some)
        .map_err(|e| anyhow!("{name}: {e}"))
}
