//! Certificate chains on disk (docs/zt/contracts.md §4).

use std::path::PathBuf;

use hbb_common::{anyhow::anyhow, bail, config::Config, ResultType};

use crate::ipc::Data;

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

/// The Device chain, leaf first, or `None` if this Device is not enrolled. Read from disk where
/// the Device key is held, otherwise asked of the process that holds it. Blocking.
pub fn device_chain() -> ResultType<Option<Vec<Vec<u8>>>> {
    if crate::platform::zt_keys::holds_device_key() {
        return read_chain(DEVICE_CHAIN);
    }
    match super::keys::request(Data::ZtDeviceChain(None))? {
        Data::ZtDeviceChain(Some(chain)) if chain.is_empty() => Ok(None),
        Data::ZtDeviceChain(Some(chain)) => Ok(Some(chain)),
        _ => bail!("unexpected reply to the Device chain request"),
    }
}
