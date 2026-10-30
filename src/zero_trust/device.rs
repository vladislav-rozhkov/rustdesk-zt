//! Device enrollment as a service of the process that holds the Device key. Other processes
//! (the GUI) start it, poll it and cancel it over IPC. No request names a path or carries key
//! material: the files are written by `enroll::enroll_device` in the privileged process only.

use std::sync::Mutex;

use hbb_common::{
    allow_err, anyhow::anyhow, bail, lazy_static::lazy_static, log, tokio,
    tokio_util::sync::CancellationToken, ResultType,
};
use serde_derive::{Deserialize, Serialize};

use super::{enroll, keys};
use crate::{ipc::Data, platform::zt_keys};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceStage {
    NotEnrolled,
    /// Waiting for Helpdesk to compare `approval_code` and approve.
    Pending { approval_code: String },
    /// `not_after` is unix seconds and may already be in the past. The chain is not repeated
    /// here; `material::device_chain` has it.
    Enrolled { not_after: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceStatus {
    pub stage: DeviceStage,
    /// An enrollment task is waiting for approval or talking to the CA.
    pub running: bool,
    /// Why the last enrollment ended without a certificate. Cleared when a new one starts.
    pub error: Option<String>,
}

#[derive(Default)]
struct Task {
    cancel: Option<CancellationToken>,
    last_error: Option<String>,
}

lazy_static! {
    static ref TASK: Mutex<Task> = Default::default();
}

fn task() -> std::sync::MutexGuard<'static, Task> {
    TASK.lock().unwrap_or_else(|e| e.into_inner())
}

struct Finish;

impl Drop for Finish {
    fn drop(&mut self) {
        task().cancel = None;
    }
}

fn require_device_key_holder() -> ResultType<()> {
    if !zt_keys::holds_device_key() {
        bail!("this process does not hold the Device key");
    }
    Ok(())
}

async fn status_local() -> ResultType<DeviceStatus> {
    let state = tokio::task::spawn_blocking(enroll::device_status).await?;
    let stage = match state {
        enroll::DeviceState::NotEnrolled => DeviceStage::NotEnrolled,
        enroll::DeviceState::Pending { approval_code } => DeviceStage::Pending { approval_code },
        enroll::DeviceState::Enrolled { not_after, .. } => DeviceStage::Enrolled { not_after },
    };
    let task = task();
    Ok(DeviceStatus {
        stage,
        running: task.cancel.is_some(),
        error: task.last_error.clone(),
    })
}

/// Starts an enrollment unless one is already running, then reports the status.
async fn start_local() -> ResultType<DeviceStatus> {
    require_device_key_holder()?;
    let cancel = {
        let mut task = task();
        if task.cancel.is_some() {
            None
        } else {
            let cancel = CancellationToken::new();
            task.cancel = Some(cancel.clone());
            task.last_error = None;
            Some(cancel)
        }
    };
    if let Some(cancel) = cancel {
        // Its own thread and runtime: in a GUI that holds the key, the caller's runtime belongs
        // to a bridge call and ends with it, and the approval wait lasts much longer.
        std::thread::spawn(move || {
            let _finish = Finish;
            let result = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(Into::into)
                .and_then(|rt| rt.block_on(enroll::enroll_device(cancel)));
            match result {
                Ok(_) => log::info!("Device enrollment finished"),
                Err(e) => {
                    log::warn!("Device enrollment failed: {e:#}");
                    task().last_error = Some(format!("{e:#}"));
                }
            }
        });
    }
    status_local().await
}

async fn cancel_local() -> ResultType<DeviceStatus> {
    require_device_key_holder()?;
    if let Some(cancel) = &task().cancel {
        cancel.cancel();
    }
    status_local().await
}

async fn chain_local() -> ResultType<Vec<Vec<u8>>> {
    require_device_key_holder()?;
    let chain = tokio::task::spawn_blocking(|| {
        super::material::read_chain(super::material::DEVICE_CHAIN)
    })
    .await??;
    Ok(chain.unwrap_or_default())
}

async fn remote(request: Data) -> ResultType<DeviceStatus> {
    match tokio::task::spawn_blocking(move || keys::request(request)).await?? {
        Data::ZtDeviceStatus(Some(status)) => Ok(status),
        _ => Err(anyhow!("unexpected reply from the privileged process")),
    }
}

/// Starts Device enrollment in the process that holds the Device key.
pub async fn start() -> ResultType<DeviceStatus> {
    if zt_keys::holds_device_key() {
        return start_local().await;
    }
    remote(Data::ZtEnrollDevice).await
}

pub async fn status() -> ResultType<DeviceStatus> {
    if zt_keys::holds_device_key() {
        return status_local().await;
    }
    remote(Data::ZtDeviceStatus(None)).await
}

pub async fn cancel() -> ResultType<DeviceStatus> {
    if zt_keys::holds_device_key() {
        return cancel_local().await;
    }
    remote(Data::ZtEnrollCancel).await
}

/// Server side. A refused or failed request is answered with the request's own `None` form.
pub async fn handle_ipc(stream: &mut crate::ipc::Connection, data: Data) {
    let reply = match data {
        Data::ZtDeviceChain(None) => match chain_local().await {
            Ok(chain) => Data::ZtDeviceChain(Some(chain)),
            Err(e) => {
                log::warn!("zt: can't read the Device chain: {e:#}");
                Data::ZtDeviceChain(None)
            }
        },
        Data::ZtEnrollDevice | Data::ZtDeviceStatus(None) | Data::ZtEnrollCancel => {
            let status = match data {
                Data::ZtEnrollDevice => start_local().await,
                Data::ZtEnrollCancel => cancel_local().await,
                _ => status_local().await,
            };
            match status {
                Ok(status) => Data::ZtDeviceStatus(Some(status)),
                Err(e) => {
                    log::warn!("zt: Device enrollment request failed: {e:#}");
                    Data::ZtDeviceStatus(None)
                }
            }
        }
        _ => return,
    };
    allow_err!(stream.send(&reply).await);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(data: &Data) -> Data {
        serde_json::from_str(&serde_json::to_string(data).unwrap()).unwrap()
    }

    #[test]
    fn requests_and_replies_survive_json() {
        assert!(matches!(round_trip(&Data::ZtEnrollDevice), Data::ZtEnrollDevice));
        assert!(matches!(round_trip(&Data::ZtEnrollCancel), Data::ZtEnrollCancel));
        assert!(matches!(
            round_trip(&Data::ZtDeviceStatus(None)),
            Data::ZtDeviceStatus(None)
        ));
        assert!(matches!(
            round_trip(&Data::ZtDeviceChain(None)),
            Data::ZtDeviceChain(None)
        ));
        let status = DeviceStatus {
            stage: DeviceStage::Pending {
                approval_code: "1234-5678".to_owned(),
            },
            running: true,
            error: Some("x".to_owned()),
        };
        match round_trip(&Data::ZtDeviceStatus(Some(status.clone()))) {
            Data::ZtDeviceStatus(Some(back)) => assert_eq!(back, status),
            other => panic!("{other:?}"),
        }
        match round_trip(&Data::ZtDeviceChain(Some(vec![vec![1, 2], vec![3]]))) {
            Data::ZtDeviceChain(Some(chain)) => assert_eq!(chain, vec![vec![1, 2], vec![3]]),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn enrolled_status_carries_no_chain() {
        let json = serde_json::to_string(&DeviceStage::Enrolled { not_after: 7 }).unwrap();
        assert_eq!(json, r#"{"Enrolled":{"not_after":7}}"#);
    }
}
