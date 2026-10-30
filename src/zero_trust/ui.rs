//! The settings page and the CM, reached through `flutter_ffi`. Each call runs on a bridge
//! worker thread, so it brings its own runtime for the async parts.

use hbb_common::{bail, tokio, ResultType};
use serde_json::{json, Value};
use zt::cert::{verify_chain, Kind};

use super::{
    device::{self, DeviceStage, DeviceStatus},
    enroll,
    material::{self, OPERATOR_CHAIN},
};

fn block_on<T>(f: impl std::future::Future<Output = ResultType<T>>) -> ResultType<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(f)
}

fn device_json(status: &DeviceStatus) -> Value {
    let (stage, approval_code, not_after) = match &status.stage {
        DeviceStage::NotEnrolled => ("not_enrolled", None, None),
        DeviceStage::Pending { approval_code } => ("pending", Some(approval_code), None),
        DeviceStage::Enrolled { not_after } => ("enrolled", None, Some(*not_after)),
    };
    json!({
        "stage": stage,
        "approval_code": approval_code,
        "not_after": not_after,
        "running": status.running,
        "error": status.error,
    })
}

fn operator_json() -> ResultType<Value> {
    let Some(chain) = material::read_chain(OPERATOR_CHAIN)? else {
        return Ok(Value::Null);
    };
    let certified = match verify_chain(
        &chain,
        Kind::Operator,
        &super::anchors::cert_anchors(),
        super::now_unix(),
    ) {
        Ok(certified) => certified,
        Err(_) => return Ok(Value::Null),
    };
    let not_after = match chain.first() {
        Some(leaf) => enroll::validity(leaf)?.1,
        None => return Ok(Value::Null),
    };
    Ok(json!({
        "user": certified.user,
        "groups": certified.groups,
        "not_after": not_after,
        "valid": certified.dates_ok,
    }))
}

fn reply(result: ResultType<Value>) -> String {
    result
        .unwrap_or_else(|e| json!({ "error": format!("{e:#}") }))
        .to_string()
}

/// `{lab, device: {stage, approval_code, not_after, running, error}, operator: null | {user,
/// groups, not_after, valid}}`, or `{error}` when the Device status can't be read.
pub fn status() -> String {
    reply((|| {
        let device = block_on(device::status())?;
        Ok(json!({
            "lab": cfg!(feature = "zt-lab"),
            "device": device_json(&device),
            "operator": operator_json()?,
        }))
    })())
}

/// The new Device status, or `{error}`.
pub fn enroll_device() -> String {
    reply(block_on(device::start()).map(|s| device_json(&s)))
}

pub fn cancel_device_enrollment() -> String {
    reply(block_on(device::cancel()).map(|s| device_json(&s)))
}

/// Opens the browser for the OIDC sign-in and asks for user presence on the new key. Empty on
/// success, otherwise the reason.
pub fn enroll_operator() -> String {
    match block_on(enroll::enroll_operator()) {
        Ok(_) => String::new(),
        Err(e) => {
            hbb_common::log::warn!("zt: Operator enrollment failed: {e:#}");
            format!("{e:#}")
        }
    }
}

fn cm_accept_inner(conn_id: i32) -> ResultType<()> {
    let Some((peer_id, identity)) = crate::ui_cm_interface::zt_identity(conn_id) else {
        bail!("the session has ended");
    };
    if identity.is_some_and(|i| i.confirm_presence) {
        super::cm::confirm_presence(&peer_id)?;
    }
    crate::ui_cm_interface::authorize(conn_id);
    Ok(())
}

/// The CM's accept: the local confirmation `certificate` mode needs, then the usual authorize.
/// Empty on success, otherwise the reason, and the session stays waiting.
pub fn cm_accept(conn_id: i32) -> String {
    match cm_accept_inner(conn_id) {
        Ok(()) => String::new(),
        Err(e) => {
            hbb_common::log::info!("zt: #{conn_id} not accepted: {e:#}");
            format!("{e:#}")
        }
    }
}
