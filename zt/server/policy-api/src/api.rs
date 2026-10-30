//! The Policy API of `docs/zt/contracts.md` section 5 and the internal broker endpoint of section 6.

use std::{convert::Infallible, sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Path, Request, State},
    http::{header, request::Parts, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use tokio_stream::{wrappers::BroadcastStream, StreamExt};
use zt::{
    cert::{verify_chain, Certified, Kind},
    fingerprint_hex,
    policy::IdentitySnapshot,
    spki_fingerprint,
    transcript::verify_signature,
};

use crate::{
    app::App,
    db::{DbError, DecideOutcome, RegisterOutcome},
    util::{
        approval_code, b64_decode, b64_encode, clean_text, is_fingerprint_hex, now_unix,
        random_bytes, valid_rustdesk_id,
    },
};

pub type Shared = Arc<App>;

const NONCE_TTL_SECS: i64 = 300;
const MAX_BODY: usize = 64 * 1024;

pub struct ApiError(pub StatusCode, pub &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

impl From<DbError> for ApiError {
    fn from(e: DbError) -> Self {
        log::error!("database error: {e}");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal")
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// JSON body whose parse failure is `{"error":"bad_request"}`.
pub struct ApiJson<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, ApiError> {
        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|_| ApiError(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"))?;
        serde_json::from_slice(&bytes)
            .map(ApiJson)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "bad_request"))
    }
}

/// The Device certificate the TLS layer authenticated for this connection. Only the TLS layer
/// sets it; a request without one gets 401.
pub struct MtlsDevice(pub Certified);

impl<S: Send + Sync> FromRequestParts<S> for MtlsDevice {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, ApiError> {
        parts
            .extensions
            .get::<Certified>()
            .cloned()
            .map(MtlsDevice)
            .ok_or(ApiError(
                StatusCode::UNAUTHORIZED,
                "device_certificate_required",
            ))
    }
}

pub fn router(app: Shared) -> Router {
    Router::new()
        .route("/v1/devices", post(register))
        .route("/v1/devices/{fp}", get(device_state))
        .route("/v1/devices/{fp}/challenge", post(challenge))
        .route("/v1/devices/{fp}/token", post(token))
        .route("/v1/bundle", get(bundle))
        .route("/v1/events", get(events))
        .route("/v1/operator-certificate", post(operator_certificate))
        .merge(crate::ui::router())
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(app)
}

pub fn internal_router(app: Shared) -> Router {
    Router::new()
        .route("/v1/broker-policy", get(broker_policy))
        .with_state(app)
}

#[derive(Deserialize)]
struct RegisterReq {
    rustdesk_id: String,
    spki: String,
    hostname: String,
    role: String,
    signature: String,
}

fn registration_message(rustdesk_id: &str, spki: &[u8]) -> Vec<u8> {
    let mut m = b"rustdesk-zt-register-v1\0".to_vec();
    m.extend_from_slice(rustdesk_id.as_bytes());
    m.push(0);
    m.extend_from_slice(spki);
    m
}

fn token_message(fp_hex: &str, nonce: &[u8]) -> Vec<u8> {
    let mut m = b"rustdesk-zt-token-v1\0".to_vec();
    m.extend_from_slice(fp_hex.as_bytes());
    m.push(0);
    m.extend_from_slice(nonce);
    m
}

async fn register(
    State(app): State<Shared>,
    ApiJson(req): ApiJson<RegisterReq>,
) -> ApiResult<Response> {
    if !valid_rustdesk_id(&req.rustdesk_id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_rustdesk_id"));
    }
    if req.role != "full" && req.role != "client-only" {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_role"));
    }
    let spki = b64_decode(&req.spki)
        .filter(|s| !s.is_empty() && s.len() <= 1024)
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "bad_spki"))?;
    let signature =
        b64_decode(&req.signature).ok_or(ApiError(StatusCode::BAD_REQUEST, "bad_signature"))?;
    verify_signature(
        &spki,
        &registration_message(&req.rustdesk_id, &spki),
        &signature,
    )
    .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "bad_signature"))?;

    let fp = fingerprint_hex(&spki_fingerprint(&spki));
    let hostname = clean_text(&req.hostname, 128);
    match app.db.register_device(
        &fp,
        &req.rustdesk_id,
        &spki,
        &hostname,
        &req.role,
        now_unix(),
    )? {
        RegisterOutcome::Created | RegisterOutcome::Existing => Ok((
            StatusCode::CREATED,
            Json(json!({"fingerprint": fp, "approval_code": approval_code(&fp)})),
        )
            .into_response()),
        RegisterOutcome::IdMismatch => Err(ApiError(StatusCode::CONFLICT, "id_mismatch")),
        RegisterOutcome::TooManyPending => {
            Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too_many_pending"))
        }
    }
}

fn known_device(app: &App, fp: &str) -> ApiResult<crate::db::DeviceRow> {
    if !is_fingerprint_hex(fp) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_fingerprint"));
    }
    app.db
        .device(fp)?
        .ok_or(ApiError(StatusCode::NOT_FOUND, "unknown_device"))
}

async fn device_state(State(app): State<Shared>, Path(fp): Path<String>) -> ApiResult<Response> {
    let dev = known_device(&app, &fp)?;
    Ok(Json(json!({"state": dev.state})).into_response())
}

async fn challenge(State(app): State<Shared>, Path(fp): Path<String>) -> ApiResult<Response> {
    known_device(&app, &fp)?;
    let nonce = random_bytes(32);
    app.db.new_nonce(&fp, &nonce, now_unix(), NONCE_TTL_SECS)?;
    Ok(Json(json!({"nonce": b64_encode(&nonce)})).into_response())
}

#[derive(Deserialize)]
struct TokenReq {
    nonce: String,
    signature: String,
}

async fn token(
    State(app): State<Shared>,
    Path(fp): Path<String>,
    ApiJson(req): ApiJson<TokenReq>,
) -> ApiResult<Response> {
    let dev = known_device(&app, &fp)?;
    let now = now_unix();
    let nonce = b64_decode(&req.nonce).ok_or(ApiError(StatusCode::BAD_REQUEST, "bad_nonce"))?;
    let signature =
        b64_decode(&req.signature).ok_or(ApiError(StatusCode::BAD_REQUEST, "bad_signature"))?;
    // The nonce is spent by any attempt, whatever the outcome below.
    if !app.db.take_nonce(&fp, &nonce, now)? {
        return Err(ApiError(StatusCode::BAD_REQUEST, "bad_nonce"));
    }
    match dev.state.as_str() {
        "approved" => {}
        "rejected" => return Err(ApiError(StatusCode::FORBIDDEN, "rejected")),
        _ => return Err(ApiError(StatusCode::FORBIDDEN, "not_approved")),
    }
    if app.db.is_device_denied(&fp)? {
        return Err(ApiError(StatusCode::FORBIDDEN, "denylisted"));
    }
    verify_signature(&dev.spki, &token_message(&fp, &nonce), &signature)
        .map_err(|_| ApiError(StatusCode::UNAUTHORIZED, "bad_signature"))?;

    // Lab or release is the server's own setting, never the client's.
    let (signer, provisioner) = if app.cfg.lab {
        match &app.minter.devices_lab {
            Some(s) => (s, "devices-lab"),
            None => {
                return Err(ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "provisioner_unavailable",
                ))
            }
        }
    } else {
        (&app.minter.devices, "devices")
    };
    let urn = format!("{}{}", zt::cert::ID_URI_PREFIX, dev.rustdesk_id);
    let token = signer.mint(&app.cfg.ca_url, &urn, std::slice::from_ref(&urn));
    app.db.audit(
        &format!("device:{fp}"),
        "token_minted",
        json!({"fingerprint": fp, "rustdesk_id": dev.rustdesk_id, "provisioner": provisioner,
               "approved_by": dev.decided_by}),
        now,
    );
    Ok(
        Json(json!({"token": token, "ca_url": app.cfg.ca_url, "provisioner": provisioner}))
            .into_response(),
    )
}

/// The calling Device must still be approved and off the Denylist, and its certificate's
/// RustDesk ID must be the registered one.
fn authed_device(app: &App, cert: &Certified) -> ApiResult<crate::db::DeviceRow> {
    let fp = fingerprint_hex(&cert.fingerprint);
    let dev = app
        .db
        .device(&fp)?
        .ok_or(ApiError(StatusCode::FORBIDDEN, "unknown_device"))?;
    if dev.state != "approved" {
        return Err(ApiError(StatusCode::FORBIDDEN, "not_approved"));
    }
    if cert.rustdesk_id.as_deref() != Some(dev.rustdesk_id.as_str()) {
        return Err(ApiError(StatusCode::FORBIDDEN, "id_mismatch"));
    }
    if app.db.is_device_denied(&fp)? {
        return Err(ApiError(StatusCode::FORBIDDEN, "denylisted"));
    }
    Ok(dev)
}

fn json_body(s: String) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], s).into_response()
}

async fn bundle(State(app): State<Shared>, MtlsDevice(cert): MtlsDevice) -> ApiResult<Response> {
    let dev = authed_device(&app, &cert)?;
    match app.db.stored_bundle(&dev.rustdesk_id)? {
        Some(b) => Ok(json_body(b.signed)),
        None => Err(ApiError(StatusCode::NOT_FOUND, "no_bundle")),
    }
}

async fn events(State(app): State<Shared>, MtlsDevice(cert): MtlsDevice) -> ApiResult<Response> {
    let dev = authed_device(&app, &cert)?;
    let id = dev.rustdesk_id;
    let rx = app.events.subscribe();
    let current = app.db.stored_bundle(&id)?;
    let first = tokio_stream::iter(
        current
            .map(|b| Event::default().event("bundle").data(b.signed))
            .into_iter()
            .map(Ok::<_, Infallible>),
    );
    let live = BroadcastStream::new(rx).filter_map(move |ev| match ev {
        Ok(ev) if ev.assistee_id == id => Some(Ok(Event::default().event("bundle").data(ev.json))),
        _ => None,
    });
    Ok(Sse::new(first.chain(live))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(30))
                .text("ping"),
        )
        .into_response())
}

#[derive(Deserialize)]
struct OperatorReq {
    chain: Vec<String>,
}

async fn operator_certificate(
    State(app): State<Shared>,
    MtlsDevice(cert): MtlsDevice,
    ApiJson(req): ApiJson<OperatorReq>,
) -> ApiResult<StatusCode> {
    authed_device(&app, &cert)?;
    let chain: Vec<Vec<u8>> = req
        .chain
        .iter()
        .map(|c| b64_decode(c))
        .collect::<Option<_>>()
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "bad_chain"))?;
    let now = now_unix();
    let operator = verify_chain(&chain, Kind::Operator, &app.anchors(), now)
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.code()))?;
    if !operator.dates_ok {
        return Err(ApiError(StatusCode::BAD_REQUEST, "certificate_dates"));
    }
    let Some(user) = operator.user else {
        return Err(ApiError(StatusCode::BAD_REQUEST, "missing_identity"));
    };
    let mut groups = operator.groups;
    groups.sort();
    groups.dedup();
    let snapshot = IdentitySnapshot {
        device: fingerprint_hex(&cert.fingerprint),
        user: user.to_lowercase(),
        groups,
    };
    if app.db.upsert_snapshot(&snapshot, now)? {
        app.republish_logged();
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn broker_policy(State(app): State<Shared>, headers: HeaderMap) -> ApiResult<Response> {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if app.cfg.broker_token.is_empty()
        || !crate::util::ct_eq(presented.as_bytes(), app.cfg.broker_token.as_bytes())
    {
        return Err(ApiError(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    match app.db.stored_broker()? {
        Some(b) => Ok(json_body(b.signed)),
        None => Err(ApiError(StatusCode::NOT_FOUND, "no_broker_policy")),
    }
}

pub fn decide_error(o: DecideOutcome) -> Option<&'static str> {
    match o {
        DecideOutcome::Done => None,
        DecideOutcome::NotFound => Some("unknown device"),
        DecideOutcome::NotPending => Some("device is not pending"),
        DecideOutcome::IdInUse => Some("another approved device already uses this RustDesk ID"),
    }
}
