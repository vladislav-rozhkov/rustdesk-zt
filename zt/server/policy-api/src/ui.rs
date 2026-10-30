//! Helpdesk UI: server-rendered HTML, no scripts. Every action needs a session whose user is in
//! `rustdesk-helpdesk`, and every POST carries the session's CSRF token.

use std::collections::BTreeSet;

use axum::{
    extract::{FromRequestParts, Path, Query, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, StatusCode},
    middleware::map_response,
    response::{AppendHeaders, Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Router,
};
use serde::Deserialize;
use serde_json::json;
use zt::policy::{Access, Subject, Target};

use crate::{
    api::{decide_error, Shared},
    app::{PendingLogin, Session},
    db::{AuditRow, DeviceRow},
    oidc::{finish_login, is_helpdesk, start_login},
    util::{
        approval_code, clean_text, ct_eq, html_escape, is_fingerprint_hex, now_unix, random_token,
        valid_rustdesk_id, valid_tag,
    },
};

const SESSION_COOKIE: &str = "__Host-zt_session";
const LOGIN_COOKIE: &str = "__Host-zt_login";
const SESSION_SECS: i64 = 4 * 3600;
const LOGIN_SECS: i64 = 600;
const MAX_LOGINS: usize = 1000;

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/", get(|| async { Redirect::to("/ui") }))
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/logout", post(logout))
        .route("/ui", get(pending_page))
        .route("/ui/devices", get(devices_page))
        .route("/ui/rules", get(rules_page).post(add_rule))
        .route("/ui/denylist", get(denylist_page).post(denylist_add))
        .route("/ui/audit", get(audit_page))
        .route("/ui/devices/{fp}/approve", post(approve))
        .route("/ui/devices/{fp}/reject", post(reject))
        .route("/ui/devices/{fp}/tags", post(set_tags))
        .route("/ui/rules/{id}/delete", post(delete_rule))
        .route("/ui/denylist/remove", post(denylist_remove))
        .layer(map_response(security_headers))
}

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn set_cookie(
    name: &str,
    value: &str,
    same_site: &str,
    max_age: i64,
) -> (header::HeaderName, String) {
    (
        header::SET_COOKIE,
        format!(
            "{name}={value}; Path=/; Secure; HttpOnly; SameSite={same_site}; Max-Age={max_age}"
        ),
    )
}

/// A logged-in Helpdesk user, taken from the session cookie.
pub struct Helpdesk {
    pub email: String,
    pub csrf: String,
}

impl FromRequestParts<Shared> for Helpdesk {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, app: &Shared) -> Result<Self, Response> {
        let to_login = || Redirect::to("/auth/login").into_response();
        let sid = cookie_value(&parts.headers, SESSION_COOKIE).ok_or_else(to_login)?;
        let mut sessions = app.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        sessions.retain(|_, s| s.expires > now);
        match sessions.get(&sid) {
            Some(s) => Ok(Helpdesk {
                email: s.email.clone(),
                csrf: s.csrf.clone(),
            }),
            None => Err(to_login()),
        }
    }
}

impl Helpdesk {
    fn check_csrf(&self, given: &str) -> Result<(), Response> {
        if ct_eq(self.csrf.as_bytes(), given.as_bytes()) {
            Ok(())
        } else {
            Err(text(StatusCode::FORBIDDEN, "bad CSRF token"))
        }
    }
}

fn text(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Html(format!(
            "<!doctype html><meta charset=utf-8><p>{}</p>",
            html_escape(msg)
        )),
    )
        .into_response()
}

fn fail(msg: &str) -> Response {
    text(StatusCode::BAD_REQUEST, msg)
}

fn internal<E: std::fmt::Display>(e: E) -> Response {
    log::error!("ui error: {e}");
    text(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
}

async fn login(State(app): State<Shared>) -> Response {
    let start = match start_login(&app.cfg.oidc).await {
        Ok(s) => s,
        Err(e) => {
            log::error!("login start failed: {e}");
            return text(StatusCode::BAD_GATEWAY, "identity provider unavailable");
        }
    };
    {
        let mut logins = app.logins.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        logins.retain(|_, l| l.expires > now);
        if logins.len() >= MAX_LOGINS {
            return text(StatusCode::TOO_MANY_REQUESTS, "too many logins in progress");
        }
        logins.insert(
            start.state.clone(),
            PendingLogin {
                verifier: start.verifier,
                nonce: start.nonce,
                expires: now + LOGIN_SECS,
            },
        );
    }
    (
        [set_cookie(LOGIN_COOKIE, &start.state, "Lax", LOGIN_SECS)],
        Redirect::to(&start.url),
    )
        .into_response()
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
}

async fn callback(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return text(StatusCode::BAD_REQUEST, "login failed");
    };
    let bound =
        cookie_value(&headers, LOGIN_COOKIE).is_some_and(|c| ct_eq(c.as_bytes(), state.as_bytes()));
    let pending = app
        .logins
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&state);
    let (true, Some(pending)) = (bound, pending) else {
        return text(StatusCode::BAD_REQUEST, "login failed");
    };
    if pending.expires <= now_unix() {
        return text(StatusCode::BAD_REQUEST, "login expired");
    }
    let identity = match finish_login(&app.cfg.oidc, &code, &pending.verifier, &pending.nonce).await
    {
        Ok(i) => i,
        Err(e) => {
            log::warn!("login rejected: {e}");
            app.db
                .audit("anonymous", "login_failed", json!({}), now_unix());
            return text(StatusCode::UNAUTHORIZED, "login failed");
        }
    };
    let now = now_unix();
    if !is_helpdesk(&identity.groups) {
        app.db.audit(
            &identity.email,
            "login_denied",
            json!({"reason": "not in helpdesk group"}),
            now,
        );
        return text(
            StatusCode::FORBIDDEN,
            "not authorised: Helpdesk group required",
        );
    }
    let sid = random_token(32);
    app.sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            sid.clone(),
            Session {
                email: identity.email.clone(),
                csrf: random_token(32),
                expires: now + SESSION_SECS,
            },
        );
    app.db.audit(&identity.email, "login", json!({}), now);
    // Strict cookies are not sent on the redirect chain that began at the identity provider, so
    // continue to the UI with a same-site navigation.
    (
        AppendHeaders([
            set_cookie(SESSION_COOKIE, &sid, "Strict", SESSION_SECS),
            set_cookie(LOGIN_COOKIE, "", "Lax", 0),
        ]),
        Html("<!doctype html><meta charset=utf-8><meta http-equiv=refresh content=\"0;url=/ui\"><a href=\"/ui\">Continue</a>"),
    )
        .into_response()
}

#[derive(Deserialize)]
struct CsrfOnly {
    csrf: String,
}

async fn logout(
    State(app): State<Shared>,
    user: Helpdesk,
    headers: HeaderMap,
    Form(f): Form<CsrfOnly>,
) -> Response {
    if let Err(r) = user.check_csrf(&f.csrf) {
        return r;
    }
    if let Some(sid) = cookie_value(&headers, SESSION_COOKIE) {
        app.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&sid);
    }
    app.db.audit(&user.email, "logout", json!({}), now_unix());
    (
        [set_cookie(SESSION_COOKIE, "", "Strict", 0)],
        Redirect::to("/auth/login"),
    )
        .into_response()
}

pub fn fmt_ts(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

fn page(user: &Helpdesk, title: &str, body: &str) -> Response {
    let nav = [
        ("/ui", "Pending"),
        ("/ui/devices", "Devices"),
        ("/ui/rules", "Rules"),
        ("/ui/denylist", "Denylist"),
        ("/ui/audit", "Audit log"),
    ]
    .iter()
    .map(|(h, t)| format!("<a href=\"{h}\">{t}</a>"))
    .collect::<Vec<_>>()
    .join(" | ");
    Html(format!(
        "<!doctype html><html><head><meta charset=utf-8><title>{t} - Helpdesk</title>\
         <style>body{{font:14px sans-serif;margin:1.5em}}table{{border-collapse:collapse}}td,th{{border:1px solid #bbb;padding:3px 8px;text-align:left}}\
         form{{display:inline}}code{{font-size:12px}}.err{{color:#a00}}</style></head><body>\
         <nav>{nav} | {u} <form method=post action=/auth/logout><input type=hidden name=csrf value=\"{c}\"><button>Log out</button></form></nav>\
         <h1>{t}</h1>{body}</body></html>",
        t = html_escape(title),
        u = html_escape(&user.email),
        c = html_escape(&user.csrf),
    ))
    .into_response()
}

fn csrf_field(user: &Helpdesk) -> String {
    format!(
        "<input type=hidden name=csrf value=\"{}\">",
        html_escape(&user.csrf)
    )
}

fn short_fp(fp: &str) -> String {
    fp.chars().take(16).collect()
}

async fn pending_page(State(app): State<Shared>, user: Helpdesk) -> Response {
    let devices = match app.db.devices() {
        Ok(d) => d,
        Err(e) => return internal(e),
    };
    let mut rows = String::new();
    for d in devices.iter().filter(|d| d.state == "pending") {
        rows.push_str(&format!(
            "<tr><td><code>{code}</code></td><td>{id}</td><td>{host}</td><td>{role}</td><td>{at}</td><td><code>{fp}</code></td><td>\
             <form method=post action=\"/ui/devices/{full}/approve\">{csrf}\
             code <input name=code size=24 required placeholder=\"as shown on the Peer\"> tags <input name=tags size=16 placeholder=\"tag1,tag2\"> <button>Approve</button></form> \
             <form method=post action=\"/ui/devices/{full}/reject\">{csrf}<button>Reject</button></form></td></tr>",
            code = html_escape(&approval_code(&d.fingerprint)),
            id = html_escape(&d.rustdesk_id),
            host = html_escape(&d.hostname),
            role = html_escape(&d.role),
            at = fmt_ts(d.registered_at),
            fp = short_fp(&d.fingerprint),
            full = html_escape(&d.fingerprint),
            csrf = csrf_field(&user),
        ));
    }
    page(
        &user,
        "Pending devices",
        &format!("<p>Compare the approval code with the one shown on the Peer, then type it to approve.</p>\
                  <table><tr><th>Approval code</th><th>RustDesk ID</th><th>Hostname</th><th>Role</th><th>Registered</th><th>Fingerprint</th><th>Action</th></tr>{rows}</table>"),
    )
}

fn device_rows(devices: &[DeviceRow], user: &Helpdesk) -> String {
    let mut rows = String::new();
    for d in devices.iter().filter(|d| d.state != "pending") {
        let tags_form = if d.state == "approved" {
            format!(
                "<form method=post action=\"/ui/devices/{}/tags\">{}<input name=tags size=20 value=\"{}\"><button>Set tags</button></form>",
                html_escape(&d.fingerprint),
                csrf_field(user),
                html_escape(&d.host_tags.join(",")),
            )
        } else {
            String::new()
        };
        rows.push_str(&format!(
            "<tr><td><code>{fp}</code></td><td>{id}</td><td>{host}</td><td>{role}</td><td>{state}</td><td>{by}</td><td>{tags}</td></tr>",
            fp = html_escape(&d.fingerprint),
            id = html_escape(&d.rustdesk_id),
            host = html_escape(&d.hostname),
            role = html_escape(&d.role),
            state = html_escape(&d.state),
            by = html_escape(d.decided_by.as_deref().unwrap_or("")),
            tags = tags_form,
        ));
    }
    rows
}

async fn devices_page(State(app): State<Shared>, user: Helpdesk) -> Response {
    let devices = match app.db.devices() {
        Ok(d) => d,
        Err(e) => return internal(e),
    };
    let rows = device_rows(&devices, &user);
    page(
        &user,
        "Devices",
        &format!("<table><tr><th>Fingerprint</th><th>RustDesk ID</th><th>Hostname</th><th>Role</th><th>State</th><th>Decided by</th><th>Host tags</th></tr>{rows}</table>"),
    )
}

fn parse_tags(raw: &str) -> Result<Vec<String>, &'static str> {
    let tags: BTreeSet<String> = raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    if tags.len() > 16 || !tags.iter().all(|t| valid_tag(t)) {
        return Err("invalid host tags (letters, digits, - _ . ; at most 16)");
    }
    Ok(tags.into_iter().collect())
}

#[derive(Deserialize)]
struct ApproveForm {
    csrf: String,
    code: String,
    #[serde(default)]
    tags: String,
}

async fn approve(
    State(app): State<Shared>,
    user: Helpdesk,
    Path(fp): Path<String>,
    Form(f): Form<ApproveForm>,
) -> Response {
    if let Err(r) = user.check_csrf(&f.csrf) {
        return r;
    }
    if !is_fingerprint_hex(&fp)
        || !ct_eq(
            f.code.trim().to_lowercase().as_bytes(),
            approval_code(&fp).as_bytes(),
        )
    {
        return fail("approval code does not match this device");
    }
    let tags = match parse_tags(&f.tags) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    decide(&app, &user, &fp, true, &tags)
}

async fn reject(
    State(app): State<Shared>,
    user: Helpdesk,
    Path(fp): Path<String>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    if let Err(r) = user.check_csrf(&f.csrf) {
        return r;
    }
    decide(&app, &user, &fp, false, &[])
}

fn decide(app: &Shared, user: &Helpdesk, fp: &str, approve: bool, tags: &[String]) -> Response {
    match app
        .db
        .decide_device(fp, approve, tags, &user.email, now_unix())
    {
        Ok(outcome) => match decide_error(outcome) {
            None => {
                app.republish_logged();
                Redirect::to("/ui").into_response()
            }
            Some(msg) => fail(msg),
        },
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct TagsForm {
    csrf: String,
    #[serde(default)]
    tags: String,
}

async fn set_tags(
    State(app): State<Shared>,
    user: Helpdesk,
    Path(fp): Path<String>,
    Form(f): Form<TagsForm>,
) -> Response {
    if let Err(r) = user.check_csrf(&f.csrf) {
        return r;
    }
    let tags = match parse_tags(&f.tags) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    match app.db.set_host_tags(&fp, &tags, &user.email, now_unix()) {
        Ok(true) => {
            app.republish_logged();
            Redirect::to("/ui/devices").into_response()
        }
        Ok(false) => fail("unknown or unapproved device"),
        Err(e) => internal(e),
    }
}

fn target_text(t: &Target) -> String {
    match t {
        Target::Id(i) => format!("id:{i}"),
        Target::Tag(t) => format!("tag:{t}"),
    }
}

async fn rules_page(State(app): State<Shared>, user: Helpdesk) -> Response {
    let (rules, devices) = match (app.db.rules(), app.db.devices()) {
        (Ok(r), Ok(d)) => (r, d),
        (Err(e), _) | (_, Err(e)) => return internal(e),
    };
    let mut rows = String::new();
    for r in &rules {
        let (stype, sval) = match &r.subject {
            Subject::User(u) => ("user", u),
            Subject::Group(g) => ("group", g),
        };
        rows.push_str(&format!(
            "<tr><td>{stype}</td><td>{sval}</td><td><code>{dev}</code></td><td>{targets}</td><td>{access}</td><td>{by}</td>\
             <td><form method=post action=\"/ui/rules/{id}/delete\">{csrf}<button>Delete</button></form></td></tr>",
            sval = html_escape(sval),
            dev = html_escape(&r.device),
            targets = html_escape(&r.targets.iter().map(target_text).collect::<Vec<_>>().join(" ")),
            access = if r.access == Access::Unattended { "unattended" } else { "attended" },
            by = html_escape(&r.created_by),
            id = r.id,
            csrf = csrf_field(&user),
        ));
    }
    let options: String = devices
        .iter()
        .filter(|d| d.state == "approved")
        .map(|d| {
            format!(
                "<option value=\"{}\">{} ({}, id {})</option>",
                html_escape(&d.fingerprint),
                html_escape(&short_fp(&d.fingerprint)),
                html_escape(&d.hostname),
                html_escape(&d.rustdesk_id),
            )
        })
        .collect();
    page(
        &user,
        "Allowlist rules",
        &format!(
            "<table><tr><th>Subject</th><th></th><th>Device</th><th>Targets</th><th>Access</th><th>Created by</th><th></th></tr>{rows}</table>\
             <h2>Add rule</h2><form method=post action=/ui/rules>{csrf}\
             <select name=subject_type><option>user</option><option>group</option></select> \
             <input name=subject size=30 required placeholder=\"email or group\"> \
             device <select name=device>{options}</select> \
             targets <input name=targets size=30 required placeholder=\"id:123456789 tag:lab\"> \
             <select name=access><option>attended</option><option>unattended</option></select> <button>Add</button></form>",
            csrf = csrf_field(&user),
        ),
    )
}

#[derive(Deserialize)]
struct RuleForm {
    csrf: String,
    subject_type: String,
    subject: String,
    device: String,
    targets: String,
    access: String,
}

fn parse_targets(raw: &str) -> Result<Vec<Target>, &'static str> {
    let mut out = BTreeSet::new();
    for tok in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
    {
        let target = match tok.split_once(':') {
            Some(("id", v)) if valid_rustdesk_id(v) => Target::Id(v.to_string()),
            Some(("tag", v)) if valid_tag(v) => Target::Tag(v.to_string()),
            _ => return Err("targets must look like id:<RustDesk ID> or tag:<host tag>"),
        };
        out.insert(target);
    }
    if out.is_empty() || out.len() > 32 {
        return Err("1 to 32 targets required");
    }
    Ok(out.into_iter().collect())
}

async fn add_rule(State(app): State<Shared>, user: Helpdesk, Form(f): Form<RuleForm>) -> Response {
    if let Err(r) = user.check_csrf(&f.csrf) {
        return r;
    }
    let value = clean_text(f.subject.trim(), 254);
    if value.is_empty() {
        return fail("subject required");
    }
    let subject = match f.subject_type.as_str() {
        "user" if value.contains('@') => Subject::User(value.to_lowercase()),
        "user" => return fail("a user subject must be an email address"),
        "group" => Subject::Group(value),
        _ => return fail("subject type must be user or group"),
    };
    let access = match f.access.as_str() {
        "attended" => Access::Attended,
        "unattended" => Access::Unattended,
        _ => return fail("access must be attended or unattended"),
    };
    let targets = match parse_targets(&f.targets) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    if !is_fingerprint_hex(&f.device) {
        return fail("device must be an approved Device fingerprint");
    }
    match app.db.add_rule(
        &subject,
        &f.device,
        &targets,
        access,
        &user.email,
        now_unix(),
    ) {
        Ok(Some(_)) => {
            app.republish_logged();
            Redirect::to("/ui/rules").into_response()
        }
        Ok(None) => fail("device is not an approved Device"),
        Err(e) => internal(e),
    }
}

async fn delete_rule(
    State(app): State<Shared>,
    user: Helpdesk,
    Path(id): Path<i64>,
    Form(f): Form<CsrfOnly>,
) -> Response {
    if let Err(r) = user.check_csrf(&f.csrf) {
        return r;
    }
    match app.db.delete_rule(id, &user.email, now_unix()) {
        Ok(_) => {
            app.republish_logged();
            Redirect::to("/ui/rules").into_response()
        }
        Err(e) => internal(e),
    }
}

async fn denylist_page(State(app): State<Shared>, user: Helpdesk) -> Response {
    let entries = match app.db.denylist_entries() {
        Ok(e) => e,
        Err(e) => return internal(e),
    };
    let mut rows = String::new();
    for (kind, value, by, at) in &entries {
        rows.push_str(&format!(
            "<tr><td>{k}</td><td><code>{v}</code></td><td>{by}</td><td>{at}</td><td>\
             <form method=post action=/ui/denylist/remove>{csrf}<input type=hidden name=kind value=\"{k}\"><input type=hidden name=value value=\"{v}\"><button>Remove</button></form></td></tr>",
            k = html_escape(kind),
            v = html_escape(value),
            by = html_escape(by),
            at = fmt_ts(*at),
            csrf = csrf_field(&user),
        ));
    }
    page(
        &user,
        "Denylist",
        &format!(
            "<table><tr><th>Kind</th><th>Value</th><th>Added by</th><th>Added</th><th></th></tr>{rows}</table>\
             <h2>Add entry</h2><form method=post action=/ui/denylist>{csrf}\
             <select name=kind><option>user</option><option>device</option></select> \
             <input name=value size=40 required placeholder=\"email or Device fingerprint\"> <button>Add</button></form>",
            csrf = csrf_field(&user),
        ),
    )
}

#[derive(Deserialize)]
struct DenyForm {
    csrf: String,
    kind: String,
    value: String,
}

fn normalise_deny(f: &DenyForm) -> Result<String, &'static str> {
    let value = clean_text(f.value.trim(), 254).to_lowercase();
    match f.kind.as_str() {
        "user" if value.contains('@') => Ok(value),
        "device" if is_fingerprint_hex(&value) => Ok(value),
        "user" => Err("a user must be an email address"),
        "device" => Err("a device must be a 64-digit fingerprint"),
        _ => Err("kind must be user or device"),
    }
}

async fn denylist_add(
    State(app): State<Shared>,
    user: Helpdesk,
    Form(f): Form<DenyForm>,
) -> Response {
    if let Err(r) = user.check_csrf(&f.csrf) {
        return r;
    }
    let value = match normalise_deny(&f) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    match app
        .db
        .denylist_add(&f.kind, &value, &user.email, now_unix())
    {
        Ok(()) => {
            app.republish_logged();
            Redirect::to("/ui/denylist").into_response()
        }
        Err(e) => internal(e),
    }
}

async fn denylist_remove(
    State(app): State<Shared>,
    user: Helpdesk,
    Form(f): Form<DenyForm>,
) -> Response {
    if let Err(r) = user.check_csrf(&f.csrf) {
        return r;
    }
    let value = match normalise_deny(&f) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    match app
        .db
        .denylist_remove(&f.kind, &value, &user.email, now_unix())
    {
        Ok(_) => {
            app.republish_logged();
            Redirect::to("/ui/denylist").into_response()
        }
        Err(e) => internal(e),
    }
}

async fn audit_page(State(app): State<Shared>, user: Helpdesk) -> Response {
    let rows: Vec<AuditRow> = match app.db.audit_rows(500) {
        Ok(r) => r,
        Err(e) => return internal(e),
    };
    let body: String = rows
        .iter()
        .map(|r| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                r.id,
                fmt_ts(r.ts),
                html_escape(&r.actor),
                html_escape(&r.action),
                html_escape(&r.detail),
            )
        })
        .collect();
    page(
        &user,
        "Audit log",
        &format!("<table><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Detail</th></tr>{body}</table>"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_format() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00Z");
        assert_eq!(fmt_ts(1_700_000_000), "2023-11-14 22:13:20Z");
    }
}
