use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use p256::{
    ecdsa::{signature::Signer, Signature, SigningKey},
    pkcs8::EncodePublicKey,
};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use ring::{
    digest::{digest, SHA256},
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair as _},
};
use serde_json::{json, Value};
use tower::ServiceExt;
use zt::{
    broker::{open_broker_policy, SignedBrokerPolicy},
    cert::{Certified, Kind},
    policy::{open_bundle, Access, SignedBundle, Subject, Target},
};

use crate::{
    api::{internal_router, router, Shared},
    app::{App, Config, Minter, OidcConfig, Session},
    db::Db,
    jwk::JwkSigner,
    util::{approval_code, b64_decode, b64_encode, b64url_decode},
};

const BROKER_TOKEN: &str = "broker-token-0123456789-0123456789-abc";

struct Env {
    app: Shared,
    policy_pk: [u8; 32],
    root_der: Vec<u8>,
    root_key: KeyPair,
    root: rcgen::Certificate,
}

fn jwk(name: &str) -> JwkSigner {
    JwkSigner::new(
        name,
        "kid",
        SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng),
    )
}

fn env(lab: bool) -> Env {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut policy_pk = [0u8; 32];
    policy_pk.copy_from_slice(pair.public_key().as_ref());

    let root_key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::new()).unwrap();
    p.distinguished_name = {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "test root");
        dn
    };
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    p.not_before = date_time_ymd(2020, 1, 1);
    p.not_after = date_time_ymd(2040, 1, 1);
    let root = p.self_signed(&root_key).unwrap();
    let root_der = root.der().to_vec();
    let mut root_fingerprint = [0u8; 32];
    root_fingerprint.copy_from_slice(digest(&SHA256, &root_der).as_ref());

    let app = App::new(
        Config {
            lab,
            ca_url: "https://ca.test:9100".into(),
            root_fingerprint,
            policy_key: pkcs8.as_ref().to_vec(),
            broker_token: BROKER_TOKEN.into(),
            oidc: OidcConfig {
                issuer: String::new(),
                client_id: String::new(),
                client_secret: String::new(),
                redirect_uri: String::new(),
            },
        },
        Db::open_in_memory().unwrap(),
        Minter {
            devices: jwk("devices"),
            devices_lab: Some(jwk("devices-lab")),
        },
    );
    Env {
        app: Arc::new(app),
        policy_pk,
        root_der,
        root_key,
        root,
    }
}

impl Env {
    async fn send(
        &self,
        router: Router,
        method: Method,
        uri: &str,
        body: Option<Value>,
        peer: Option<&Certified>,
        extra: &[(&str, &str)],
    ) -> (StatusCode, Vec<u8>) {
        let mut req = Request::builder().method(method).uri(uri);
        for (k, v) in extra {
            req = req.header(*k, *v);
        }
        let req = match body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string())),
            None => req.body(Body::empty()),
        }
        .unwrap();
        let router = match peer {
            Some(c) => router.layer(axum::Extension(c.clone())),
            None => router,
        };
        let res = router.oneshot(req).await.unwrap();
        let status = res.status();
        (
            status,
            to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec(),
        )
    }

    async fn api(
        &self,
        method: Method,
        uri: &str,
        body: Option<Value>,
        peer: Option<&Certified>,
    ) -> (StatusCode, Value) {
        let (s, b) = self
            .send(router(self.app.clone()), method, uri, body, peer, &[])
            .await;
        (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    /// Registers a Device and returns (fingerprint, key, spki).
    async fn register(&self, id: &str, role: &str) -> (String, SigningKey, Vec<u8>) {
        let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let spki = key
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        let mut msg = b"rustdesk-zt-register-v1\0".to_vec();
        msg.extend_from_slice(id.as_bytes());
        msg.push(0);
        msg.extend_from_slice(&spki);
        let (status, v) = self
            .api(
                Method::POST,
                "/v1/devices",
                Some(json!({"rustdesk_id": id, "spki": b64_encode(&spki), "hostname": "host", "role": role,
                    "signature": b64_encode(&sign(&key, &msg))})),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
        let fp = v["fingerprint"].as_str().unwrap().to_string();
        assert_eq!(v["approval_code"], approval_code(&fp));
        (fp, key, spki)
    }

    fn approve(&self, fp: &str, tags: &[&str]) {
        let tags: Vec<String> = tags.iter().map(|t| t.to_string()).collect();
        let out = self
            .app
            .db
            .decide_device(fp, true, &tags, "helpdesk@zt.lab", 1)
            .unwrap();
        assert_eq!(out, crate::db::DecideOutcome::Done);
        self.app.republish_logged();
    }

    async fn token(&self, fp: &str, key: &SigningKey) -> (StatusCode, Value) {
        let (s, v) = self
            .api(
                Method::POST,
                &format!("/v1/devices/{fp}/challenge"),
                None,
                None,
            )
            .await;
        assert_eq!(s, StatusCode::OK);
        let nonce = b64_decode(v["nonce"].as_str().unwrap()).unwrap();
        self.token_with(fp, key, &nonce).await
    }

    async fn token_with(&self, fp: &str, key: &SigningKey, nonce: &[u8]) -> (StatusCode, Value) {
        let mut msg = b"rustdesk-zt-token-v1\0".to_vec();
        msg.extend_from_slice(fp.as_bytes());
        msg.push(0);
        msg.extend_from_slice(nonce);
        self.api(
            Method::POST,
            &format!("/v1/devices/{fp}/token"),
            Some(json!({"nonce": b64_encode(nonce), "signature": b64_encode(&sign(key, &msg))})),
            None,
        )
        .await
    }

    fn cert_for(&self, fp: &str, id: &str, spki: &[u8]) -> Certified {
        let mut fingerprint = [0u8; 32];
        fingerprint.copy_from_slice(&hex::decode(fp).unwrap());
        Certified {
            kind: Kind::Device,
            fingerprint,
            spki: spki.to_vec(),
            subject: String::new(),
            rustdesk_id: Some(id.into()),
            user: None,
            groups: vec![],
            lab: false,
            dates_ok: true,
        }
    }

    async fn bundle_of(&self, cert: &Certified, id: &str) -> zt::policy::Bundle {
        let (s, b) = self
            .send(
                router(self.app.clone()),
                Method::GET,
                "/v1/bundle",
                None,
                Some(cert),
                &[],
            )
            .await;
        assert_eq!(s, StatusCode::OK);
        let signed: SignedBundle = serde_json::from_slice(&b).unwrap();
        open_bundle(&signed, &self.policy_pk, id).unwrap()
    }

    /// An Operator chain (leaf, root) for `email` with `groups`, valid around now.
    fn operator_chain(&self, email: &str, groups: &[&str]) -> Vec<Vec<u8>> {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::new()).unwrap();
        p.subject_alt_names = vec![SanType::Rfc822Name(email.try_into().unwrap())];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let json = serde_json::to_string(groups).unwrap();
        let mut der = vec![0x0c, json.len() as u8];
        der.extend_from_slice(json.as_bytes());
        p.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 32473, 946368395, 1],
            der,
        )];
        p.not_before = date_time_ymd(2020, 1, 1);
        p.not_after = date_time_ymd(2040, 1, 1);
        let cert = p.signed_by(&key, &self.root, &self.root_key).unwrap();
        vec![cert.der().to_vec(), self.root_der.clone()]
    }
}

fn sign(key: &SigningKey, msg: &[u8]) -> Vec<u8> {
    let sig: Signature = key.sign(msg);
    sig.to_der().as_bytes().to_vec()
}

#[tokio::test]
async fn registration_signature_is_checked() {
    let e = env(false);
    e.register("111", "full").await;

    let key = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let spki = key
        .verifying_key()
        .to_public_key_der()
        .unwrap()
        .as_bytes()
        .to_vec();
    let mut msg = b"rustdesk-zt-register-v1\0".to_vec();
    msg.extend_from_slice(b"222");
    msg.push(0);
    msg.extend_from_slice(&spki);
    let body = |id: &str, sig: Vec<u8>| json!({"rustdesk_id": id, "spki": b64_encode(&spki), "hostname": "h", "role": "full", "signature": b64_encode(&sig)});
    let (s, v) = e
        .api(
            Method::POST,
            "/v1/devices",
            Some(body("999", sign(&key, &msg))),
            None,
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_signature"))
    );
    let other = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    let (s, _) = e
        .api(
            Method::POST,
            "/v1/devices",
            Some(body("222", sign(&other, &msg))),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = e
        .api(
            Method::POST,
            "/v1/devices",
            Some(body("222", sign(&key, &msg))),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
}

#[tokio::test]
async fn token_flow_and_refusals() {
    let e = env(false);
    let (fp, key, _) = e.register("111", "full").await;

    let (s, v) = e
        .api(Method::GET, &format!("/v1/devices/{fp}"), None, None)
        .await;
    assert_eq!((s, v["state"].as_str()), (StatusCode::OK, Some("pending")));
    let (s, v) = e.token(&fp, &key).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("not_approved"))
    );

    e.approve(&fp, &[]);
    let (s, v) = e.token(&fp, &key).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["provisioner"], "devices");
    assert_eq!(v["ca_url"], "https://ca.test:9100");
    let claims: Value = serde_json::from_slice(
        &b64url_decode(v["token"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(claims["sub"], "urn:rustdesk-zt:id:111");
    assert_eq!(claims["iss"], "devices");

    // Reused nonce.
    let (_, c) = e
        .api(
            Method::POST,
            &format!("/v1/devices/{fp}/challenge"),
            None,
            None,
        )
        .await;
    let nonce = b64_decode(c["nonce"].as_str().unwrap()).unwrap();
    assert_eq!(e.token_with(&fp, &key, &nonce).await.0, StatusCode::OK);
    let (s, v) = e.token_with(&fp, &key, &nonce).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_nonce"))
    );

    // Expired nonce.
    let stale = [7u8; 32];
    e.app
        .db
        .new_nonce(&fp, &stale, crate::util::now_unix(), -10)
        .unwrap();
    let (s, v) = e.token_with(&fp, &key, &stale).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("bad_nonce"))
    );

    // Signature by another key.
    let other = SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
    assert_eq!(e.token(&fp, &other).await.0, StatusCode::UNAUTHORIZED);

    // Denylisted.
    e.app
        .db
        .denylist_add("device", &fp, "helpdesk@zt.lab", 1)
        .unwrap();
    let (s, v) = e.token(&fp, &key).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("denylisted"))
    );

    // Rejected.
    let (fp2, key2, _) = e.register("222", "full").await;
    e.app
        .db
        .decide_device(&fp2, false, &[], "helpdesk@zt.lab", 1)
        .unwrap();
    let (s, v) = e.token(&fp2, &key2).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("rejected"))
    );
}

#[tokio::test]
async fn lab_flag_picks_the_provisioner() {
    let e = env(true);
    let (fp, key, _) = e.register("111", "full").await;
    e.approve(&fp, &[]);
    let (_, v) = e.token(&fp, &key).await;
    assert_eq!(v["provisioner"], "devices-lab");
}

#[tokio::test]
async fn bundles_are_per_assistee_and_seq_increases() {
    let e = env(false);
    let (a_fp, _, a_spki) = e.register("111", "full").await;
    let (b_fp, _, b_spki) = e.register("222", "full").await;
    let (d_fp, _, d_spki) = e.register("999", "client-only").await;
    e.approve(&a_fp, &["lab"]);
    e.approve(&b_fp, &[]);
    e.approve(&d_fp, &[]);
    let a = e.cert_for(&a_fp, "111", &a_spki);
    let b = e.cert_for(&b_fp, "222", &b_spki);
    let d = e.cert_for(&d_fp, "999", &d_spki);

    let (s, v) = e.api(Method::GET, "/v1/bundle", None, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (
            StatusCode::UNAUTHORIZED,
            Some("device_certificate_required")
        )
    );
    let (s, v) = e.api(Method::GET, "/v1/bundle", None, Some(&d)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("no_bundle"))
    );

    let seq0 = e.bundle_of(&a, "111").await.seq;

    // The Assistant uploads its Operator certificate.
    let chain = e.operator_chain("Alice@zt.lab", &["rustdesk-ops"]);
    let (s, _) = e
        .send(
            router(e.app.clone()),
            Method::POST,
            "/v1/operator-certificate",
            Some(json!({"chain": chain.iter().map(|c| b64_encode(c)).collect::<Vec<_>>()})),
            Some(&d),
            &[],
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    let rule = |tag: &str| {
        e.app.db.add_rule(
            &Subject::User("alice@zt.lab".into()),
            &d_fp,
            &[Target::Tag(tag.into())],
            Access::Unattended,
            "helpdesk@zt.lab",
            1,
        )
    };
    rule("lab").unwrap().unwrap();
    e.app.republish_logged();

    let ba = e.bundle_of(&a, "111").await;
    assert!(ba.seq > seq0);
    assert_eq!(ba.rules.len(), 1);
    assert_eq!(ba.rules[0].device, d_fp);
    assert_eq!(ba.rules[0].targets, vec![Target::Tag("lab".into())]);
    assert_eq!(ba.snapshots.len(), 1);
    assert_eq!(ba.snapshots[0].user, "alice@zt.lab");
    assert_eq!(ba.snapshots[0].groups, vec!["rustdesk-ops".to_string()]);
    assert_eq!(ba.expires_at - ba.issued_at, zt::BUNDLE_MAX_AGE_SECS);

    let bb = e.bundle_of(&b, "222").await;
    assert!(bb.rules.is_empty() && bb.snapshots.is_empty());

    // Denylist change reaches every Assistee, with higher seq; an unchanged republish does not.
    e.app
        .db
        .denylist_add("user", "mallory@zt.lab", "helpdesk@zt.lab", 1)
        .unwrap();
    e.app.republish_logged();
    let ba2 = e.bundle_of(&a, "111").await;
    assert!(ba2.seq > ba.seq);
    assert_eq!(ba2.denylist.users, vec!["mallory@zt.lab".to_string()]);
    e.app.republish_logged();
    assert_eq!(e.bundle_of(&a, "111").await.seq, ba2.seq);
    assert!(e.bundle_of(&b, "222").await.seq > bb.seq);

    // Forced daily re-sign bumps seq without a content change.
    e.app.republish(Some(0)).unwrap();
    assert!(e.bundle_of(&a, "111").await.seq > ba2.seq);
}

#[tokio::test]
async fn operator_upload_rejects_bad_chains() {
    let e = env(false);
    let (fp, _, spki) = e.register("111", "full").await;
    e.approve(&fp, &[]);
    let dev = e.cert_for(&fp, "111", &spki);
    let post = |chain: Vec<String>, peer: Option<&Certified>| {
        let e = &e;
        let peer = peer.cloned();
        async move {
            e.api(
                Method::POST,
                "/v1/operator-certificate",
                Some(json!({"chain": chain})),
                peer.as_ref(),
            )
            .await
        }
    };

    let good = e.operator_chain("a@zt.lab", &[]);
    let enc = |c: &[Vec<u8>]| c.iter().map(|x| b64_encode(x)).collect::<Vec<_>>();
    assert_eq!(post(enc(&good), None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        post(enc(&good[..1]), Some(&dev)).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(post(vec![], Some(&dev)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        post(vec!["!!".into()], Some(&dev)).await.0,
        StatusCode::BAD_REQUEST
    );

    // Chain under another root.
    let other = env(false);
    let foreign = other.operator_chain("a@zt.lab", &[]);
    assert_eq!(
        post(enc(&foreign), Some(&dev)).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(post(enc(&good), Some(&dev)).await.0, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn broker_policy_lists_the_right_pairs() {
    let e = env(false);
    let internal = || internal_router(e.app.clone());
    let auth = format!("Bearer {BROKER_TOKEN}");

    let get = |hdrs: Vec<(&'static str, String)>| {
        let r = internal();
        async move {
            let mut req = Request::builder().uri("/v1/broker-policy");
            for (k, v) in &hdrs {
                req = req.header(*k, v);
            }
            let res = r.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
            (
                res.status(),
                to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec(),
            )
        }
    };
    assert_eq!(get(vec![]).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(vec![("authorization", "Bearer wrong".into())]).await.0,
        StatusCode::UNAUTHORIZED
    );
    // The public router does not serve it at all.
    let (s, _) = e.api(Method::GET, "/v1/broker-policy", None, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (a_fp, _, _) = e.register("111", "full").await;
    let (b_fp, _, _) = e.register("222", "full").await;
    let (c_fp, _, _) = e.register("333", "full").await;
    let (d_fp, _, _) = e.register("999", "client-only").await;
    e.approve(&a_fp, &["lab"]);
    e.approve(&b_fp, &["lab"]);
    e.approve(&c_fp, &[]);
    e.approve(&d_fp, &[]);
    let add = |targets: Vec<Target>| {
        e.app
            .db
            .add_rule(
                &Subject::Group("ops".into()),
                &d_fp,
                &targets,
                Access::Attended,
                "h@zt.lab",
                1,
            )
            .unwrap()
            .unwrap()
    };
    add(vec![Target::Tag("lab".into()), Target::Id("333".into())]);
    e.app.republish_logged();

    let (s, body) = get(vec![("authorization", auth.clone())]).await;
    assert_eq!(s, StatusCode::OK);
    let signed: SignedBrokerPolicy = serde_json::from_slice(&body).unwrap();
    let p = open_broker_policy(&signed, &e.policy_pk).unwrap();
    let pairs: Vec<(String, String)> = p
        .pairs
        .iter()
        .map(|x| (x.assistant_device.clone(), x.assistee_id.clone()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            (d_fp.clone(), "111".into()),
            (d_fp.clone(), "222".into()),
            (d_fp.clone(), "333".into())
        ]
    );
    assert!(p.seq >= 1);

    // A denylisted Assistant Device drops out.
    e.app
        .db
        .denylist_add("device", &d_fp, "h@zt.lab", 1)
        .unwrap();
    e.app.republish_logged();
    let (_, body) = get(vec![("authorization", auth)]).await;
    let signed: SignedBrokerPolicy = serde_json::from_slice(&body).unwrap();
    let p2 = open_broker_policy(&signed, &e.policy_pk).unwrap();
    assert!(p2.pairs.is_empty());
    assert!(p2.seq > p.seq);
}

#[tokio::test]
async fn helpdesk_session_approves_with_csrf_and_audit_is_append_only() {
    let e = env(false);
    let (fp, key, _) = e.register("111", "full").await;
    e.app.sessions.lock().unwrap().insert(
        "sid".into(),
        Session {
            email: "alice@zt.lab".into(),
            csrf: "csrf-token".into(),
            expires: i64::MAX,
        },
    );
    let cookie = "__Host-zt_session=sid";
    let uri = format!("/ui/devices/{fp}/approve");
    let form = |body: &str| {
        let body = body.to_string();
        let e = &e;
        let uri = &uri;
        async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap();
            router(e.app.clone()).oneshot(req).await.unwrap().status()
        }
    };
    let code = approval_code(&fp);
    assert_eq!(
        form(&format!("csrf=wrong&code={code}")).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        form("csrf=csrf-token&code=0000-0000-0000-0000-0000").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(e.token(&fp, &key).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        form(&format!("csrf=csrf-token&code={code}&tags=lab")).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(e.token(&fp, &key).await.0, StatusCode::OK);

    // No session: redirected to login, nothing changes.
    let req = Request::builder().uri("/ui").body(Body::empty()).unwrap();
    assert_eq!(
        router(e.app.clone()).oneshot(req).await.unwrap().status(),
        StatusCode::SEE_OTHER
    );

    let rows = e.app.db.audit_rows(100).unwrap();
    let actions: Vec<&str> = rows.iter().map(|r| r.action.as_str()).collect();
    assert!(actions.contains(&"device_registered"));
    assert!(actions.contains(&"token_minted"));
    let approved = rows.iter().find(|r| r.action == "device_approved").unwrap();
    assert_eq!(approved.actor, "alice@zt.lab");
    let minted = rows.iter().find(|r| r.action == "token_minted").unwrap();
    assert!(minted.detail.contains("alice@zt.lab"));
    assert!(!minted.detail.contains("eyJ"), "tokens are never stored");

    let conn = e.app.db.lock();
    assert!(conn.execute("UPDATE audit SET actor = 'x'", []).is_err());
    assert!(conn.execute("DELETE FROM audit", []).is_err());
}
