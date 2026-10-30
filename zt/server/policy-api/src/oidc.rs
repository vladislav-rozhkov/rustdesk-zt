//! Helpdesk login: OIDC authorization code with PKCE against Authentik. Chosen over the
//! `openidconnect` crate to keep the dependency surface small: it is one redirect, one back-channel
//! token request, and an id_token checked with `jsonwebtoken` (signature, issuer, audience,
//! expiry, nonce).

use std::time::Duration;

use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use ring::digest::{digest, SHA256};
use serde::Deserialize;

use crate::{
    app::OidcConfig,
    util::{b64url_encode, random_token},
};

pub const HELPDESK_GROUP: &str = "rustdesk-helpdesk";

pub fn is_helpdesk(groups: &[String]) -> bool {
    groups.iter().any(|g| g == HELPDESK_GROUP)
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Deserialize)]
struct Claims {
    nonce: Option<String>,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    #[serde(default)]
    groups: Vec<String>,
}

pub struct Identity {
    pub email: String,
    pub groups: Vec<String>,
}

pub struct LoginStart {
    pub url: String,
    pub state: String,
    pub verifier: String,
    pub nonce: String,
}

fn http() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

async fn discover(cfg: &OidcConfig, client: &reqwest::Client) -> Result<Discovery, String> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        cfg.issuer.trim_end_matches('/')
    );
    let d: Discovery = client
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("discovery: {e}"))?
        .json()
        .await
        .map_err(|e| format!("discovery: {e}"))?;
    if d.issuer.trim_end_matches('/') != cfg.issuer.trim_end_matches('/') {
        return Err("discovery issuer mismatch".into());
    }
    Ok(d)
}

pub async fn start_login(cfg: &OidcConfig) -> Result<LoginStart, String> {
    let d = discover(cfg, &http()?).await?;
    let state = random_token(32);
    let nonce = random_token(32);
    let verifier = random_token(48);
    let challenge = b64url_encode(digest(&SHA256, verifier.as_bytes()).as_ref());
    let mut url = reqwest::Url::parse(&d.authorization_endpoint).map_err(|e| e.to_string())?;
    url.query_pairs_mut()
        .append_pair("client_id", &cfg.client_id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &cfg.redirect_uri)
        .append_pair("scope", "openid email")
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(LoginStart {
        url: url.to_string(),
        state,
        verifier,
        nonce,
    })
}

/// Exchanges the code and validates the id_token. Errors carry no token material.
pub async fn finish_login(
    cfg: &OidcConfig,
    code: &str,
    verifier: &str,
    nonce: &str,
) -> Result<Identity, String> {
    let client = http()?;
    let d = discover(cfg, &client).await?;
    let resp: TokenResponse = client
        .post(&d.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", cfg.redirect_uri.as_str()),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", cfg.client_secret.as_str()),
            ("code_verifier", verifier),
        ])
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("token request: {}", e.without_url()))?
        .json()
        .await
        .map_err(|_| "token response".to_string())?;

    let jwks: JwkSet = client
        .get(&d.jwks_uri)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("jwks: {e}"))?
        .json()
        .await
        .map_err(|e| format!("jwks: {e}"))?;
    verify_id_token(&resp.id_token, &jwks, cfg, &d.issuer, nonce)
}

fn verify_id_token(
    id_token: &str,
    jwks: &JwkSet,
    cfg: &OidcConfig,
    issuer: &str,
    nonce: &str,
) -> Result<Identity, String> {
    let header = decode_header(id_token).map_err(|_| "bad id_token header")?;
    if !matches!(header.alg, Algorithm::RS256 | Algorithm::ES256) {
        return Err("unsupported id_token algorithm".into());
    }
    let jwk = match &header.kid {
        Some(kid) => jwks.find(kid),
        None if jwks.keys.len() == 1 => jwks.keys.first(),
        None => None,
    }
    .ok_or("id_token signing key not found")?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| "bad signing key")?;
    let mut validation = Validation::new(header.alg);
    validation.set_audience(&[cfg.client_id.as_str()]);
    validation.set_issuer(&[issuer]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    let claims = decode::<Claims>(id_token, &key, &validation)
        .map_err(|e| format!("id_token invalid: {:?}", e.kind()))?
        .claims;
    if claims.nonce.as_deref() != Some(nonce) {
        return Err("id_token nonce mismatch".into());
    }
    let email = claims
        .email
        .filter(|_| claims.email_verified)
        .ok_or("no verified email")?;
    Ok(Identity {
        email: email.to_lowercase(),
        groups: claims.groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_helpdesk_group_passes() {
        let g = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(is_helpdesk(&g(&["rustdesk-ops", "rustdesk-helpdesk"])));
        assert!(!is_helpdesk(&g(&["rustdesk-ops"])));
        assert!(!is_helpdesk(&g(&[
            "Rustdesk-Helpdesk",
            "rustdesk-helpdesk2"
        ])));
        assert!(!is_helpdesk(&[]));
    }
}
