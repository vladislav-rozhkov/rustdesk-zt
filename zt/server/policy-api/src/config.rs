use std::{env, fs, path::PathBuf};

use ring::digest::{digest, SHA256};
use serde_json::Value;

use crate::{
    app::{Config, Minter, OidcConfig},
    jwk::JwkSigner,
    util::pem_blocks,
};

pub struct Settings {
    pub config: Config,
    pub minter: Minter,
    pub db_path: PathBuf,
    pub listen: String,
    pub internal_listen: String,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub root_der: Vec<u8>,
}

fn var(name: &str) -> Result<String, String> {
    env::var(name).map_err(|_| format!("{name} is not set"))
}

fn var_or(name: &str, default: &str) -> String {
    env::var(name).unwrap_or_else(|_| default.to_string())
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn read_secret(name: &str) -> Result<String, String> {
    let path = var(name)?;
    let raw = String::from_utf8(read(&path)?).map_err(|_| format!("{path} is not UTF-8"))?;
    Ok(raw.trim_end_matches(['\n', '\r']).to_string())
}

impl Settings {
    pub fn from_env() -> Result<Settings, String> {
        let lab = var_or("ZT_LAB", "false") == "true";
        let root_pem = String::from_utf8(read(&var("ZT_ROOT_CERT")?)?)
            .map_err(|_| "root certificate is not PEM")?;
        let root_der = pem_blocks(&root_pem, "CERTIFICATE")
            .into_iter()
            .next()
            .ok_or("no certificate in ZT_ROOT_CERT")?;
        let mut root_fingerprint = [0u8; 32];
        root_fingerprint.copy_from_slice(digest(&SHA256, &root_der).as_ref());

        let ca_json: Value = serde_json::from_slice(&read(&var("ZT_CA_JSON")?)?)
            .map_err(|e| format!("ca.json: {e}"))?;
        let password = read_secret("ZT_JWK_PASSWORD_FILE")?;
        let provisioners = ca_json["authority"]["provisioners"]
            .as_array()
            .ok_or("ca.json has no provisioners")?;
        let signer = |name: &str| -> Result<Option<JwkSigner>, String> {
            provisioners
                .iter()
                .find(|p| p["type"] == "JWK" && p["name"] == name)
                .map(|p| JwkSigner::from_provisioner(p, password.as_bytes()))
                .transpose()
                .map_err(|e| format!("provisioner {name}: {e}"))
        };
        let devices = signer("devices")?.ok_or("provisioner devices not found in ca.json")?;
        let devices_lab = signer("devices-lab")?;
        if lab && devices_lab.is_none() {
            return Err("ZT_LAB is set but provisioner devices-lab is missing".into());
        }

        let broker_token = read_secret("ZT_BROKER_TOKEN_FILE")?;
        if broker_token.len() < 32 {
            return Err("broker token must be at least 32 characters".into());
        }
        Ok(Settings {
            config: Config {
                lab,
                ca_url: var("ZT_CA_URL")?,
                root_fingerprint,
                policy_key: read(&var("ZT_POLICY_KEY_FILE")?)?,
                broker_token,
                oidc: OidcConfig {
                    issuer: var("ZT_OIDC_ISSUER")?,
                    client_id: var("ZT_OIDC_CLIENT_ID")?,
                    client_secret: read_secret("ZT_OIDC_SECRET_FILE")?,
                    redirect_uri: var("ZT_OIDC_REDIRECT_URI")?,
                },
            },
            minter: Minter {
                devices,
                devices_lab,
            },
            db_path: PathBuf::from(var_or("ZT_DB", "/data/policy.db")),
            listen: var_or("ZT_LISTEN", "0.0.0.0:21120"),
            internal_listen: var_or("ZT_INTERNAL_LISTEN", "0.0.0.0:21121"),
            server_cert: PathBuf::from(var("ZT_SERVER_CERT")?),
            server_key: PathBuf::from(var("ZT_SERVER_KEY")?),
            root_der,
        })
    }
}
