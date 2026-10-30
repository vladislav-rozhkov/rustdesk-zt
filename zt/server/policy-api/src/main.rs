use std::{
    fs,
    io::Write,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

use policy_api::{api, app::App, config::Settings, db::Db, serve};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};

const RESIGN_CHECK: Duration = Duration::from_secs(3600);
const RESIGN_AFTER_SECS: i64 = 24 * 3600;

fn keygen(path: &str) -> Result<(), String> {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(|_| "rng failed")?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "keygen failed")?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    file.write_all(pkcs8.as_ref()).map_err(|e| e.to_string())?;
    println!("{}", hex::encode(pair.public_key().as_ref()));
    Ok(())
}

fn pubkey(path: &str) -> Result<(), String> {
    let pkcs8 = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| "not an Ed25519 PKCS#8 key")?;
    println!("{}", hex::encode(pair.public_key().as_ref()));
    Ok(())
}

async fn run() -> Result<(), String> {
    let settings = Settings::from_env()?;
    let anchors = zt::cert::Anchors {
        root_fingerprint: settings.config.root_fingerprint,
        accept_lab: settings.config.lab,
    };
    let tls_config = serve::load_server_config(
        &settings.server_cert,
        &settings.server_key,
        &settings.root_der,
        &anchors,
    )?;
    let tls: serve::SharedTls = Arc::new(RwLock::new(Arc::new(tls_config)));

    let db = Db::open(Path::new(&settings.db_path)).map_err(|e| format!("database: {e}"))?;
    let app = Arc::new(App::new(settings.config, db, settings.minter));
    let key_hex = app
        .policy_public_key_hex()
        .ok_or("policy_key is not an Ed25519 PKCS#8 key")?;
    log::info!("policy public key {key_hex}, lab mode {}", app.cfg.lab);
    app.republish(None)?;

    let public = tokio::net::TcpListener::bind(&settings.listen)
        .await
        .map_err(|e| format!("{}: {e}", settings.listen))?;
    let internal = tokio::net::TcpListener::bind(&settings.internal_listen)
        .await
        .map_err(|e| format!("{}: {e}", settings.internal_listen))?;

    tokio::spawn(serve::reload_loop(
        tls.clone(),
        settings.server_cert,
        settings.server_key,
        settings.root_der,
        anchors.clone(),
    ));
    let resign = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(RESIGN_CHECK).await;
            if let Err(e) = resign.republish(Some(RESIGN_AFTER_SECS)) {
                log::error!("daily re-sign failed: {e}");
            }
        }
    });
    tokio::spawn(serve::serve(
        internal,
        api::internal_router(app.clone()),
        tls.clone(),
        anchors.clone(),
    ));
    log::info!(
        "listening on {} (internal {})",
        settings.listen,
        settings.internal_listen
    );
    tokio::select! {
        _ = serve::serve(public, api::router(app), tls, anchors) => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("keygen") => match args.get(2) {
            Some(path) => keygen(path),
            None => Err("usage: policy-api keygen <policy_key file>".into()),
        },
        Some("pubkey") => match args.get(2) {
            Some(path) => pubkey(path),
            None => Err("usage: policy-api pubkey <policy_key file>".into()),
        },
        None | Some("serve") => run().await,
        Some(other) => Err(format!("unknown command {other}")),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
