//! TLS accept loop. The handshake runs `zt::tls::server_config(.., require_device = false)`; a
//! verified client certificate is attached to every request on that connection as the
//! `Certified` extension, which only this loop can set.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, SystemTime},
};

use axum::{Extension, Router};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
    service::TowerToHyperService,
};
use ring::digest::{digest, SHA256};
use rustls::ServerConfig;
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::TlsAcceptor;
use zt::cert::Anchors;

use crate::util::{now_unix, pem_blocks};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONNECTIONS: usize = 512;
const RELOAD_CHECK: Duration = Duration::from_secs(300);

pub type SharedTls = Arc<RwLock<Arc<ServerConfig>>>;

pub fn load_server_config(
    cert: &Path,
    key: &Path,
    root_der: &[u8],
    anchors: &Anchors,
) -> Result<ServerConfig, String> {
    let cert_pem = fs::read_to_string(cert).map_err(|e| format!("{}: {e}", cert.display()))?;
    let mut chain = pem_blocks(&cert_pem, "CERTIFICATE");
    if chain.is_empty() {
        return Err("no certificate in server certificate file".into());
    }
    if chain.last().map(|c| digest(&SHA256, c).as_ref().to_vec())
        != Some(digest(&SHA256, root_der).as_ref().to_vec())
    {
        chain.push(root_der.to_vec());
    }
    let key_pem = fs::read_to_string(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let pkcs8 = if let Some(der) = pem_blocks(&key_pem, "PRIVATE KEY").into_iter().next() {
        der
    } else if let Some(sec1) = pem_blocks(&key_pem, "EC PRIVATE KEY").into_iter().next() {
        use p256::pkcs8::EncodePrivateKey;
        p256::SecretKey::from_sec1_der(&sec1)
            .and_then(|k| k.to_pkcs8_der().map_err(|_| p256::elliptic_curve::Error))
            .map_err(|_| "bad server key".to_string())?
            .as_bytes()
            .to_vec()
    } else {
        return Err("no private key in server key file".into());
    };
    zt::tls::server_config(chain, pkcs8, anchors.clone(), false).map_err(|e| e.to_string())
}

fn mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Reloads the server certificate when `step ca renew` rewrites the file.
pub async fn reload_loop(
    tls: SharedTls,
    cert: PathBuf,
    key: PathBuf,
    root_der: Vec<u8>,
    anchors: Anchors,
) {
    let mut seen = mtime(&cert);
    loop {
        tokio::time::sleep(RELOAD_CHECK).await;
        let now = mtime(&cert);
        if now == seen {
            continue;
        }
        match load_server_config(&cert, &key, &root_der, &anchors) {
            Ok(cfg) => {
                *tls.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(cfg);
                seen = now;
                log::info!("server certificate reloaded");
            }
            Err(e) => log::error!("server certificate reload failed: {e}"),
        }
    }
}

pub async fn serve(listener: TcpListener, router: Router, tls: SharedTls, anchors: Anchors) {
    let limit = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                log::warn!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let config = tls.read().unwrap_or_else(|e| e.into_inner()).clone();
        let router = router.clone();
        let anchors = anchors.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let accepted =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, TlsAcceptor::from(config).accept(stream))
                    .await;
            let Ok(Ok(stream)) = accepted else { return };
            let device = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| zt::tls::peer_device(certs, &anchors, now_unix()).ok());
            let router = match device {
                Some(cert) => router.layer(Extension(cert)),
                None => router,
            };
            let result = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(
                    TokioIo::new(stream),
                    TowerToHyperService::new(router),
                )
                .await;
            if let Err(e) = result {
                log::debug!("connection ended: {e}");
            }
        });
    }
}
