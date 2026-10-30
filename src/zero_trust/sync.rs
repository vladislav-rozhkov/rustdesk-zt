//! Keeps the Assistee's Policy bundle current: reads the Policy API's event stream over mTLS
//! and hands each signed bundle to `policy_store` (ADR-0005, ADR-0006).
//!
//! The server sends the stored bundle as the first event of every stream, so there is no
//! separate `GET /v1/bundle` on (re)connect.

use std::{ops::ControlFlow, sync::Arc, time::Duration};

use hbb_common::{
    bail,
    tokio::{
        self,
        time::{sleep, timeout},
    },
    ResultType,
};
use zt::{cooldown::Offer, policy::SignedBundle};

use super::{
    anchors, enroll,
    keys::{self, KeyRole, ZtKey},
    policy_store,
};

const ENROLL_POLL: Duration = Duration::from_secs(60);
const MIN_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
// The server pings every 30 s; silence for three intervals means the connection is dead.
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
// The client's own 30 s timeout covers the whole response, so a stream needs its own.
const STREAM_LIFETIME: Duration = Duration::from_secs(60 * 60);
// A stream that lasted this long counts as healthy and resets the backoff.
const HEALTHY: Duration = Duration::from_secs(60);
const LOG_INTERVAL: Duration = Duration::from_secs(30 * 60);
// A bundle is a few KiB; this only bounds what a misbehaving server can make us buffer.
const MAX_EVENT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct SseEvent {
    name: String,
    data: String,
}

/// Incremental parser for `text/event-stream`.
#[derive(Default)]
struct SseParser {
    buf: Vec<u8>,
    name: String,
    data: Vec<String>,
}

impl SseParser {
    fn feed(&mut self, chunk: &[u8]) -> ResultType<Vec<SseEvent>> {
        self.buf.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line[..end]);
            let line = line.strip_suffix('\r').unwrap_or(&line);
            if let Some(event) = self.line(line) {
                events.push(event);
            }
        }
        if self.buf.len() > MAX_EVENT_BYTES {
            bail!("event stream line too long");
        }
        let queued: usize = self.data.iter().map(String::len).sum();
        if queued > MAX_EVENT_BYTES {
            bail!("event too large");
        }
        Ok(events)
    }

    fn line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            let name = std::mem::take(&mut self.name);
            let data = std::mem::take(&mut self.data);
            return (!data.is_empty()).then(|| SseEvent {
                name,
                data: data.join("\n"),
            });
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.name = value.to_owned(),
            "data" => self.data.push(value.to_owned()),
            _ => {}
        }
        None
    }
}

/// Reads `/v1/events` until the stream ends or `on_event` breaks. Returns `Ok` only for a
/// stream the server closed or `on_event` stopped.
async fn read_events(
    client: &reqwest::Client,
    base_url: &str,
    mut on_event: impl FnMut(SseEvent) -> ControlFlow<()>,
) -> ResultType<()> {
    let url = format!("{}/v1/events", base_url.trim_end_matches('/'));
    let mut resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .timeout(STREAM_LIFETIME)
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("policy API /v1/events: {}", resp.status());
    }
    let mut parser = SseParser::default();
    loop {
        let Some(chunk) = timeout(IDLE_TIMEOUT, resp.chunk())
            .await
            .map_err(|_| hbb_common::anyhow::anyhow!("event stream idle"))??
        else {
            return Ok(());
        };
        for event in parser.feed(&chunk)? {
            if on_event(event).is_break() {
                return Ok(());
            }
        }
    }
}

fn handle(event: SseEvent) {
    if event.name != "bundle" {
        return;
    }
    let signed = match serde_json::from_str::<SignedBundle>(&event.data) {
        Ok(signed) => signed,
        Err(e) => {
            hbb_common::throttled_log!(LOG_INTERVAL, warn, "zt: unreadable policy bundle: {e}");
            return;
        }
    };
    match policy_store::offer(signed) {
        Ok(Offer::Applied) => hbb_common::log::info!("zt: policy bundle applied"),
        Ok(Offer::Pending { remaining }) => hbb_common::log::info!(
            "zt: policy bundle widens access, active in {}s",
            remaining.as_secs()
        ),
        Ok(Offer::Ignored) => hbb_common::log::trace!("zt: policy bundle not newer"),
        Err(e) => hbb_common::throttled_log!(
            LOG_INTERVAL,
            warn,
            "zt: dropped policy bundle: {e}"
        ),
    }
}

async fn session() -> ResultType<()> {
    let Some(chain) = enroll::device_chain() else {
        bail!("no valid Device certificate");
    };
    let Some(key) = tokio::task::spawn_blocking(|| keys::open(KeyRole::Device)).await?? else {
        bail!("no Device key");
    };
    let key: Arc<dyn ZtKey> = Arc::from(key);
    let client = enroll::mtls_client(chain, key)?;
    read_events(&client, anchors::POLICY_API_URL, |event| {
        handle(event);
        ControlFlow::Continue(())
    })
    .await
}

/// Follows the Policy API for the life of the process. Run it where the Device key is held.
pub async fn run() {
    let mut backoff = MIN_BACKOFF;
    loop {
        if enroll::device_chain().is_none() {
            sleep(ENROLL_POLL).await;
            continue;
        }
        let started = std::time::Instant::now();
        if let Err(e) = session().await {
            hbb_common::throttled_log!(LOG_INTERVAL, warn, "zt: policy sync failed: {e:#}");
        }
        if started.elapsed() >= HEALTHY {
            backoff = MIN_BACKOFF;
        }
        sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(chunks: &[&[u8]]) -> Vec<SseEvent> {
        let mut parser = SseParser::default();
        chunks
            .iter()
            .flat_map(|c| parser.feed(c).unwrap())
            .collect()
    }

    fn event(name: &str, data: &str) -> SseEvent {
        SseEvent {
            name: name.into(),
            data: data.into(),
        }
    }

    #[test]
    fn parses_events_comments_and_multiline_data() {
        let events = parse(&[
            b": ping\n\nevent: bundle\ndata: {\"a\":1}\n\n",
            b"event: bundle\r\ndata: one\r\ndata:two\r\n\r\n",
            b"data: unnamed\n\n",
        ]);
        assert_eq!(
            events,
            [
                event("bundle", "{\"a\":1}"),
                event("bundle", "one\ntwo"),
                event("", "unnamed"),
            ]
        );
    }

    #[test]
    fn handles_events_split_across_chunks() {
        let events = parse(&[b"eve", b"nt: bun", b"dle\nda", b"ta: x\n", b"\n:", b" ping\n\n"]);
        assert_eq!(events, [event("bundle", "x")]);
    }

    #[test]
    fn an_event_without_data_is_not_dispatched() {
        assert!(parse(&[b"event: bundle\n\n"]).is_empty());
        assert_eq!(
            parse(&[b"event: bundle\n\ndata: x\n\n"]),
            [event("", "x")]
        );
    }

    #[test]
    fn refuses_an_endless_line() {
        let mut parser = SseParser::default();
        let big = vec![b'a'; MAX_EVENT_BYTES + 1];
        assert!(parser.feed(&big).is_err());
    }

    // Lab check against a real Policy API; see docs/zt/LAB.md. Needs
    //   ZT_LAB_CHAIN   PEM Device chain (leaf first, then the root)
    //   ZT_LAB_KEY     the Device's P-256 key as PKCS#8 DER
    //   ZT_LAB_ID      the RustDesk ID the Device was registered with
    #[test]
    #[ignore]
    fn lab_receives_and_opens_a_bundle() {
        use ring::{
            rand::SystemRandom,
            signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
        };
        use zt::tls::{self, RemoteSigner, SigAlg};

        #[derive(Debug)]
        struct SoftKey(EcdsaKeyPair);

        impl RemoteSigner for SoftKey {
            fn alg(&self) -> SigAlg {
                SigAlg::EcdsaP256Sha256
            }

            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
                self.0
                    .sign(&SystemRandom::new(), message)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|e| e.to_string())
            }
        }

        let var = |name| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let chain = zt::cert::chain_from_pem(&std::fs::read(var("ZT_LAB_CHAIN")).unwrap())
            .map_err(|e| format!("{e:?}"))
            .unwrap();
        let pkcs8 = std::fs::read(var("ZT_LAB_KEY")).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &pkcs8,
            &SystemRandom::new(),
        )
        .unwrap();
        let id = var("ZT_LAB_ID");

        let config = tls::client_config(chain, Arc::new(SoftKey(key)), anchors::ROOT_FINGERPRINT)
            .unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .use_preconfigured_tls(config)
            .build()
            .unwrap();

        let mut bundle = None;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            read_events(&client, anchors::POLICY_API_URL, |event| {
                println!("event {:?}, {} bytes", event.name, event.data.len());
                if event.name != "bundle" {
                    return ControlFlow::Continue(());
                }
                bundle = Some(serde_json::from_str::<SignedBundle>(&event.data).unwrap());
                ControlFlow::Break(())
            })
            .await
            .unwrap();
        });
        let signed = bundle.expect("the stream ended without a bundle");
        let opened =
            zt::policy::open_bundle(&signed, &anchors::POLICY_PUBLIC_KEY, &id).unwrap();
        println!("opened bundle seq {} for {}: {opened:?}", opened.seq, opened.assistee_id);
    }
}
