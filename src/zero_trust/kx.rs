//! The key-exchange values each proof signs (ADR-0002). The handshake that produces them and the
//! login that needs them run in different functions with nothing passed between them, so the
//! handshake records them under the stream's local address and the login takes them back out.
//! A stale or wrong record only makes a signature fail to verify: the nonce in every transcript
//! is fresh per connection, so it can't make an old proof valid.

use std::{net::SocketAddr, sync::Mutex};

use hbb_common::{lazy_static::lazy_static, tcp::KxTranscript};

/// Connections that finished the key exchange but never logged in leave their record behind.
const MAX_RECORDS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KxRecord {
    pub initiator_pk: Vec<u8>,
    pub responder_pk: Vec<u8>,
    pub advertised: u32,
    pub picked: u32,
}

impl KxRecord {
    pub fn transcript<'a>(
        &'a self,
        assistant_id: &'a str,
        assistee_id: &'a str,
        nonce: &'a [u8; zt::transcript::NONCE_LEN],
    ) -> zt::transcript::Transcript<'a> {
        zt::transcript::Transcript {
            assistant_id,
            assistee_id,
            nonce,
            assistant_kx_pk: &self.initiator_pk,
            assistee_kx_pk: &self.responder_pk,
            kx_advertised: self.advertised,
            kx_picked: self.picked,
        }
    }
}

lazy_static! {
    static ref RECORDS: Mutex<Vec<(SocketAddr, KxRecord)>> = Default::default();
}

pub fn record(local_addr: SocketAddr, t: &KxTranscript) {
    let rec = KxRecord {
        initiator_pk: t.initiator_pk.to_vec(),
        responder_pk: t.responder_pk.to_vec(),
        advertised: t.advertised,
        picked: t.picked,
    };
    let mut records = RECORDS.lock().unwrap();
    records.retain(|(addr, _)| *addr != local_addr);
    if records.len() >= MAX_RECORDS {
        records.remove(0);
    }
    records.push((local_addr, rec));
}

pub fn take(local_addr: SocketAddr) -> Option<KxRecord> {
    let mut records = RECORDS.lock().unwrap();
    let i = records.iter().position(|(addr, _)| *addr == local_addr)?;
    Some(records.remove(i).1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(pk: &[u8]) -> KxTranscript<'_> {
        KxTranscript {
            initiator_pk: pk,
            responder_pk: pk,
            advertised: 1,
            picked: 1,
        }
    }

    #[test]
    fn a_record_is_taken_once_and_replaced_by_a_newer_one() {
        let addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        record(addr, &t(&[1; 32]));
        record(addr, &t(&[2; 32]));
        assert_eq!(take(addr).unwrap().initiator_pk, vec![2; 32]);
        assert_eq!(take(addr), None);
    }
}
