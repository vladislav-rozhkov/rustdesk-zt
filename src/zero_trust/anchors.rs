//! Trust anchors fixed at build time (ADR-0005), so a local admin can't swap them.

pub const ROOT_FINGERPRINT: [u8; 32] = hex32(env!("ZT_ROOT_FINGERPRINT"));
pub const POLICY_PUBLIC_KEY: [u8; 32] = hex32(env!("ZT_POLICY_PUBLIC_KEY"));
pub const POLICY_API_URL: &str = env!("ZT_POLICY_API_URL");
pub const CA_URL: &str = env!("ZT_CA_URL");
/// The MSIX build: no Assistee role, no service, no incoming sessions.
pub const CLIENT_ONLY: bool = is_one(option_env!("ZT_CLIENT_ONLY"));

pub fn cert_anchors() -> zt::cert::Anchors {
    zt::cert::Anchors {
        root_fingerprint: ROOT_FINGERPRINT,
        accept_lab: cfg!(feature = "zt-lab"),
    }
}

// Evaluated at compile time: a malformed value fails the build instead of a running Peer.
const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert!(b.len() == 64, "expected 64 lowercase hex characters");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("expected lowercase hex"),
    }
}

const fn is_one(v: Option<&str>) -> bool {
    matches!(v, Some(s) if s.len() == 1 && s.as_bytes()[0] == b'1')
}
