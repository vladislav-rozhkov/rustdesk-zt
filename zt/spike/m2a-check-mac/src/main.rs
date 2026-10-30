// Throwaway lab harness; see Cargo.toml. Run as root.
//   avail    print zt_se_available()
//   create   create the Device key; on a Mac without a Secure Enclave this must fail with the
//            "no Secure Enclave" error
//   full     (real Apple silicon) create -> reopen -> sign -> verify -> tampered message
//            rejected -> second create refused -> loose-mode file refused -> delete
//   delete   delete the blob
// Set ZT_CHECK_DIR to move the config directory off /var/root/zt-check.
mod zero_trust;
mod zt_keys;

use sha2::{Digest, Sha256};
use zero_trust::keys::{KeyRole, ZtKey};
use zt_keys::macos_se;

extern "C" {
    fn zt_se_available() -> i32;
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn blob_path() -> std::path::PathBuf {
    hbb_common::config::Config::path("zt").join("device-se.key")
}

fn report(key: &dyn ZtKey, message: &[u8]) -> anyhow::Result<()> {
    println!(
        "role={:?} alg={:?} spki_len={} spki_sha256={}",
        key.role(),
        key.alg(),
        key.spki().len(),
        hex(&Sha256::digest(key.spki()))
    );
    let signature = key.sign(message)?;
    println!("signature {} bytes", signature.len());
    zt::transcript::verify_signature(key.spki(), message, &signature)
        .map_err(|e| anyhow::anyhow!("signature does not verify: {e:?}"))?;
    println!("verify_signature: OK");
    let mut tampered = message.to_vec();
    tampered.push(0);
    let rejected = zt::transcript::verify_signature(key.spki(), &tampered, &signature).is_err();
    println!("tampered message rejected: {rejected}");
    anyhow::ensure!(rejected, "tampered message was accepted");
    Ok(())
}

fn full() -> anyhow::Result<()> {
    let key = macos_se::create(KeyRole::Device)?;
    println!("created, blob at {}", blob_path().display());
    report(key.as_ref(), b"m2a-check-mac device message")?;
    let again = macos_se::open(KeyRole::Device)?
        .ok_or_else(|| anyhow::anyhow!("reopen found no key"))?;
    println!("reopen spki equal: {}", again.spki() == key.spki());
    report(again.as_ref(), b"second message after reopen")?;
    match macos_se::create(KeyRole::Device) {
        Ok(_) => anyhow::bail!("second create must be refused"),
        Err(e) => println!("second create refused: {e}"),
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(blob_path(), std::fs::Permissions::from_mode(0o644))?;
    match macos_se::open(KeyRole::Device) {
        Ok(_) => anyhow::bail!("a mode 0644 blob must be refused"),
        Err(e) => println!("loose mode refused: {e}"),
    }
    std::fs::remove_file(blob_path())?;
    println!("deleted");
    Ok(())
}

fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("avail") => println!("zt_se_available() = {}", unsafe { zt_se_available() }),
        Some("create") => match macos_se::create(KeyRole::Device) {
            Ok(_) => println!("created"),
            Err(e) => println!("create failed: {e}"),
        },
        Some("full") => full()?,
        Some("delete") => std::fs::remove_file(blob_path())?,
        _ => println!("usage: m2a-check-mac avail|create|full|delete"),
    }
    Ok(())
}
