// Throwaway lab harness; see Cargo.toml. Commands:
//   pcp                  open or create the Device key, sign, verify, reopen
//   pcp-delete           delete the Device key (scope follows the `client-only` feature)
//   passport [nowindow]  open or create the Operator key and sign twice (Windows Hello prompts)
//   passport-delete      delete the Operator key (prompts)
mod zero_trust;
mod zt_keys;

use sha2::{Digest, Sha256};
use windows::{
    core::{w, HSTRING},
    Security::Credentials::KeyCredentialManager,
    Win32::{
        Foundation::HWND,
        Security::Cryptography::*,
        System::{
            LibraryLoader::GetModuleHandleW,
            WinRT::{RoInitialize, RO_INIT_MULTITHREADED},
        },
        UI::WindowsAndMessaging::*,
    },
};
use zero_trust::keys::ZtKey;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn report(key: &dyn ZtKey, message: &[u8]) -> anyhow::Result<()> {
    println!(
        "role={:?} alg={:?} spki_len={} spki_sha256={}",
        key.role(),
        key.alg(),
        key.spki().len(),
        hex(&Sha256::digest(key.spki()))
    );
    let started = std::time::Instant::now();
    let signature = key.sign(message)?;
    println!(
        "sign took {:?}, signature {} bytes",
        started.elapsed(),
        signature.len()
    );
    zt::transcript::verify_signature(key.spki(), message, &signature)
        .map_err(|e| anyhow::anyhow!("signature does not verify: {e:?}"))?;
    println!("verify_signature: OK");
    let mut tampered = message.to_vec();
    tampered.push(0);
    println!(
        "verify_signature on tampered message rejected: {}",
        zt::transcript::verify_signature(key.spki(), &tampered, &signature).is_err()
    );
    Ok(())
}

fn pcp() -> anyhow::Result<()> {
    println!(
        "scope: {}",
        if zero_trust::anchors::CLIENT_ONLY {
            "user"
        } else {
            "machine"
        }
    );
    let key = match zt_keys::windows_pcp::open()? {
        Some(k) => {
            println!("opened existing Device key");
            k
        }
        None => {
            println!("no Device key, creating");
            zt_keys::windows_pcp::create()?
        }
    };
    report(key.as_ref(), b"m2a-check device message")?;
    let again =
        zt_keys::windows_pcp::open()?.ok_or_else(|| anyhow::anyhow!("reopen found no key"))?;
    println!("reopen spki equal: {}", again.spki() == key.spki());
    if let Err(e) = zt_keys::windows_pcp::create() {
        println!("second create refused: {e}");
    } else {
        println!("second create UNEXPECTEDLY succeeded");
    }
    Ok(())
}

fn pcp_delete() -> anyhow::Result<()> {
    unsafe {
        let mut provider = NCRYPT_PROV_HANDLE::default();
        NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0)?;
        let mut key = NCRYPT_KEY_HANDLE::default();
        let flags = if zero_trust::anchors::CLIENT_ONLY {
            NCRYPT_FLAGS(0)
        } else {
            NCRYPT_MACHINE_KEY_FLAG
        };
        NCryptOpenKey(
            provider,
            &mut key,
            w!("rustdesk-zt-device"),
            CERT_KEY_SPEC(0),
            flags,
        )?;
        NCryptDeleteKey(key, 0)?;
        let _ = NCryptFreeObject(NCRYPT_HANDLE(provider.0));
    }
    println!("deleted Device key");
    Ok(())
}

// A visible top-level window that stands in for the RustDesk window.
fn spawn_window() {
    std::thread::spawn(|| unsafe {
        let hinstance = GetModuleHandleW(None).unwrap_or_default();
        let hwnd = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("STATIC"),
            w!("m2a-check anchor window"),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            100,
            100,
            480,
            160,
            None,
            None,
            Some(hinstance.into()),
            None,
        );
        match hwnd {
            Ok(h) => println!("anchor window created: {:?}", h.0),
            Err(e) => println!("anchor window failed: {e}"),
        }
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, Some(HWND::default()), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
    std::thread::sleep(std::time::Duration::from_secs(2));
}

fn passport(nowindow: bool) -> anyhow::Result<()> {
    if !nowindow {
        spawn_window();
    }
    let key = match zt_keys::windows_passport::open()? {
        Some(k) => {
            println!("opened existing Operator key");
            k
        }
        None => {
            println!("no Operator key, creating (Windows Hello prompt)");
            let started = std::time::Instant::now();
            let k = zt_keys::windows_passport::create()?;
            println!("create took {:?}", started.elapsed());
            k
        }
    };
    report(key.as_ref(), b"m2a-check operator message 1")?;
    let started = std::time::Instant::now();
    let second = key.sign(b"m2a-check operator message 2")?;
    println!(
        "second sign took {:?}, {} bytes",
        started.elapsed(),
        second.len()
    );
    Ok(())
}

fn passport_delete() -> anyhow::Result<()> {
    unsafe { RoInitialize(RO_INIT_MULTITHREADED).ok() };
    KeyCredentialManager::DeleteAsync(&HSTRING::from("rustdesk-zt-operator"))?.get()?;
    println!("deleted Operator key");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("pcp") => pcp(),
        Some("pcp-delete") => pcp_delete(),
        Some("passport") => passport(args.get(2).map(String::as_str) == Some("nowindow")),
        Some("passport-delete") => passport_delete(),
        _ => Err(anyhow::anyhow!(
            "usage: m2a-check pcp|pcp-delete|passport [nowindow]|passport-delete"
        )),
    };
    if let Err(e) = result {
        println!("ERROR: {e:#}");
        std::process::exit(1);
    }
}
