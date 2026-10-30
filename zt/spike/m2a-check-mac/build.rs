// Same swiftc step as the root build.rs (build_zt_se), against the same Swift file.
use std::{env, path::PathBuf, process::Command};

fn main() {
    let file = "../../../src/platform/zt_keys/macos_se.swift";
    println!("cargo:rerun-if-changed={file}");
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        _ => "x86_64",
    };
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let status = Command::new("swiftc")
        .args(["-emit-library", "-static", "-module-name", "zt_se", "-parse-as-library", "-O"])
        .args(["-target", &format!("{arch}-apple-macos10.15"), file, "-o"])
        .arg(out_dir.join("libzt_se.a"))
        .status();
    assert!(matches!(status, Ok(s) if s.success()), "swiftc failed: {status:?}");
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=zt_se");
    for f in ["CryptoKit", "Security", "Foundation"] {
        println!("cargo:rustc-link-lib=framework={f}");
    }
    let xcrun = |args: &[&str]| {
        Command::new("xcrun")
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    };
    if let Some(sdk) = xcrun(&["--show-sdk-path"]) {
        println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    }
    if let Some(swiftc) = xcrun(&["--find", "swiftc"]) {
        if let Some(bin) = std::path::Path::new(&swiftc).parent() {
            println!(
                "cargo:rustc-link-search=native={}",
                bin.join("../lib/swift/macosx").display()
            );
        }
    }
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}
