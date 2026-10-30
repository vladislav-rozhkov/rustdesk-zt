// Throwaway: shows the Windows Hello consent prompt owned by a visible top-level window, the same
// call src/platform/zt_consent.rs makes. Prints the outcome to stdout.
use std::sync::mpsc;
use windows_future::IAsyncOperation;
use windows::{
    core::{factory, w, HSTRING},
    Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    },
    Win32::{
        Foundation::HWND,
        System::{
            LibraryLoader::GetModuleHandleW,
            WinRT::{IUserConsentVerifierInterop, RoInitialize, RO_INIT_MULTITHREADED},
        },
        UI::WindowsAndMessaging::{
            CreateWindowExW, DispatchMessageW, PeekMessageW, ShowWindow, TranslateMessage, MSG,
            PM_REMOVE, SW_SHOW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
        },
    },
};

fn ask(raw: usize) -> Result<String, String> {
    let e = |e: windows::core::Error| e.to_string();
    let availability = UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|o| o.get())
        .map_err(e)?;
    println!("availability {}", availability.0);
    if availability != UserConsentVerifierAvailability::Available {
        return Err(format!("not available: {}", availability.0));
    }
    let interop =
        factory::<UserConsentVerifier, IUserConsentVerifierInterop>().map_err(e)?;
    let op: IAsyncOperation<UserConsentVerificationResult> = unsafe {
        interop.RequestVerificationForWindowAsync(
            HWND(raw as *mut _),
            &HSTRING::from("Spike: approve this remote session"),
        )
    }
    .map_err(e)?;
    let result = op.get().map_err(e)?;
    Ok(format!("result code {}", result.0))
}

fn main() {
    let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
    let hmod = unsafe { GetModuleHandleW(None) }.unwrap();
    let hwnd = unsafe {
        CreateWindowExW(
            Default::default(),
            w!("STATIC"),
            w!("consent spike owner"),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            200,
            200,
            400,
            200,
            None,
            None,
            Some(hmod.into()),
            None,
        )
    }
    .unwrap();
    let _ = unsafe { ShowWindow(hwnd, SW_SHOW) };
    println!("owner window {:?}", hwnd.0);

    let raw = hwnd.0 as usize;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        let _ = tx.send(ask(raw));
    });
    let mut msg = MSG::default();
    loop {
        while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        if let Ok(r) = rx.try_recv() {
            println!("result: {:?}", r);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
