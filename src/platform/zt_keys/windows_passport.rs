//! Operator key: a Windows Hello (Passport) RSA-2048 key. Every signature shows a Windows Hello
//! prompt, which is anchored to a RustDesk window so it does not open behind other windows.

use super::encoding::check_rsa2048_spki;
use crate::zero_trust::keys::{KeyAlg, KeyRole, ZtKey};
use hbb_common::{anyhow::anyhow, bail, log, ResultType};
use std::ffi::c_void;
use windows::{
    core::{factory, IInspectable_Vtbl, IUnknown, Interface, BOOL, GUID, HRESULT, HSTRING},
    Security::{
        Credentials::{
            KeyCredential, KeyCredentialCreationOption, KeyCredentialManager,
            KeyCredentialOperationResult, KeyCredentialRetrievalResult, KeyCredentialStatus,
        },
        Cryptography::{Core::CryptographicPublicKeyBlobType, CryptographicBuffer},
    },
    Storage::Streams::IBuffer,
    Win32::{
        Foundation::{HWND, LPARAM},
        System::{
            Threading::GetCurrentProcessId,
            WinRT::{RoInitialize, RO_INIT_MULTITHREADED},
        },
        UI::WindowsAndMessaging::{
            EnumWindows, GetForegroundWindow, GetWindow, GetWindowThreadProcessId, IsWindow,
            IsWindowVisible, GW_OWNER,
        },
    },
    UI::WindowId,
};
use windows_future::IAsyncOperation;

const CREDENTIAL: &str = "rustdesk-zt-operator";

// Windows.Security.Credentials interfaces added in Windows 11 that the `windows` crate does not
// bind. Ids and signatures from windows.security.credentials.idl in the Windows SDK.
#[repr(transparent)]
#[derive(Clone)]
struct IKeyCredentialManagerCreateWithWindowStatics(IUnknown);

#[repr(C)]
struct IKeyCredentialManagerCreateWithWindowStatics_Vtbl {
    base__: IInspectable_Vtbl,
    request_create_for_window_async: unsafe extern "system" fn(
        this: *mut c_void,
        window: WindowId,
        name: *mut c_void,
        option: KeyCredentialCreationOption,
        operation: *mut *mut c_void,
    ) -> HRESULT,
}

unsafe impl Interface for IKeyCredentialManagerCreateWithWindowStatics {
    type Vtable = IKeyCredentialManagerCreateWithWindowStatics_Vtbl;
    const IID: GUID = GUID::from_u128(0x30B1B9C9_61EF_43E8_88AC_CC433B38D1A6);
}

#[repr(transparent)]
#[derive(Clone)]
struct IKeyCredentialWithWindow(IUnknown);

#[repr(C)]
struct IKeyCredentialWithWindow_Vtbl {
    base__: IInspectable_Vtbl,
    request_sign_for_window_async: unsafe extern "system" fn(
        this: *mut c_void,
        window: WindowId,
        data: *mut c_void,
        operation: *mut *mut c_void,
    ) -> HRESULT,
}

unsafe impl Interface for IKeyCredentialWithWindow {
    type Vtable = IKeyCredentialWithWindow_Vtbl;
    const IID: GUID = GUID::from_u128(0x050DEB3B_B19C_4635_9DF6_5650D66C62B1);
}

pub struct PassportKey {
    spki: Vec<u8>,
}

pub(crate) fn werr(what: &str, e: windows::core::Error) -> hbb_common::anyhow::Error {
    anyhow!("{what} failed: 0x{:08X} {}", e.code().0 as u32, e.message())
}

pub(crate) fn init_winrt() {
    // Ignored on purpose: S_FALSE or a different apartment already set up on this thread is fine.
    let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
}

unsafe extern "system" fn first_own_window(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, Some(&mut pid));
    if pid == GetCurrentProcessId()
        && IsWindowVisible(hwnd).as_bool()
        && GetWindow(hwnd, GW_OWNER).is_err()
    {
        *(lparam.0 as *mut HWND) = hwnd;
        return BOOL(0);
    }
    BOOL(1)
}

// The foreground window when it is ours, else any visible top-level RustDesk window, else
// whatever is in front.
pub(crate) fn anchor_window() -> Option<WindowId> {
    let foreground = unsafe { GetForegroundWindow() };
    let mut pid = 0u32;
    if !foreground.is_invalid() {
        unsafe { GetWindowThreadProcessId(foreground, Some(&mut pid)) };
    }
    let mut hwnd = foreground;
    if pid != unsafe { GetCurrentProcessId() } {
        let mut own = HWND::default();
        let _ = unsafe {
            EnumWindows(
                Some(first_own_window),
                LPARAM(&mut own as *mut HWND as isize),
            )
        };
        if !own.is_invalid() {
            hwnd = own;
        }
    }
    if hwnd.is_invalid() || !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
        return None;
    }
    Some(WindowId {
        Value: hwnd.0 as usize as u64,
    })
}

fn check_status(what: &str, status: KeyCredentialStatus) -> ResultType<()> {
    match status {
        KeyCredentialStatus::Success => Ok(()),
        KeyCredentialStatus::UserCanceled => bail!("{what}: cancelled by the user"),
        s => bail!("{what}: Windows Hello returned status {}", s.0),
    }
}

fn buffer_bytes(buffer: &IBuffer) -> ResultType<Vec<u8>> {
    let mut bytes = windows::core::Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(buffer, &mut bytes)
        .map_err(|e| werr("reading a buffer", e))?;
    Ok(bytes.to_vec())
}

fn credential_spki(credential: &KeyCredential) -> ResultType<Vec<u8>> {
    let spki = credential
        .RetrievePublicKeyWithBlobType(CryptographicPublicKeyBlobType::X509SubjectPublicKeyInfo)
        .map_err(|e| werr("reading the Operator public key", e))?;
    let spki = buffer_bytes(&spki)?;
    check_rsa2048_spki(&spki)?;
    Ok(spki)
}

fn open_credential() -> ResultType<Option<KeyCredential>> {
    init_winrt();
    let result = KeyCredentialManager::OpenAsync(&HSTRING::from(CREDENTIAL))
        .and_then(|op| op.get())
        .map_err(|e| werr("opening the Operator key", e))?;
    match result
        .Status()
        .map_err(|e| werr("opening the Operator key", e))?
    {
        KeyCredentialStatus::NotFound => Ok(None),
        s => {
            check_status("opening the Operator key", s)?;
            Ok(Some(
                result
                    .Credential()
                    .map_err(|e| werr("opening the Operator key", e))?,
            ))
        }
    }
}

pub fn open() -> ResultType<Option<Box<dyn ZtKey>>> {
    match open_credential()? {
        Some(credential) => Ok(Some(Box::new(PassportKey {
            spki: credential_spki(&credential)?,
        }))),
        None => Ok(None),
    }
}

pub fn create() -> ResultType<Box<dyn ZtKey>> {
    init_winrt();
    if !KeyCredentialManager::IsSupportedAsync()
        .and_then(|op| op.get())
        .map_err(|e| werr("checking Windows Hello", e))?
    {
        bail!("Windows Hello is not set up on this device; the Operator key requires it");
    }
    let name = HSTRING::from(CREDENTIAL);
    let option = KeyCredentialCreationOption::FailIfExists;
    let operation = match anchor_window().and_then(|w| create_for_window(w, &name, option)) {
        Some(op) => op,
        None => KeyCredentialManager::RequestCreateAsync(&name, option)
            .map_err(|e| werr("creating the Operator key", e))?,
    };
    let result = operation
        .get()
        .map_err(|e| werr("creating the Operator key", e))?;
    check_status(
        "creating the Operator key",
        result
            .Status()
            .map_err(|e| werr("creating the Operator key", e))?,
    )?;
    let credential = result
        .Credential()
        .map_err(|e| werr("creating the Operator key", e))?;
    log::info!("created Windows Hello Operator key");
    Ok(Box::new(PassportKey {
        spki: credential_spki(&credential)?,
    }))
}

// None when this Windows build lacks the window-anchored API.
fn create_for_window(
    window: WindowId,
    name: &HSTRING,
    option: KeyCredentialCreationOption,
) -> Option<IAsyncOperation<KeyCredentialRetrievalResult>> {
    let statics =
        factory::<KeyCredentialManager, IKeyCredentialManagerCreateWithWindowStatics>().ok()?;
    let mut operation = std::ptr::null_mut();
    let name_abi = unsafe { std::mem::transmute_copy::<HSTRING, *mut c_void>(name) };
    unsafe {
        (Interface::vtable(&statics).request_create_for_window_async)(
            Interface::as_raw(&statics),
            window,
            name_abi,
            option,
            &mut operation,
        )
    }
    .ok()
    .ok()?;
    Some(unsafe { IAsyncOperation::from_raw(operation) })
}

fn sign_for_window(
    credential: &KeyCredential,
    window: WindowId,
    data: &IBuffer,
) -> Option<IAsyncOperation<KeyCredentialOperationResult>> {
    let with_window = credential.cast::<IKeyCredentialWithWindow>().ok()?;
    let mut operation = std::ptr::null_mut();
    let data_abi = unsafe { std::mem::transmute_copy::<IBuffer, *mut c_void>(data) };
    unsafe {
        (Interface::vtable(&with_window).request_sign_for_window_async)(
            Interface::as_raw(&with_window),
            window,
            data_abi,
            &mut operation,
        )
    }
    .ok()
    .ok()?;
    Some(unsafe { IAsyncOperation::from_raw(operation) })
}

impl ZtKey for PassportKey {
    fn role(&self) -> KeyRole {
        KeyRole::Operator
    }

    fn alg(&self) -> KeyAlg {
        KeyAlg::RsaPkcs1Sha256
    }

    fn spki(&self) -> &[u8] {
        &self.spki
    }

    fn sign(&self, message: &[u8]) -> ResultType<Vec<u8>> {
        let credential =
            open_credential()?.ok_or_else(|| anyhow!("the Operator key no longer exists"))?;
        if credential_spki(&credential)? != self.spki {
            bail!("the Operator key changed");
        }
        let data = CryptographicBuffer::CreateFromByteArray(message)
            .map_err(|e| werr("preparing the message", e))?;
        let operation = match anchor_window().and_then(|w| sign_for_window(&credential, w, &data)) {
            Some(op) => op,
            None => credential
                .RequestSignAsync(&data)
                .map_err(|e| werr("signing with the Operator key", e))?,
        };
        let result = operation
            .get()
            .map_err(|e| werr("signing with the Operator key", e))?;
        check_status(
            "signing with the Operator key",
            result
                .Status()
                .map_err(|e| werr("signing with the Operator key", e))?,
        )?;
        buffer_bytes(
            &result
                .Result()
                .map_err(|e| werr("signing with the Operator key", e))?,
        )
    }
}
