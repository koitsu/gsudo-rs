//! Checking for elevation and starting an elevated copy of ourselves (the UAC prompt).

use std::ffi::c_void;
use std::path::Path;
use std::ptr::null_mut;

use crate::bail;
use crate::error::Result;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_CANCELLED};
use windows_sys::Win32::Security::GetTokenInformation;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};

use crate::win::{check, wide, wide_os, win32_error, Handle, TOKEN_QUERY};

const TOKEN_ELEVATION_CLASS: i32 = 20; // TokenElevation
const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
const SW_HIDE: i32 = 0;
const SW_SHOWNORMAL: i32 = 1;

/// True when this process runs with a full (elevated) admin token.
pub fn is_elevated() -> Result<bool> {
    let mut token = null_mut();
    check(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
        "OpenProcessToken",
    )?;
    let token = Handle(token);
    let mut elevated: u32 = 0;
    let mut len = 0u32;
    check(
        unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_ELEVATION_CLASS,
                &mut elevated as *mut u32 as *mut c_void,
                std::mem::size_of::<u32>() as u32,
                &mut len,
            )
        },
        "GetTokenInformation(TokenElevation)",
    )?;
    Ok(elevated != 0)
}

/// Starts `exe params` elevated (this is what shows the UAC prompt), with its
/// window hidden unless `hidden` is false (`--debug`). Returns the new process's handle.
pub fn launch_elevated(exe: &Path, params: &str, hidden: bool) -> Result<Handle> {
    let verb = wide("runas");
    let file = wide_os(exe.as_os_str());
    let params = wide(params);

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = if hidden { SW_HIDE } else { SW_SHOWNORMAL };

    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            bail!("The operation was canceled by the user."); // gsudo's message
        }
        return Err(win32_error("ShellExecuteExW(runas)", err));
    }
    if sei.hProcess.is_null() {
        bail!("ShellExecuteExW(runas) did not return a process handle");
    }
    Ok(Handle(sei.hProcess))
}
