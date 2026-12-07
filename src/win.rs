//! Small helpers around raw Win32: owned handles, error formatting, UTF-16 strings,
//! and the few constants we spell out ourselves.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;

use crate::err;
use crate::error::Result;
use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

// Access rights and flags (values from the Windows SDK headers).
pub const SYNCHRONIZE: u32 = 0x0010_0000;
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const PROCESS_SET_INFORMATION: u32 = 0x0200;
pub const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const THREAD_QUERY_LIMITED_INFORMATION: u32 = 0x0800;
pub const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
pub const TOKEN_DUPLICATE: u32 = 0x0002;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_ALL_ACCESS: u32 = 0x000F_01FF;
pub const CREATE_SUSPENDED: u32 = 0x0000_0004;
pub const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
pub const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
pub const STD_INPUT_HANDLE: u32 = -10i32 as u32;
pub const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
pub const STD_ERROR_HANDLE: u32 = -12i32 as u32;

/// An owned kernel handle, closed on drop.
pub struct Handle(pub HANDLE);

impl Handle {
    /// Wraps `h`, or returns the last Win32 error if `h` is null / INVALID_HANDLE_VALUE.
    pub fn new(h: HANDLE, what: &str) -> Result<Handle> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(last_error(what))
        } else {
            Ok(Handle(h))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

pub fn last_error(what: &str) -> crate::error::Error {
    err!("{what}: {}", std::io::Error::last_os_error())
}

pub fn win32_error(what: &str, code: u32) -> crate::error::Error {
    err!("{what}: {}", std::io::Error::from_raw_os_error(code as i32))
}

pub fn check(ok: BOOL, what: &str) -> Result<()> {
    if ok != 0 {
        Ok(())
    } else {
        Err(last_error(what))
    }
}

/// NUL-terminated UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub fn wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string.
///
/// # Safety
/// `p` must point to a valid NUL-terminated UTF-16 string.
pub unsafe fn from_wide_ptr(p: *const u16) -> String {
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// Looks up an export of ntdll.dll (always loaded in every process).
/// `name` must be NUL-terminated, e.g. `b"NtSetInformationProcess\0"`.
pub fn ntdll_proc(name: &'static [u8]) -> Result<unsafe extern "system" fn() -> isize> {
    debug_assert!(name.ends_with(&[0]));
    let module = unsafe { GetModuleHandleW(wide("ntdll.dll").as_ptr()) };
    if module.is_null() {
        return Err(last_error("GetModuleHandleW(ntdll)"));
    }
    unsafe { GetProcAddress(module, name.as_ptr()) }.ok_or_else(|| {
        err!(
            "ntdll.dll has no export {}",
            String::from_utf8_lossy(&name[..name.len() - 1])
        )
    })
}

/// A REG_SZ / REG_EXPAND_SZ registry value (expanded), or None.
pub fn registry_string(root: windows_sys::Win32::System::Registry::HKEY, subkey: &str, value: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ};
    let (k, v) = (wide(subkey), wide(value));
    let mut size = 0u32;
    let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ;
    if unsafe { RegGetValueW(root, k.as_ptr(), v.as_ptr(), flags, null_mut(), null_mut(), &mut size) } != 0 {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2) + 1];
    size = (buf.len() * 2) as u32;
    if unsafe { RegGetValueW(root, k.as_ptr(), v.as_ptr(), flags, null_mut(), buf.as_mut_ptr() as *mut _, &mut size) } != 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

pub fn registry_value_exists(root: windows_sys::Win32::System::Registry::HKEY, subkey: &str, value: &str) -> bool {
    use windows_sys::Win32::System::Registry::{RegGetValueW, RRF_RT_ANY};
    let (k, v) = (wide(subkey), wide(value));
    let mut size = 0u32;
    unsafe { RegGetValueW(root, k.as_ptr(), v.as_ptr(), RRF_RT_ANY, null_mut(), null_mut(), &mut size) == 0 }
}

/// A random-ish u64 for unguessable pipe names (std's RandomState is seeded from the OS RNG).
pub fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.finish()
}
