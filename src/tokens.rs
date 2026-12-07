//! Tokens for `-s` (SYSTEM), `--ti` (TrustedInstaller) and `-i` (integrity levels),
//! and identity checks.
//!
//! Ported from gsudo (src/gsudo/Tokens/TokenProvider.cs, Tokens/TokenSwitcher.cs,
//! Helpers/ProcessFactory.cs, Commands/RunCommand.cs):
//! * SYSTEM token: a duplicate of winlogon's token (`CreateFromSystemAccount`).
//! * TrustedInstaller token: the token of TrustedInstaller.exe, after starting the
//!   service with `sc start TrustedInstaller` if needed (`StartAsTrustedInstaller`).
//! * Swapping a token that isn't a copy of our own needs SeAssignPrimaryTokenPrivilege,
//!   so it's done while impersonating SYSTEM with SeAssignPrimaryTokenPrivilege,
//!   SeTcbPrivilege and SeIncreaseQuotaPrivilege enabled (`ReplaceProcessToken`).

use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use crate::bail;
use crate::error::{Context, Result};
use windows_sys::Win32::Foundation::{LocalFree, HANDLE, LUID};
use windows_sys::Win32::Security::AppLocker::{SaferCloseLevel, SaferComputeTokenFromLevel, SaferCreateLevel};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount,
    GetTokenInformation, ImpersonateLoggedOnUser, LookupPrivilegeValueW, RevertToSelf,
    SetTokenInformation, SAFER_LEVEL_HANDLE, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL, TOKEN_PRIVILEGES,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

use crate::args::{il, Args};
use crate::win::{check, from_wide_ptr, wide, Handle, PROCESS_QUERY_INFORMATION, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY};

pub const SYSTEM_SID: &str = "S-1-5-18";
/// NT SERVICE\TrustedInstaller (gsudo's `Constants.TI_SID`).
pub const TRUSTED_INSTALLER_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
const SE_GROUP_ENABLED: u32 = 0x4;

const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const SECURITY_IMPERSONATION: i32 = 2;
const TOKEN_PRIMARY: i32 = 1;
const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
const TOKEN_ADJUST_GROUPS: u32 = 0x0040;
const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
const TOKEN_LINKED_TOKEN_CLASS: i32 = 19;
const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
const TOKEN_USER_CLASS: i32 = 1;
const TOKEN_GROUPS_CLASS: i32 = 2;
const TOKEN_SESSION_ID_CLASS: i32 = 12;
const TOKEN_INTEGRITY_LEVEL_CLASS: i32 = 25;

// ------------------------------------------------------------------ identity

/// Who this process is running as.
pub struct Identity {
    pub user_sid: String,
    pub group_sids: Vec<String>,
    pub enabled_group_sids: Vec<String>,
    pub integrity_rid: u32,
}

impl Identity {
    pub fn is_system(&self) -> bool {
        self.user_sid == SYSTEM_SID
    }
    pub fn is_trusted_installer(&self) -> bool {
        self.group_sids.iter().any(|s| s == TRUSTED_INSTALLER_SID)
    }

    /// gsudo's `SecurityHelper.IsAdministrator` (an *enabled* Administrators group).
    pub fn is_administrator(&self) -> bool {
        self.enabled_group_sids.iter().any(|s| s == ADMINISTRATORS_SID)
    }

    /// gsudo's `RunCommand.IsRunningAsDesiredUser`.
    pub fn is_running_as_desired_user(&self, a: &Args) -> bool {
        if a.trusted_installer && !self.is_trusted_installer() {
            return false;
        }
        if a.run_as_system && !self.is_system() {
            return false;
        }
        a.integrity_level() == self.integrity_rid
    }

    /// gsudo's `RunCommand.IsElevationRequired`.
    pub fn is_elevation_required(&self, a: &Args) -> bool {
        if a.trusted_installer && !self.is_trusted_installer() {
            return true;
        }
        if a.run_as_system && !self.is_system() {
            return true;
        }
        let level = a.integrity_level();
        level == il::MEDIUM_RESTRICTED || level > self.integrity_rid
    }
}

pub fn current_identity() -> Result<Identity> {
    let mut token = null_mut();
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }, "OpenProcessToken")?;
    let token = Handle(token);

    let user = token_information(&token, TOKEN_USER_CLASS)?;
    // TOKEN_USER starts with a SID_AND_ATTRIBUTES.
    let user_sid = unsafe { sid_to_string((*(user.as_ptr() as *const SID_AND_ATTRIBUTES)).Sid)? };

    let groups = token_information(&token, TOKEN_GROUPS_CLASS)?;
    let mut group_sids = Vec::new();
    let mut enabled_group_sids = Vec::new();
    unsafe {
        let tg = groups.as_ptr() as *const TOKEN_GROUPS;
        let first = std::ptr::addr_of!((*tg).Groups) as *const SID_AND_ATTRIBUTES;
        for i in 0..(*tg).GroupCount as usize {
            let g = &*first.add(i);
            let sid = sid_to_string(g.Sid)?;
            if g.Attributes & SE_GROUP_ENABLED != 0 {
                enabled_group_sids.push(sid.clone());
            }
            group_sids.push(sid);
        }
    }

    let label = token_information(&token, TOKEN_INTEGRITY_LEVEL_CLASS)?;
    let integrity_rid = unsafe {
        // TOKEN_MANDATORY_LABEL is a SID_AND_ATTRIBUTES; the level is the SID's last sub-authority.
        let sid = (*(label.as_ptr() as *const SID_AND_ATTRIBUTES)).Sid;
        let count = *GetSidSubAuthorityCount(sid) as u32;
        *GetSidSubAuthority(sid, count - 1)
    };

    Ok(Identity { user_sid, group_sids, enabled_group_sids, integrity_rid })
}

/// GetTokenInformation into an 8-byte-aligned buffer.
fn token_information(token: &Handle, class: i32) -> Result<Vec<u64>> {
    let mut len = 0u32;
    unsafe { GetTokenInformation(token.0, class, null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(crate::win::last_error("GetTokenInformation(size)"));
    }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    check(
        unsafe { GetTokenInformation(token.0, class, buf.as_mut_ptr() as *mut c_void, len, &mut len) },
        "GetTokenInformation",
    )?;
    Ok(buf)
}

unsafe fn sid_to_string(sid: *mut c_void) -> Result<String> {
    let mut s = null_mut();
    check(ConvertSidToStringSidW(sid, &mut s), "ConvertSidToStringSidW")?;
    let out = from_wide_ptr(s);
    LocalFree(s as *mut c_void);
    Ok(out)
}

// ------------------------------------------------------------------ processes

/// PIDs of running processes whose exe name matches (case-insensitive).
pub fn find_processes(exe_name: &str) -> Vec<u32> {
    const TH32CS_SNAPPROCESS: u32 = 0x2;
    let mut out = Vec::new();
    let Ok(snap) = Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }, "snapshot") else {
        return out;
    };
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap.0, &mut entry) };
    while ok != 0 {
        let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
        if String::from_utf16_lossy(&entry.szExeFile[..len]).eq_ignore_ascii_case(exe_name) {
            out.push(entry.th32ProcessID);
        }
        ok = unsafe { Process32NextW(snap.0, &mut entry) };
    }
    out
}

pub fn process_session_id(pid: u32) -> Result<u32> {
    let mut session = 0u32;
    check(unsafe { ProcessIdToSessionId(pid, &mut session) }, "ProcessIdToSessionId")?;
    Ok(session)
}

// ------------------------------------------------------------------ tokens

/// gsudo's `TokenProvider.CreateFromProcessToken`: a primary-token duplicate of
/// another process's token.
fn token_from_process(pid: u32) -> Result<Handle> {
    let mut process = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid) };
    if process.is_null() {
        // Fallback (not in gsudo): administrators may need SeDebugPrivilege for this.
        enable_own_privilege("SeDebugPrivilege");
        process = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, 0, pid) };
    }
    let process = Handle::new(process, &format!("OpenProcess({pid})"))?;

    let mut token = null_mut();
    check(unsafe { OpenProcessToken(process.0, MAXIMUM_ALLOWED, &mut token) }, "OpenProcessToken")?;
    let token = Handle(token);
    duplicate_primary(&token)
}

fn duplicate_primary(token: &Handle) -> Result<Handle> {
    let mut dup = null_mut();
    check(
        unsafe { DuplicateTokenEx(token.0, MAXIMUM_ALLOWED, null(), SECURITY_IMPERSONATION, TOKEN_PRIMARY, &mut dup) },
        "DuplicateTokenEx",
    )?;
    Ok(Handle(dup))
}

/// gsudo's `TokenProvider.CreateFromSystemAccount`: winlogon's token.
/// gsudo takes the first winlogon; this prefers the one in `session`, so the
/// token belongs to the same session as the console (only differs when several
/// users are signed in).
pub fn system_token(session: u32) -> Result<Handle> {
    let pids = find_processes("winlogon.exe");
    let pid = pids
        .iter()
        .copied()
        .find(|&p| process_session_id(p).ok() == Some(session))
        .or_else(|| pids.first().copied())
        .context("winlogon.exe is not running")?;
    token_from_process(pid).context("getting the SYSTEM token from winlogon.exe")
}

/// gsudo's `ProcessFactory.EnsureTrustedInstallerServiceIsRunning` plus the wait
/// for TrustedInstaller.exe in `StartAsTrustedInstaller`. Returns its PID.
pub fn start_trusted_installer() -> Result<u32> {
    const START_TIMEOUT: Duration = Duration::from_millis(10_000);
    const WAIT_TIMEOUT: Duration = Duration::from_millis(10_000);
    const POLL: Duration = Duration::from_millis(500);
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    if find_processes("TrustedInstaller.exe").is_empty() {
        // gsudo runs `sc start TrustedInstaller`. Use sc.exe's full path rather than
        // a PATH lookup, since this runs elevated.
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        if let Ok(mut sc) = std::process::Command::new(format!(r"{system_root}\System32\sc.exe"))
            .args(["start", "TrustedInstaller"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        {
            let started = Instant::now();
            while sc.try_wait().ok().flatten().is_none() && started.elapsed() < START_TIMEOUT {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let started = Instant::now();
    loop {
        if let Some(&pid) = find_processes("TrustedInstaller.exe").first() {
            return Ok(pid);
        }
        if started.elapsed() >= WAIT_TIMEOUT {
            bail!("TrustedInstaller process not found after attempting to start the service.");
        }
        std::thread::sleep(POLL);
    }
}

/// The TrustedInstaller token, moved into `session`. Must be called while
/// impersonating SYSTEM (with SeTcbPrivilege enabled).
///
/// gsudo starts its helper with this token via CreateProcessWithTokenW, which
/// puts the helper in the caller's session, then uses the helper's own token.
/// TrustedInstaller.exe itself runs in session 0, so setting the session here
/// gives the same result.
pub fn trusted_installer_token(ti_pid: u32, session: u32) -> Result<Handle> {
    let token = token_from_process(ti_pid).context("getting the TrustedInstaller token")?;
    check(
        unsafe {
            SetTokenInformation(
                token.0,
                TOKEN_SESSION_ID_CLASS,
                &session as *const u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
            )
        },
        "SetTokenInformation(TokenSessionId)",
    )?;
    Ok(token)
}

/// gsudo's `TokenProvider.EnablePrivilege(..., throwOnFailure: false)`.
pub fn enable_privilege(token: &Handle, name: &str) {
    let mut luid = LUID { LowPart: 0, HighPart: 0 };
    let n = wide(name);
    if unsafe { LookupPrivilegeValueW(null(), n.as_ptr(), &mut luid) } == 0 {
        return;
    }
    let mut tp: TOKEN_PRIVILEGES = unsafe { std::mem::zeroed() };
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    unsafe { AdjustTokenPrivileges(token.0, 0, &tp, 0, null_mut(), null_mut()) };
}

fn enable_own_privilege(name: &str) {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } != 0 {
        enable_privilege(&Handle(token), name);
    }
}

/// gsudo's `TokenProvider.CreateFromCurrentProcessToken`: a primary copy of our own token.
pub fn current_process_token() -> Result<Handle> {
    let mut token = null_mut();
    check(
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_GROUPS,
                &mut token,
            )
        },
        "OpenProcessToken",
    )?;
    duplicate_primary(&Handle(token))
}

/// gsudo's `TokenProvider.GetLinkedToken`: the other half of a UAC split
/// token (for an elevated admin: the non-elevated one).
pub fn linked_token(token: &Handle) -> Result<Handle> {
    let mut linked: HANDLE = null_mut();
    let mut len = 0u32;
    check(
        unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_LINKED_TOKEN_CLASS,
                &mut linked as *mut HANDLE as *mut c_void,
                std::mem::size_of::<HANDLE>() as u32,
                &mut len,
            )
        },
        "GetTokenInformation(TokenLinkedToken)",
    )?;
    duplicate_primary(&Handle(linked))
}

/// gsudo's `TokenProvider.SetIntegrity`.
pub fn set_integrity(token: &Handle, rid: u32) -> Result<()> {
    const SE_GROUP_INTEGRITY: u32 = 0x20;
    let s = wide(&format!("S-1-16-{rid}"));
    let mut sid = null_mut();
    check(unsafe { ConvertStringSidToSidW(s.as_ptr(), &mut sid) }, "ConvertStringSidToSidW")?;
    let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: sid, Attributes: SE_GROUP_INTEGRITY } };
    let result = check(
        unsafe {
            SetTokenInformation(
                token.0,
                TOKEN_INTEGRITY_LEVEL_CLASS,
                &label as *const TOKEN_MANDATORY_LABEL as *const c_void,
                std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(sid),
            )
        },
        "SetTokenInformation(TokenIntegrityLevel)",
    );
    unsafe { LocalFree(sid) };
    result
}

/// Safer API levels (gsudo's `TokensApi.SaferLevels`).
pub mod safer {
    pub const UNTRUSTED: u32 = 0x1000;
    pub const CONSTRAINED: u32 = 0x10000;
    pub const NORMAL_USER: u32 = 0x20000;
    pub const FULLY_TRUSTED: u32 = 0x40000;
}

/// gsudo's `IntegrityLevel.ToSaferLevel`.
pub fn safer_level_for(rid: u32) -> u32 {
    if rid >= il::HIGH {
        safer::FULLY_TRUSTED
    } else if rid >= il::MEDIUM {
        safer::NORMAL_USER
    } else if rid >= il::LOW {
        safer::CONSTRAINED
    } else {
        safer::UNTRUSTED
    }
}

/// gsudo's `TokenProvider.CreateFromSaferApi`: a restricted copy of our token.
pub fn safer_token(level: u32) -> Result<Handle> {
    const SAFER_SCOPEID_USER: u32 = 2;
    const SAFER_LEVEL_OPEN: u32 = 1;
    let mut level_handle: SAFER_LEVEL_HANDLE = null_mut();
    check(
        unsafe { SaferCreateLevel(SAFER_SCOPEID_USER, level, SAFER_LEVEL_OPEN, &mut level_handle, null_mut()) },
        "SaferCreateLevel",
    )?;
    let mut token = null_mut();
    let ok = unsafe { SaferComputeTokenFromLevel(level_handle, null_mut(), &mut token, 0, null_mut()) };
    let result = check(ok, "SaferComputeTokenFromLevel");
    unsafe { SaferCloseLevel(level_handle) };
    result.map(|_| Handle(token))
}

/// Runs `f` while impersonating SYSTEM (winlogon's token) with `privileges`
/// enabled, like gsudo's `TokenProvider.CreateFromSystemAccount()
/// .EnablePrivilege(...).Impersonate(...)`.
pub fn as_system<T>(privileges: &[&str], f: impl FnOnce() -> Result<T>) -> Result<T> {
    let system = system_token(process_session_id(std::process::id())?)?;
    for p in privileges {
        enable_privilege(&system, p);
    }
    let _impersonation = Impersonation::start(&system).context("impersonating SYSTEM")?;
    f()
}

/// gsudo's `TokenProvider.CreateUnelevated`, used by the elevated helper for
/// `-i Medium` / `-i MediumPlus`: the user's non-elevated token at `level`.
pub fn create_unelevated(level: u32) -> Result<Handle> {
    let me = current_identity()?;
    if !me.is_administrator() {
        return current_process_token();
    }
    if me.is_system() {
        // The desktop shell's (explorer's) token.
        let hwnd = unsafe { GetShellWindow() };
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
        return token_from_process(pid);
    }
    let attempt = as_system(&["SeAssignPrimaryTokenPrivilege"], || {
        let token = linked_token(&current_process_token()?)?;
        set_integrity(&token, level)?;
        Ok(token)
    });
    match attempt {
        Ok(token) => Ok(token),
        Err(e) => {
            crate::log::log(
                crate::log::LogLevel::Warning,
                format!("Unable to get unelevated token, will try SaferApi Token. {e:#}"),
            );
            safer_token(safer::NORMAL_USER)
        }
    }
}
/// Impersonates `token` on this thread until dropped (gsudo's `TokenProvider.Impersonate`).
pub struct Impersonation(());

impl Impersonation {
    pub fn start(token: &Handle) -> Result<Impersonation> {
        check(unsafe { ImpersonateLoggedOnUser(token.0) }, "ImpersonateLoggedOnUser")?;
        Ok(Impersonation(()))
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        unsafe { RevertToSelf() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(user: &str, groups: &[&str], rid: u32) -> Identity {
        let g: Vec<String> = groups.iter().map(|s| s.to_string()).collect();
        Identity { user_sid: user.into(), group_sids: g.clone(), enabled_group_sids: g, integrity_rid: rid }
    }

    fn args(system: bool, ti: bool, integrity: Option<u32>) -> Args {
        Args { run_as_system: system || ti, trusted_installer: ti, integrity, ..Default::default() }
    }

    #[test]
    fn desired_user_and_elevation_like_gsudo() {
        let medium = id("S-1-5-21-1", &[], il::MEDIUM);
        let admin = id("S-1-5-21-1", &[ADMINISTRATORS_SID], il::HIGH);
        let system = id(SYSTEM_SID, &[], il::SYSTEM);
        let ti = id(SYSTEM_SID, &[TRUSTED_INSTALLER_SID], il::SYSTEM);
        let (plain, s, t) = (args(false, false, None), args(true, false, None), args(false, true, None));

        assert!(medium.is_elevation_required(&plain));
        assert!(!admin.is_elevation_required(&plain));
        assert!(admin.is_running_as_desired_user(&plain));
        assert!(admin.is_elevation_required(&s));
        assert!(!system.is_elevation_required(&s));
        assert!(system.is_running_as_desired_user(&s));
        assert!(system.is_elevation_required(&t));
        assert!(!ti.is_elevation_required(&t));
        assert!(ti.is_running_as_desired_user(&t));
        // SYSTEM running plain gsudo: no elevation needed, but not "the desired user".
        assert!(!system.is_elevation_required(&plain));
        assert!(!system.is_running_as_desired_user(&plain));

        // -i
        assert!(!medium.is_elevation_required(&args(false, false, Some(il::LOW))));
        assert!(medium.is_running_as_desired_user(&args(false, false, Some(il::MEDIUM))));
        assert!(medium.is_elevation_required(&args(false, false, Some(il::MEDIUM_PLUS))));
        assert!(medium.is_elevation_required(&args(false, false, Some(il::MEDIUM_RESTRICTED))));
        assert!(!admin.is_elevation_required(&args(false, false, Some(il::MEDIUM))));
        assert!(admin.is_administrator() && !medium.is_administrator());
    }

    #[test]
    fn safer_levels() {
        assert_eq!(safer_level_for(0), safer::UNTRUSTED);
        assert_eq!(safer_level_for(il::LOW), safer::CONSTRAINED);
        assert_eq!(safer_level_for(il::MEDIUM_PLUS), safer::NORMAL_USER);
        assert_eq!(safer_level_for(il::SYSTEM), safer::FULLY_TRUSTED);
    }
}