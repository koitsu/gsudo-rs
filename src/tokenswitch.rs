//! TokenSwitch mode.
//!
//! 1. The normal (non-elevated) gsudo-rs creates a pipe and starts a hidden,
//!    elevated copy of itself (`gsudoelevate`). This is the UAC prompt.
//! 2. It starts the target command in its own console, *suspended*.
//! 3. It sends the target's process/thread IDs to the elevated helper.
//! 4. The helper replaces the suspended process's token with a copy of its own
//!    elevated token (or, for `-s` / `--ti` / `-i`, a SYSTEM / TrustedInstaller /
//!    other-integrity token: see tokens.rs), and raises the process/thread objects' integrity label to
//!    High so non-elevated programs can't tamper with them.
//! 5. The normal side resumes the process and waits for it. The command runs
//!    elevated but lives in your console, so input, colours and Ctrl+C just work.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use crate::bail;
use crate::error::{Context, Result};
use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo,
};
use windows_sys::Win32::Security::{DuplicateTokenEx, GetSecurityDescriptorSacl, ACL};
use windows_sys::Win32::System::Console::FreeConsole;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessId, GetProcessIdOfThread, OpenProcess,
    OpenProcessToken, OpenThread, ResumeThread, TerminateProcess,
};

use crate::args::{il, integrity_name, Args};
use crate::log;
use crate::pipe::{Pipe, PIPE_PREFIX};
use crate::tokens;
use crate::win::*;
use crate::{elevation, process};

const MAGIC: u32 = u32::from_le_bytes(*b"GSRS");
const TIMEOUT_MS: u32 = 30_000;
const MAX_REPLY: usize = 64 * 1024;

/// What to start (gsudo's `ElevationRequest`, the parts TokenSwitch uses).
#[derive(Debug)]
pub struct Request {
    pub exe: String,
    pub args: String,
    pub start_folder: String,
    pub new_window: bool,
    pub wait: bool,
    pub disable_input: bool,
    pub integrity: u32,
}

// ---------------------------------------------------------------- client side

/// Runs the request via the UAC-elevated helper. Returns the exit code.
pub fn run_client(req: &Request, a: &Args) -> Result<u32> {
    log::debug("Using Console mode TokenSwitch");
    let my_pid = unsafe { GetCurrentProcessId() };
    let pipe_name = format!("{PIPE_PREFIX}{my_pid}-{:016x}", random_u64());
    let pipe = Pipe::create(&pipe_name)?;

    // Like gsudo's ServiceHelper.StartService: the helper gets the options it needs.
    let mut params = String::new();
    if a.debug {
        params += "--debug ";
    }
    params += &format!("--loglevel {:?} ", log::level());
    if !a.run_as_system {
        if let Some(level) = a.integrity {
            params += &format!("-i {} ", integrity_name(level));
        }
    }
    if a.run_as_system {
        params += "-s ";
    }
    if a.trusted_installer {
        params += "--ti ";
    }
    params += &format!("gsudoelevate {pipe_name} {my_pid}");

    let exe = std::env::current_exe().context("finding gsudo-rs.exe")?;
    let helper = elevation::launch_elevated(&exe, &params, !a.debug)?;

    pipe.connect(helper.0, TIMEOUT_MS).context("waiting for the elevated helper")?;
    let helper_pid = unsafe { GetProcessId(helper.0) };
    if pipe.client_pid()? != helper_pid {
        bail!("an unexpected process connected to the gsudo-rs pipe");
    }

    let child = create_target(req)?;
    if let Err(e) = request_token_switch(&pipe, helper.0, &child) {
        unsafe { TerminateProcess(child.process.0, 1) };
        return Err(e.context("Failed to substitute token."));
    }
    drop(pipe);
    resume_and_wait(child, req.wait)
}

/// When this process is already elevated (gsudo starts its helper without a
/// UAC prompt then): switch the token from here.
pub fn run_in_process(req: &Request, a: &Args) -> Result<u32> {
    log::debug("Using Console mode TokenSwitch (in process)");
    let child = create_target(req)?;
    if let Err(e) = switch_token(child.pid, child.tid, unsafe { GetCurrentProcessId() }, a) {
        unsafe { TerminateProcess(child.process.0, 1) };
        return Err(e.context("Failed to substitute token."));
    }
    resume_and_wait(child, req.wait)
}

/// gsudo's `TokenSwitchRenderer` constructor: the suspended target process.
fn create_target(req: &Request) -> Result<process::Child> {
    let (exe, args) = if req.integrity == il::MEDIUM_PLUS
        && !crate::shell::unquote(&req.exe).eq_ignore_ascii_case(&std::env::var("COMSPEC").unwrap_or_default())
    {
        // gsudo: a process given a MediumPlus token this way gets Access Denied
        // reading its own token, so start it from a `cmd /c` that won't.
        (std::env::var("COMSPEC").unwrap_or_default(), format!("/s /c \"{} {}\"", req.exe, req.args))
    } else {
        (req.exe.clone(), req.args.clone())
    };
    let command_line = format!("{exe} {args}");
    log::debug(format!("Creating target process: {command_line}"));

    let options = process::SpawnOptions {
        suspended: true,
        new_console: req.new_window,
        disable_input: req.disable_input,
        current_dir: Some(&req.start_folder),
    };
    let child = process::spawn(&command_line, &options).with_context(|| format!("starting: {command_line}"))?;
    if !req.new_window {
        process::ignore_ctrl_c();
    }
    Ok(child)
}

fn resume_and_wait(child: process::Child, wait: bool) -> Result<u32> {
    log::debug("Process token successfully substituted.");
    if unsafe { ResumeThread(child.thread.0) } == u32::MAX {
        let err = last_error("ResumeThread");
        unsafe { TerminateProcess(child.process.0, 1) };
        return Err(err);
    }
    drop(child.thread);
    let process = process::downgrade_handle(child.process)?;
    if wait {
        process::wait(&process)
    } else {
        Ok(0)
    }
}

fn request_token_switch(pipe: &Pipe, helper: HANDLE, child: &process::Child) -> Result<()> {
    let mut req = Vec::with_capacity(12);
    req.extend_from_slice(&MAGIC.to_le_bytes());
    req.extend_from_slice(&child.pid.to_le_bytes());
    req.extend_from_slice(&child.tid.to_le_bytes());
    pipe.write_all(&req, helper, TIMEOUT_MS)?;

    let mut len = [0u8; 4];
    pipe.read_exact(&mut len, helper, TIMEOUT_MS)?;
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 {
        return Ok(());
    }
    if len > MAX_REPLY {
        bail!("elevated helper sent an oversized reply");
    }
    let mut msg = vec![0u8; len];
    pipe.read_exact(&mut msg, helper, TIMEOUT_MS)?;
    bail!("elevated helper: {}", String::from_utf8_lossy(&msg))
}

// ---------------------------------------------------------------- server side

/// Entry point of the hidden elevated helper (`gsudoelevate`). Handles exactly one request.
pub fn run_server(pipe_name: &str, client_pid: u32, a: &Args) -> Result<u32> {
    // We were started with a hidden console window we don't need
    // (with --debug it's shown, and we log to it).
    if !a.debug {
        unsafe { FreeConsole() };
    }
    let result = serve(pipe_name, client_pid, a);
    if a.debug {
        if let Err(e) = &result {
            log::log(log::LogLevel::Error, format!("{e:#}"));
        }
        println!("Service shutdown. This window will close in 10 seconds");
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
    result
}

fn serve(pipe_name: &str, client_pid: u32, a: &Args) -> Result<u32> {
    if !pipe_name.starts_with(PIPE_PREFIX) {
        bail!("refusing unexpected pipe name");
    }
    if !elevation::is_elevated()? {
        bail!("the helper is not elevated");
    }

    let client = Handle::new(
        unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, client_pid) },
        "OpenProcess(client)",
    )?;
    let pipe = Pipe::open(pipe_name)?;
    if pipe.server_pid()? != client_pid {
        bail!("the pipe belongs to an unexpected process");
    }

    let mut req = [0u8; 12];
    pipe.read_exact(&mut req, client.0, TIMEOUT_MS)?;
    let word = |i: usize| u32::from_le_bytes(req[i..i + 4].try_into().unwrap());
    let reply = if word(0) != MAGIC {
        "bad request".to_string()
    } else {
        log::debug(format!("Token switch request for PID {}", word(4)));
        match switch_token(word(4), word(8), client_pid, a) {
            Ok(()) => String::new(),
            Err(e) => format!("{e:#}"),
        }
    };

    let mut msg = (reply.len() as u32).to_le_bytes().to_vec();
    msg.extend_from_slice(reply.as_bytes());
    pipe.write_all(&msg, client.0, TIMEOUT_MS)?;
    pipe.flush()?;
    if !reply.is_empty() {
        bail!("{reply}");
    }
    Ok(0)
}
#[repr(C)]
struct ProcessAccessToken {
    token: HANDLE,
    thread: HANDLE, // unused by the kernel, must be null
}

#[repr(C)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: *mut c_void,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

type NtSetInformationProcessFn = unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> i32;
type NtQueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;

const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
const PROCESS_ACCESS_TOKEN_CLASS: u32 = 9;
const STATUS_PRIVILEGE_NOT_HELD: i32 = 0xC000_0061u32 as i32;

fn switch_token(pid: u32, tid: u32, client_pid: u32, a: &Args) -> Result<()> {
    let process = Handle::new(
        unsafe {
            OpenProcess(
                PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION | READ_CONTROL | WRITE_DAC | WRITE_OWNER,
                0,
                pid,
            )
        },
        "OpenProcess(target)",
    )?;

    // Only elevate processes the requesting gsudo-rs itself started.
    let nt_query: NtQueryInformationProcessFn =
        unsafe { std::mem::transmute(ntdll_proc(b"NtQueryInformationProcess\0")?) };
    let mut pbi: ProcessBasicInformation = unsafe { std::mem::zeroed() };
    let status = unsafe {
        nt_query(
            process.0,
            PROCESS_BASIC_INFORMATION_CLASS,
            &mut pbi as *mut _ as *mut c_void,
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            null_mut(),
        )
    };
    if status < 0 {
        bail!("NtQueryInformationProcess failed: NTSTATUS 0x{:08X}", status as u32);
    }
    if pbi.inherited_from_unique_process_id != client_pid as usize {
        bail!("target process was not started by the requesting gsudo-rs");
    }

    let thread = Handle::new(
        unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION | READ_CONTROL | WRITE_DAC | WRITE_OWNER, 0, tid) },
        "OpenThread(target)",
    )?;
    if unsafe { GetProcessIdOfThread(thread.0) } != pid {
        bail!("target thread does not belong to the target process");
    }

    // gsudo's TokenSwitcher.GetDesiredToken.
    let level = a.integrity_level();
    let needs_system = a.trusted_installer
        || level == il::SYSTEM
        || level == il::MEDIUM_RESTRICTED
        || (il::MEDIUM..il::HIGH).contains(&level);

    if !needs_system {
        // A primary-token copy of our own token (at `level` if that differs).
        // It's a sibling of our token, so no special privilege is needed to
        // assign it (gsudo impersonates SYSTEM for every case; this one doesn't
        // need it).
        let mut own = null_mut();
        check(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &mut own) },
            "OpenProcessToken",
        )?;
        let own = Handle(own);
        let mut dup = null_mut();
        check(
            unsafe { DuplicateTokenEx(own.0, TOKEN_ALL_ACCESS, null(), 2 /*SecurityImpersonation*/, 1 /*TokenPrimary*/, &mut dup) },
            "DuplicateTokenEx",
        )?;
        let dup = Handle(dup);
        if tokens::current_identity()?.integrity_rid != level {
            tokens::set_integrity(&dup, level)?;
        }
        set_process_token(&process, &dup)?;
    } else {
        // Assigning a token that isn't a copy of our own needs
        // SeAssignPrimaryTokenPrivilege, so impersonate SYSTEM with it (and
        // SeTcbPrivilege, SeIncreaseQuotaPrivilege) enabled, like gsudo.
        let session = tokens::process_session_id(pid)?;
        let ti_pid = if a.trusted_installer { Some(tokens::start_trusted_installer()?) } else { None };
        let prepared = if a.trusted_installer {
            None
        } else if level == il::SYSTEM {
            // gsudo: CreateFromSystemAccount().Duplicate()
            Some(tokens::system_token(session)?)
        } else if level == il::MEDIUM_RESTRICTED {
            let token = tokens::safer_token(tokens::safer::NORMAL_USER)?;
            tokens::set_integrity(&token, level)?;
            Some(token)
        } else {
            Some(tokens::create_unelevated(level)?)
        };

        let system = tokens::system_token(session)?;
        for privilege in ["SeAssignPrimaryTokenPrivilege", "SeTcbPrivilege", "SeIncreaseQuotaPrivilege"] {
            tokens::enable_privilege(&system, privilege);
        }
        let _as_system = tokens::Impersonation::start(&system).context("impersonating SYSTEM")?;
        let desired = match (prepared, ti_pid) {
            (Some(token), _) => token,
            (None, Some(ti_pid)) => tokens::trusted_installer_token(ti_pid, session)?,
            (None, None) => unreachable!(),
        };
        set_process_token(&process, &desired)?;
    }

    // The process/thread objects were created with a Medium label. For an
    // elevated target, raise them to High (like any elevated process) so
    // Medium programs can't write into them.
    if level >= il::HIGH {
        set_label(process.0, "S:(ML;;NWNR;;;HI)").context("labelling the process")?;
        set_label(thread.0, "S:(ML;;NW;;;HI)").context("labelling the thread")?;
    }
    Ok(())
}
/// NtSetInformationProcess(ProcessAccessToken) on a not-yet-started process.
fn set_process_token(process: &Handle, token: &Handle) -> Result<()> {
    let nt_set: NtSetInformationProcessFn =
        unsafe { std::mem::transmute(ntdll_proc(b"NtSetInformationProcess\0")?) };
    let info = ProcessAccessToken { token: token.0, thread: null_mut() };
    let status = unsafe {
        nt_set(
            process.0,
            PROCESS_ACCESS_TOKEN_CLASS,
            &info as *const _ as *const c_void,
            std::mem::size_of::<ProcessAccessToken>() as u32,
        )
    };
    if status == STATUS_PRIVILEGE_NOT_HELD {
        bail!("swapping the token needs a privilege this account does not have (STATUS_PRIVILEGE_NOT_HELD)");
    }
    if status < 0 {
        bail!("NtSetInformationProcess(ProcessAccessToken) failed: NTSTATUS 0x{:08X}", status as u32);
    }
    Ok(())
}

fn set_label(object: HANDLE, sddl: &str) -> Result<()> {
    const SDDL_REVISION_1: u32 = 1;
    const SE_KERNEL_OBJECT: i32 = 6;
    const LABEL_SECURITY_INFORMATION: u32 = 0x10;

    let s = wide(sddl);
    let mut sd = null_mut();
    check(
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(s.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) },
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    )?;
    let result = (|| {
        let mut present = 0;
        let mut defaulted = 0;
        let mut sacl: *mut ACL = null_mut();
        check(
            unsafe { GetSecurityDescriptorSacl(sd, &mut present, &mut sacl, &mut defaulted) },
            "GetSecurityDescriptorSacl",
        )?;
        let err = unsafe {
            SetSecurityInfo(object, SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION, null_mut(), null_mut(), null(), sacl)
        };
        if err != 0 {
            return Err(win32_error("SetSecurityInfo", err));
        }
        Ok(())
    })();
    unsafe { LocalFree(sd) };
    result
}
