//! Starting the target command and waiting for it.

use std::ptr::{null, null_mut};

use crate::error::Result;
use windows_sys::Win32::Foundation::{DuplicateHandle, SetHandleInformation, BOOL, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{GetConsoleTitleW, GetStdHandle, SetConsoleCtrlHandler, SetConsoleTitleW};
use windows_sys::Win32::System::Threading::{
    CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, WaitForSingleObject, INFINITE,
    PROCESS_INFORMATION, STARTUPINFOW,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};

use crate::shell::unquote;
use crate::win::{
    check, last_error, wide, Handle, CREATE_SUSPENDED, HANDLE_FLAG_INHERIT, PROCESS_QUERY_LIMITED_INFORMATION,
    STARTF_USESTDHANDLES, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SYNCHRONIZE,
};

const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
const STARTF_USESHOWWINDOW: u32 = 0x0000_0001;

pub struct Child {
    pub process: Handle,
    pub thread: Handle,
    pub pid: u32,
    pub tid: u32,
}

#[derive(Default)]
pub struct SpawnOptions<'a> {
    pub suspended: bool,
    /// `-n`: CREATE_NEW_CONSOLE.
    pub new_console: bool,
    /// `--disable-input`: no stdin.
    pub disable_input: bool,
    pub current_dir: Option<&'a str>,
}

/// Starts `command_line` (with our environment). In our console it gets our
/// stdin/stdout/stderr, so redirection like `gsudo-rs dir > out.txt` works.
pub fn spawn(command_line: &str, o: &SpawnOptions) -> Result<Child> {
    let mut cmd = wide(command_line);

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    if !o.new_console || o.disable_input {
        // (gsudo's CreateProcessForTokenReplacement: with --disable-input, no
        // stdin and our stdout/stderr, even in a new console.)
        si.dwFlags = STARTF_USESTDHANDLES;
        unsafe {
            si.hStdInput = if o.disable_input { null_mut() } else { inheritable_std_handle(STD_INPUT_HANDLE) };
            si.hStdOutput = inheritable_std_handle(STD_OUTPUT_HANDLE);
            si.hStdError = inheritable_std_handle(STD_ERROR_HANDLE);
        }
    }

    let mut flags = 0;
    if o.suspended {
        flags |= CREATE_SUSPENDED;
    }
    if o.new_console {
        flags |= CREATE_NEW_CONSOLE;
    }
    let dir = o.current_dir.map(wide);
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    check(
        unsafe {
            CreateProcessW(
                null(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                1, // inherit handles: only the std handles are marked inheritable
                flags,
                null(),
                dir.as_ref().map_or(null(), |d| d.as_ptr()),
                &si,
                &mut pi,
            )
        },
        "CreateProcessW",
    )?;
    Ok(Child { process: Handle(pi.hProcess), thread: Handle(pi.hThread), pid: pi.dwProcessId, tid: pi.dwThreadId })
}

unsafe fn inheritable_std_handle(which: u32) -> HANDLE {
    let h = GetStdHandle(which);
    if !h.is_null() && h != INVALID_HANDLE_VALUE {
        // Can fail for some console pseudo-handles; the child still gets the console then.
        SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    }
    h
}

/// gsudo's `ProcessFactory.CreateProcessAsUser`: `app` (may be quoted) with
/// `args`, as `token`, without inheriting handles.
pub fn spawn_as_user(token: &Handle, app: &str, args: &str, current_dir: &str, new_window: bool, hidden: bool) -> Result<Handle> {
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    if new_window {
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = if hidden { 0 } else { 1 };
    }
    let application = wide(&unquote(app));
    let mut cmd = wide(&format!("{app} {args}"));
    let dir = wide(current_dir);
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    check(
        unsafe {
            CreateProcessAsUserW(
                token.0,
                application.as_ptr(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                0,
                if new_window { CREATE_NEW_CONSOLE } else { 0 },
                null(),
                dir.as_ptr(),
                &si,
                &mut pi,
            )
        },
        "CreateProcessAsUserW",
    )?;
    drop(Handle(pi.hThread));
    Ok(Handle(pi.hProcess))
}

/// gsudo's `ProcessFactory.StartDetached` (not hidden): ShellExecute in a new
/// window. Returns the process handle when Windows gives one.
pub fn shell_execute(file: &str, args: &str, current_dir: &str) -> Result<Option<Handle>> {
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x40;
    const SW_SHOWNORMAL: i32 = 1;
    let file = wide(&unquote(file));
    let params = wide(args);
    let dir = wide(current_dir);
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.lpDirectory = dir.as_ptr();
    sei.nShow = SW_SHOWNORMAL;
    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        return Err(last_error("ShellExecuteExW"));
    }
    Ok((!sei.hProcess.is_null()).then(|| Handle(sei.hProcess)))
}

/// Replaces a full-access process handle with one that can only wait and
/// read the exit code, so this process doesn't hold a powerful handle to an
/// elevated process longer than needed.
pub fn downgrade_handle(h: Handle) -> Result<Handle> {
    let mut out = null_mut();
    check(
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                h.0,
                GetCurrentProcess(),
                &mut out,
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                0,
            )
        },
        "DuplicateHandle",
    )?;
    drop(h);
    Ok(Handle(out))
}

pub fn wait(process: &Handle) -> Result<u32> {
    if unsafe { WaitForSingleObject(process.0, INFINITE) } != 0 {
        return Err(last_error("WaitForSingleObject"));
    }
    let mut code = 0u32;
    check(unsafe { GetExitCodeProcess(process.0, &mut code) }, "GetExitCodeProcess")?;
    crate::log::debug(format!("Process exited with code {code}"));
    Ok(code)
}

unsafe extern "system" fn swallow_ctrl_c(ctrl_type: u32) -> BOOL {
    // CTRL_C_EVENT = 0, CTRL_BREAK_EVENT = 1. The child shares our console and
    // gets the same event; we just keep waiting for it to finish.
    (ctrl_type <= 1) as BOOL
}

/// Keeps Ctrl+C from killing gsudo-rs while the command runs. A handler
/// function (unlike `SetConsoleCtrlHandler(NULL, TRUE)`) is not inherited by
/// the child, so the child still reacts to Ctrl+C normally.
pub fn ignore_ctrl_c() {
    unsafe { SetConsoleCtrlHandler(Some(swallow_ctrl_c), 1) };
}

pub fn console_title() -> Option<String> {
    let mut buf = vec![0u16; 4096];
    let n = unsafe { GetConsoleTitleW(buf.as_mut_ptr(), buf.len() as u32) };
    (n > 0).then(|| String::from_utf16_lossy(&buf[..n as usize]))
}

pub fn set_console_title(title: &str) {
    let t = wide(title);
    unsafe { SetConsoleTitleW(t.as_ptr()) };
}

/// gsudo's `RemoveAdminPrefixFromConsoleTitle` ("Administrator: ...").
pub fn remove_admin_prefix_from_console_title() {
    if let Some(title) = console_title() {
        if let Some(pos) = title.find(':') {
            if pos > 1 {
                set_console_title(title[pos + 1..].trim_start());
            }
        }
    }
}
