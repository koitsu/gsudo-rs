//! Turning "what the user typed" into the command line to run elevated.
//!
//! This is a port of gsudo's `CommandToRunBuilder.ApplyShell`
//! (src/gsudo/Helpers/CommandToRunAdapter.cs) and its helpers
//! (`ArgumentsHelper.SplitArgs/Quote/UnQuote`, `ProcessFactory.FindExecutableInPath`,
//! `ShellHelper.DetectShellByFileName`), so commands behave the same as in gsudo.
//!
//! Why the shell matters: many commands aren't programs. `dir`, `copy`, `del`
//! and `set` are built into cmd.exe; `Get-Process` and aliases like `ls` exist only
//! inside PowerShell. So the command is re-run inside the same kind of shell
//! that started gsudo-rs.

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW};

use crate::win::{wide, Handle, PROCESS_QUERY_LIMITED_INFORMATION};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellKind {
    Cmd,
    /// Windows PowerShell (powershell.exe)
    PowerShell,
    /// PowerShell 6+ (pwsh.exe)
    PowerShellCore,
}

#[derive(Debug)]
pub struct Shell {
    pub kind: ShellKind,
    /// The shell's path as it goes on the command line (quoted where gsudo quotes it).
    pub file_name: String,
    /// File version of the shell's exe (major, minor, build). gsudo uses it to pick
    /// how to escape quotes for PowerShell.
    pub version: (u32, u32, u32),
}

/// gsudo's `ShellHelper.DetectShellByFileName`. Returns the shell's name in
/// upper case, or None if the file isn't a shell gsudo knows.
fn detect_shell_by_file_name(file_name: &str) -> Option<&'static str> {
    let mut name = Path::new(file_name)
        .file_name()?
        .to_string_lossy()
        .to_ascii_uppercase();
    if name.ends_with(".EXE") {
        name.truncate(name.len() - 4);
    }
    Some(match name.as_str() {
        "POWERSHELL" => "POWERSHELL",
        "PWSH" => "PWSH",
        "YORI" => "YORI",
        "WSL" => "WSL",
        "BASH" | "ASH" | "SH" => "BASH",
        "BUSYBOX" | "BUSYBOX64" => "BUSYBOX",
        "TCC" => "TCC",
        "NU" => "NU",
        "CMD" => "CMD",
        _ => return None,
    })
}

/// Works out which shell started us from our parent process, like gsudo.
/// Shells gsudo-rs doesn't support yet (Bash, WSL, Yori, ...), and unknown
/// parents, get cmd.exe from %COMSPEC%, which is gsudo's fallback too.
pub fn detect() -> Shell {
    if let Some(path) = parent_process_path() {
        let path_str = path.to_string_lossy().into_owned();
        let kind = match detect_shell_by_file_name(&path_str) {
            Some("POWERSHELL") => Some(ShellKind::PowerShell),
            Some("PWSH") => Some(ShellKind::PowerShellCore),
            Some("CMD") => Some(ShellKind::Cmd),
            _ => None,
        };
        if let Some(kind) = kind {
            // gsudo: quote the path if it has a space and isn't quoted already.
            let file_name = if !path_str.starts_with('"') && path_str.contains(' ') {
                format!("\"{path_str}\"")
            } else {
                path_str
            };
            return Shell { kind, file_name, version: file_version(&path).unwrap_or((0, 0, 0)) };
        }
    }
    Shell { kind: ShellKind::Cmd, file_name: format!("\"{}\"", comspec()), version: (0, 0, 0) }
}

pub fn comspec() -> String {
    std::env::var("COMSPEC").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".to_string())
}

fn parent_process_path() -> Option<PathBuf> {
    const TH32CS_SNAPPROCESS: u32 = 0x2;
    let me = std::process::id();
    let snap = Handle::new(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }, "snapshot").ok()?;
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut parent = None;
    let mut ok = unsafe { Process32FirstW(snap.0, &mut entry) };
    while ok != 0 {
        if entry.th32ProcessID == me {
            parent = Some(entry.th32ParentProcessID);
            break;
        }
        ok = unsafe { Process32NextW(snap.0, &mut entry) };
    }
    let process = Handle::new(
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, parent?) },
        "OpenProcess(parent)",
    )
    .ok()?;
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.0, 0, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

/// The exe's file version (major, minor, build), like .NET's FileVersionInfo.
fn file_version(path: &Path) -> Option<(u32, u32, u32)> {
    let p = crate::win::wide_os(path.as_os_str());
    let size = unsafe { GetFileVersionInfoSizeW(p.as_ptr(), null_mut()) };
    if size == 0 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    if unsafe { GetFileVersionInfoW(p.as_ptr(), 0, size, data.as_mut_ptr() as *mut c_void) } == 0 {
        return None;
    }
    let root = wide("\\");
    let mut info: *mut c_void = null_mut();
    let mut len = 0u32;
    if unsafe { VerQueryValueW(data.as_ptr() as *const c_void, root.as_ptr(), &mut info, &mut len) } == 0
        || info.is_null()
        || (len as usize) < 4 * std::mem::size_of::<u32>()
    {
        return None;
    }
    // VS_FIXEDFILEINFO: dwSignature, dwStrucVersion, dwFileVersionMS, dwFileVersionLS, ...
    let fields = info as *const u32;
    let (ms, ls) = unsafe { (*fields.add(2), *fields.add(3)) };
    Some((ms >> 16, ms & 0xFFFF, ls >> 16))
}

/// gsudo's `ArgumentsHelper.SplitArgs`: splits on spaces outside quotes and
/// keeps the quotes in the tokens.
pub fn split_args(args: &str) -> Vec<String> {
    let chars: Vec<char> = args.trim().chars().collect();
    let mut results = Vec::new();
    let mut pushed = 0;
    let mut inside_quotes = false;
    for (curr, &c) in chars.iter().enumerate() {
        if c == '"' {
            inside_quotes = !inside_quotes;
        } else if c == ' ' && !inside_quotes {
            if curr > pushed {
                results.push(chars[pushed..curr].iter().collect());
            }
            pushed = curr + 1;
        }
    }
    if pushed < chars.len() {
        results.push(chars[pushed..].iter().collect());
    }
    results
}

/// gsudo's `ArgumentsHelper.UnQuote`.
pub fn unquote(v: &str) -> String {
    if v.is_empty() || !v.starts_with('"') {
        return v.to_string();
    }
    if v.len() >= 2 && v.ends_with('"') {
        return v[1..v.len() - 1].to_string();
    }
    if v.len() < 2 && v.ends_with('"') {
        return String::new(); // a lone `"` (gsudo would throw here)
    }
    if v.trim().ends_with('"') {
        return unquote(v.trim());
    }
    v[1..].to_string()
}

/// gsudo's `ArgumentsHelper.Quote`.
fn quote(v: &str) -> String {
    format!("\"{v}\"")
}

const CMD_COMMANDS: &[&str] = &[
    "ASSOC", "BREAK", "CALL", "CD", "CHDIR", "CLS", "COLOR", "COPY", "DATE", "DEL", "DIR", "ECHO",
    "ENDLOCAL", "ERASE", "EXIT", "FOR", "FTYPE", "GOTO", "IF", "MD", "MKDIR", "MKLINK", "MOVE",
    "PATH", "PAUSE", "POPD", "PROMPT", "PUSHD", "RD", "REM", "REN", "RENAME", "RMDIR", "SET",
    "SETLOCAL", "SHIFT", "START", "TIME", "TITLE", "TYPE", "VER", "VERIFY", "VOL",
];

/// Extensions CreateProcess can start directly (gsudo's `CreateProcessSupportedExtensions`).
const CREATE_PROCESS_SUPPORTED_EXTENSIONS: &[&str] = &[".CMD", ".EXE", ".BAT", ".COM"];

pub fn expand_environment_variables(s: &str) -> String {
    let src = wide(s);
    let needed = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), null_mut(), 0) };
    if needed == 0 {
        return s.to_string();
    }
    let mut buf = vec![0u16; needed as usize];
    let n = unsafe { ExpandEnvironmentStringsW(src.as_ptr(), buf.as_mut_ptr(), needed) };
    if n == 0 || n > needed {
        return s.to_string();
    }
    String::from_utf16_lossy(&buf[..(n as usize).saturating_sub(1)])
}

/// .NET's `Path.GetExtension`: ".ext" or "".
fn dotted_extension(name: &str) -> String {
    Path::new(name)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default()
}

fn full_path(p: &Path) -> String {
    std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf()).to_string_lossy().into_owned()
}

/// gsudo's `ProcessFactory.FindExecutableInPath`: an existing file, or a search
/// of the current folder then PATH, trying each PATHEXT extension.
fn find_executable_in_path(input: &str) -> Option<String> {
    let input = expand_environment_variables(input);
    let input_path = Path::new(&input);
    if input_path.is_file() {
        return Some(full_path(input_path));
    }

    let input_folder = input_path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let input_file_name = input_path.file_name()?.to_string_lossy().into_owned();
    let pathext = std::env::var("PATHEXT").ok()?; // gsudo: missing PATHEXT -> null
    let valid_extensions: Vec<&str> = pathext.split(';').collect();

    let mut possible_names = Vec::new();
    let ext = dotted_extension(&input_file_name);
    if valid_extensions.iter().any(|v| v.eq_ignore_ascii_case(&ext)) {
        possible_names.push(input_file_name.clone());
    }
    possible_names.extend(valid_extensions.iter().map(|e| format!("{input_file_name}{e}")));

    let cwd = std::env::current_dir().ok()?;
    let mut paths_to_search = Vec::new();
    if !input_folder.as_os_str().is_empty() {
        paths_to_search.push(cwd.join(&input_folder));
    } else {
        paths_to_search.push(cwd);
        let path_var = std::env::var("PATH").unwrap_or_default();
        paths_to_search.extend(path_var.split(';').map(PathBuf::from));
    }

    for candidate in &paths_to_search {
        for name in &possible_names {
            let path = candidate.join(name);
            if path.is_file() {
                return Some(full_path(&path));
            }
        }
    }
    None
}

/// What to run: gsudo's `CommandToRunBuilder` after `Build()`.
#[derive(Debug)]
pub struct CommandToRun {
    pub exe: String,
    pub args: String,
    /// The user's command is a GUI program (gsudo then doesn't wait for it).
    pub is_windows_app: bool,
}

/// Port of gsudo's `CommandToRunBuilder`: its constructor (`--keepShell` /
/// `--keepWindow` logic, `ApplyShell`) and `Build()` (exception list,
/// `--keepWindow`'s pause, network folders). `user_command` keeps its quotes
/// (gsudo's `SplitArgs`). Only Cmd and PowerShell are handled; other shells
/// use cmd.exe, which is gsudo's fallback for shells it doesn't know.
pub fn build(shell: &Shell, user_command: Vec<String>, a: &crate::args::Args) -> CommandToRun {
    let is_shell_elevation = user_command.is_empty();

    // --keepShell
    let keep_shell_open = !is_shell_elevation && !a.close_new_window && !a.keep_window_open && a.keep_shell_open;
    // --keepWindow
    let keep_window_open =
        !keep_shell_open && !a.close_new_window && !is_shell_elevation && a.new_window && a.keep_window_open;

    let is_windows_app = !user_command.is_empty() && is_windows_app(&user_command[0]);
    let mut command = apply_shell(shell, user_command, keep_shell_open, a.direct, a.load_profile);

    // ---- Build()
    let must_wrap = must_wrap(&command);
    let mut pre_commands: Vec<String> = Vec::new();
    let mut post_commands: Vec<String> = Vec::new();

    if keep_window_open && !is_windows_app {
        post_commands.push("pause".into());
    }

    let start_folder = a
        .starting_directory
        .clone()
        .unwrap_or_else(|| std::env::current_dir().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default());
    let is_cmd_exe = unquote(&command[0]).to_ascii_lowercase().ends_with("cmd.exe");
    if start_folder.starts_with(r"\\") && (is_cmd_exe || must_wrap) {
        crate::log::debug(format!("The path '{start_folder}' is a network folder. Mapping as a network drive."));
        // PUSHD maps network folders to a drive letter.
        pre_commands.insert(0, format!("pushd \"{start_folder}\""));
        post_commands.push("popd".into());
        // And start from a local folder, to avoid cmd's UNC warning.
        if let Ok(root) = std::env::var("SystemRoot") {
            let _ = std::env::set_current_dir(root);
        }
    }

    if must_wrap || !pre_commands.is_empty() || !post_commands.is_empty() {
        if !post_commands.is_empty() {
            // Any post command would eat the exit code: keep the original one.
            post_commands.insert(0, "set errl=!ErrorLevel!".into());
            post_commands.push("exit /b !errl!".into());
        }
        let all: Vec<String> = pre_commands
            .into_iter()
            .chain(std::iter::once(command.join(" ")))
            .chain(post_commands)
            .collect();
        command = vec![
            std::env::var("COMSPEC").unwrap_or_default(),
            "/v:on /s /c".into(),
            format!("\"{}\"", all.join(" & ")),
        ];
    }

    let exe = command[0].clone();
    let args = command[1..].join(" ");
    CommandToRun { exe, args, is_windows_app }
}

/// gsudo's `ExceptionList` setting, default value: programs started via `cmd /c`.
const EXCEPTION_LIST: &str = "notepad.exe;powershell.exe;whoami.exe;vim.exe;nano.exe;";

/// gsudo's `FixCommandExceptions`: Microsoft Store apps, and the programs in
/// the exception list, are run through `cmd /c`.
fn must_wrap(command: &[String]) -> bool {
    let target = unquote(&command[0]);
    let file_name = Path::new(&target)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    if target.to_ascii_lowercase().contains(r"\windowsapps\") {
        crate::log::debug("Applying workaround for target app installed via MSStore.");
        return true;
    }
    EXCEPTION_LIST
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|entry| entry.split(":=").next().unwrap_or(""))
        .any(|name| name.eq_ignore_ascii_case(&file_name))
}

/// gsudo's `ProcessFactory.IsWindowsApp`: true for GUI programs.
fn is_windows_app(exe: &str) -> bool {
    use windows_sys::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW};
    const SHGFI_EXETYPE: u32 = 0x0000_2000;
    let Some(path) = find_executable_in_path(&unquote(exe)) else {
        return false;
    };
    let p = wide(&path);
    let mut info: SHFILEINFOW = unsafe { std::mem::zeroed() };
    let r = unsafe { SHGetFileInfoW(p.as_ptr(), 0, &mut info, std::mem::size_of::<SHFILEINFOW>() as u32, SHGFI_EXETYPE) };
    (r as u64 & 0xFFFF_0000) > 0
}

/// gsudo's `ApplyShell`.
fn apply_shell(shell: &Shell, mut args: Vec<String>, keep_shell_open: bool, direct: bool, load_profile: bool) -> Vec<String> {
    crate::log::debug(format!("Invoking Shell: {:?}", shell.kind));
    let cmd_c = if keep_shell_open { "/k" } else { "/c" };

    if !direct && matches!(shell.kind, ShellKind::PowerShell | ShellKind::PowerShellCore) {
        let mut new_args = vec![shell.file_name.clone(), "-NoLogo".to_string()];
        if !args.is_empty() {
            if keep_shell_open {
                new_args.push("-NoExit".into());
            }
            if !load_profile {
                new_args.push("-NoProfile".into());
            }
            powershell_command(shell, &mut new_args, args);
        }
        return new_args;
    }

    // We will use cmd.
    let f = if shell.kind != ShellKind::Cmd { format!("\"{}\"", comspec()) } else { shell.file_name.clone() };
    let wrap_in_cmd = |args: &[String]| vec![f.clone(), "/s".into(), cmd_c.into(), quote(&unquote(&args.join(" ")))];

    if args.is_empty() {
        return vec![f.clone(), "/k".into()];
    }
    // cmd built-ins run through `cmd /s /c`, without searching for an .exe.
    if CMD_COMMANDS.iter().any(|c| c.eq_ignore_ascii_case(&args[0])) {
        return wrap_in_cmd(&args);
    }
    let exename = find_executable_in_path(&unquote(&args[0]));
    if let Some(exe) = &exename {
        let is_shell = detect_shell_by_file_name(exe).is_some();
        let ext = dotted_extension(exe);
        let supported = CREATE_PROCESS_SUPPORTED_EXTENSIONS.iter().any(|e| e.eq_ignore_ascii_case(&ext));
        if (is_shell && args.len() == 1) || (!keep_shell_open && supported) {
            args[0] = quote(exe);
            return args;
        }
    }
    // Unknown command, or a file with an association: let cmd decide.
    wrap_in_cmd(&args)
}

fn powershell_command(shell: &Shell, new_args: &mut Vec<String>, mut args: Vec<String>) {
    if args[0].eq_ignore_ascii_case("-encodedCommand") || args[0].eq_ignore_ascii_case("-noninteractive") {
        new_args.extend(args);
        return;
    }

    new_args.push("-Command".to_string());
    let last = args.len() - 1;

    if args[0].starts_with('"') && args[last].ends_with('"') {
        args[0] = args[0][1..].to_string();
        if let Some(stripped) = args[last].strip_suffix('"') {
            args[last] = stripped.to_string();
        }
    }

    // Fix issue in powershell with commands ending in \" as in "C:\Windows\"
    if args[last].ends_with('\\') {
        args[last].push('\\');
    }

    if shell.kind == ShellKind::PowerShell {
        // Windows PowerShell extra issues (not Core). See https://stackoverflow.com/a/59960203/97471
        for a in args.iter_mut() {
            if a.ends_with("\\\"") {
                let keep = a.len() - 2;
                *a = format!("{}\\\\\"", &a[..keep]);
            }
        }
    }

    let pscommand = args.join(" ");
    // Before 7.3, PowerShell wants \" for a quote inside -Command; from 7.3, "".
    // Like gsudo, this compares the shell exe's *file* version.
    let pscommand = if shell.version < (7, 3, 0) {
        pscommand.replace('"', "\\\"")
    } else {
        pscommand.replace('"', "\"\"")
    };
    new_args.push(quote(&pscommand));
}

/// gsudo's default prompt for an elevated cmd on Windows 10+: current folder,
/// then a bold red `# `, so an elevated window is easy to spot. Like gsudo, it
/// ignores the user's own PROMPT. (`$p` = current folder, `$e` = ESC.)
pub const ELEVATED_CMD_PROMPT: &str = "$p$e[1;31m# $e[0m";

#[cfg(test)]
mod tests {
    use super::*;

    fn ps(kind: ShellKind, version: (u32, u32, u32)) -> Shell {
        Shell { kind, file_name: "ps.exe".into(), version }
    }

    #[test]
    fn split_keeps_quotes() {
        assert_eq!(split_args(r#"  dir  "C:\a b" x "#), vec!["dir", r#""C:\a b""#, "x"]);
        assert_eq!(split_args(r#""Get-Service x | Stop-Service""#), vec![r#""Get-Service x | Stop-Service""#]);
        assert!(split_args("   ").is_empty());
    }

    #[test]
    fn unquote_like_gsudo() {
        assert_eq!(unquote(r#""a b""#), "a b");
        assert_eq!(unquote(r#""a b"  "#), "a b");
        assert_eq!(unquote(r#""a b"#), "a b");
        assert_eq!(unquote("a"), "a");
        assert_eq!(unquote("\""), "");
        assert_eq!(unquote(""), "");
    }

    fn apply(shell: &Shell, s: &str, keep_shell: bool, direct: bool, profile: bool) -> String {
        apply_shell(shell, split_args(s), keep_shell, direct, profile).join(" ")
    }

    #[test]
    fn powershell_commands() {
        let windows_ps = ps(ShellKind::PowerShell, (10, 0, 19041));
        let ap = |s: &str| apply(&windows_ps, s, false, false, false);
        assert_eq!(ap("Get-Service wuauserv"), r#"ps.exe -NoLogo -NoProfile -Command "Get-Service wuauserv""#);
        // Outer quotes of a quoted pipeline are removed, then re-added.
        assert_eq!(
            ap(r#""Get-Service x | Stop-Service""#),
            r#"ps.exe -NoLogo -NoProfile -Command "Get-Service x | Stop-Service""#
        );
        // File version >= 7.3 (Windows PowerShell's is 10.0): inner quotes doubled.
        assert_eq!(ap(r#"echo "a b""#), r#"ps.exe -NoLogo -NoProfile -Command "echo ""a b""""#);
        // Older pwsh: inner quotes backslash-escaped.
        let old_pwsh = ps(ShellKind::PowerShellCore, (7, 2, 0));
        let op = |s: &str| apply(&old_pwsh, s, false, false, false);
        assert_eq!(op(r#"echo "a b""#), r#"ps.exe -NoLogo -NoProfile -Command "echo \"a b\"""#);
        // Trailing backslash doubled.
        assert_eq!(op(r"dir C:\Windows\"), r#"ps.exe -NoLogo -NoProfile -Command "dir C:\Windows\\""#);
        // -EncodedCommand is passed through.
        assert_eq!(op("-EncodedCommand AAAA"), "ps.exe -NoLogo -NoProfile -EncodedCommand AAAA");
        // No command.
        assert_eq!(op(""), "ps.exe -NoLogo");
        // --keepShell, --loadProfile.
        assert_eq!(apply(&old_pwsh, "x", true, false, true), r#"ps.exe -NoLogo -NoExit -Command "x""#);
        // --direct: cmd instead of PowerShell.
        let direct = apply(&old_pwsh, "dir", false, true, false);
        assert!(direct.ends_with(r#"cmd.exe" /s /c "dir""#), "{direct}");
    }

    #[test]
    fn cmd_builtins() {
        let cmd = Shell { kind: ShellKind::Cmd, file_name: "cmd.exe".into(), version: (0, 0, 0) };
        assert_eq!(apply(&cmd, "dir C:\\", false, false, false), r#"cmd.exe /s /c "dir C:\""#);
        assert_eq!(apply(&cmd, r#""dir & echo hi""#, false, false, false), r#"cmd.exe /s /c "dir & echo hi""#);
        assert_eq!(apply(&cmd, "dir", true, false, false), r#"cmd.exe /s /k "dir""#);
        assert_eq!(apply(&cmd, "", false, false, false), "cmd.exe /k");
    }

    #[test]
    fn exception_list_wraps_in_cmd() {
        assert!(must_wrap(&[r#""C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe""#.into()]));
        assert!(must_wrap(&[r"C:\Windows\system32\WHOAMI.EXE".into()]));
        assert!(must_wrap(&[r"C:\Program Files\WindowsApps\x\app.exe".into()]));
        assert!(!must_wrap(&[r"C:\Windows\system32\cmd.exe".into()]));
    }
}