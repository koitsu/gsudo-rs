//! gsudo-rs: run a command elevated, in the current console.
//! A Rust port of gsudo's TokenSwitch mode (https://github.com/gerardog/gsudo).

mod args;
mod cmdline;
mod elevation;
mod error;
mod log;
mod pipe;
mod process;
mod shell;
mod tokens;
mod tokenswitch;
mod win;

use crate::error::Result;
use args::{il, Args, Command};
use log::LogLevel;
use tokenswitch::Request;

/// gsudo's `Constants.GSUDO_ERROR_EXITCODE`.
const GSUDO_ERROR_EXITCODE: u32 = 999;

const HELP: &str = r#"
Usage:
 gsudo-rs [options]                     Elevates your current shell
 gsudo-rs [options] {command} [args]    Runs {command} with elevated permissions

New Window options:
 -n | --new             Starts the command in a new console (and returns immediately).
 -w | --wait            When in new console, wait for the command to end and return the exitcode.
 --keepShell            Keep elevated shell open after running {command}.
 --keepWindow           When in new console, ask for keypress before closing the console.
 --close                Override settings and always close new window at end.

Security options:
 -i | --integrity {v}   Run with integrity level: Untrusted, Low, Medium, MediumPlus, High (default), System
 -s | --system          Run as Local System account (NT AUTHORITY\SYSTEM).
 --ti                   Run as member of NT SERVICE\TrustedInstaller group.
 -k | --reset-timestamp Kills all cached credentials. (gsudo-rs has no credentials cache: does nothing.)

Shell related options:
 -d | --direct          Skip Shell detection. Assume CMD shell or CMD {command}.

Other options:
 --loglevel {val}       Set minimum log level to display: All, Debug, Info, Warning, Error, None.
 --debug                Enable debug mode.
 --copyev               (deprecated) Copy all environment variables to the elevated process.
                        (Already the case in gsudo-rs, as in gsudo's TokenSwitch mode.)
 --chdir {dir}          Change the current directory to {dir} before running the command.

Usage from PowerShell:
 gsudo-rs [options] [--loadProfile] { ScriptBlock } [-args $argument1 [..., $argumentN]]
  { ScriptBlock }       Must be wrapped in { curly brackets }
  --loadProfile         When elevating PowerShell commands, load user profile.

 Example: gsudo-rs { Write-Output "Hello World" } -args

Not supported by gsudo-rs (that gsudo code isn't ported):
 -u | --user, --copyns, --piped, --attached, --vt, gsudo cache, gsudo status, gsudo config
"#;

fn main() {
    let code = match start() {
        Ok(code) => code,
        Err(e) => {
            log::log(LogLevel::Error, format!("{e:#}"));
            GSUDO_ERROR_EXITCODE
        }
    };
    // Windows exit codes are u32; process::exit takes i32 with the same bits.
    std::process::exit(code as i32);
}

/// gsudo's `Program.Start`.
fn start() -> Result<u32> {
    let command_line = args::real_command_line();
    let parsed = args::parse(shell::split_args(&command_line));
    log::debug(format!("Command Line: {command_line}"));
    let (a, command) = parsed?;

    match command {
        Command::Help => {
            show_version(false);
            println!("{HELP}");
            Ok(0)
        }
        Command::Version => {
            show_version(true);
            Ok(0)
        }
        // gsudo's KillCacheCommand. gsudo-rs never caches credentials.
        Command::KillCache => {
            log::log(LogLevel::Info, "No active credentials found to invalidate.");
            Ok(0)
        }
        Command::Elevate { pipe, client_pid } => tokenswitch::run_server(&pipe, client_pid, &a),
        Command::Run(user_command) => run_command(a, user_command),
    }
}

fn show_version(verbose: bool) {
    log::print_colored(log::YELLOW, &format!("gsudo-rs v{}", env!("CARGO_PKG_VERSION")));
    if verbose {
        println!("A Rust port of gsudo. gsudo is Copyright(c) 2019-2025 Gerardo Grignoli and GitHub contributors");
    }
}

/// How the command will be run.
enum Plan {
    /// gsudo's RunWithoutService, same integrity: just start it.
    Direct,
    /// gsudo's RunWithoutService, other integrity: CreateProcessAsUser with a
    /// lower-integrity (or Safer) token. No UAC prompt.
    OtherIntegrity,
    /// Elevation needed and we're already elevated: token switch from here.
    InProcess,
    /// Elevation needed: UAC prompt and the elevated helper.
    Helper,
}

/// gsudo's `RunCommand.Execute`.
fn run_command(mut a: Args, user_command: Vec<String>) -> Result<u32> {
    if a.integrity == Some(il::SYSTEM) && !a.run_as_system {
        log::log(LogLevel::Warning, "Elevating as System because of IntegrityLevel=System parameter.");
        a.run_as_system = true;
    }
    let original_title = process::console_title();
    let result = run_command_inner(&a, user_command);
    if let Some(title) = original_title {
        process::set_console_title(&title);
    }
    result
}

fn run_command_inner(a: &Args, user_command: Vec<String>) -> Result<u32> {
    let me = tokens::current_identity()?;
    let is_running_as_desired_user = me.is_running_as_desired_user(a);
    let is_elevation_required = me.is_elevation_required(a);
    let is_shell_elevation = user_command.is_empty();

    if is_elevation_required && me.integrity_rid < il::MEDIUM {
        bail!("Sorry, gsudo-rs doesn't allow to elevate from low integrity level.");
    }
    if is_running_as_desired_user && is_shell_elevation && !a.new_window && !a.direct && a.starting_directory.is_none() {
        bail!("Already running as the specified user/permission-level (and no command specified). Exiting...");
    }

    let shell = shell::detect();
    let built = shell::build(&shell, user_command, a);

    // (Read after build(): for network folders it moves us to %SystemRoot%, like gsudo.)
    let current_dir = std::env::current_dir().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default();
    let mut req = Request {
        exe: built.exe,
        args: built.args,
        start_folder: a.starting_directory.clone().unwrap_or(current_dir),
        new_window: a.new_window,
        wait: (!built.is_windows_app && !a.new_window) || a.wait,
        disable_input: false,
        integrity: a.integrity_level(),
    };

    // gsudo's AdjustUacIsolationRequest (--disable-input).
    if is_elevation_required && a.disable_input && req.integrity >= me.integrity_rid && !req.new_window {
        if is_shell_elevation {
            req.new_window = true;
            req.wait = a.wait;
            log::log(LogLevel::Info, "Elevating shell in a new console window because of SecurityEnforceUacIsolation");
        } else {
            req.disable_input = true;
        }
    }

    let prompt = prompt_for(req.integrity);
    log::debug(format!("Command to run: {} {}", req.exe, req.args));

    let plan = if is_running_as_desired_user || !is_elevation_required {
        if req.integrity == me.integrity_rid {
            Plan::Direct
        } else {
            Plan::OtherIntegrity
        }
    } else if me.integrity_rid >= il::HIGH {
        Plan::InProcess
    } else {
        Plan::Helper
    };

    // gsudo's ConsoleHelper.SetPrompt.
    std::env::set_var("PROMPT", &prompt);

    match plan {
        Plan::Direct => run_direct(&req),
        Plan::OtherIntegrity => run_with_integrity(&req),
        Plan::InProcess => tokenswitch::run_in_process(&req, a),
        Plan::Helper => tokenswitch::run_client(&req, a),
    }
}

/// gsudo's `RunWithoutService`, same integrity.
fn run_direct(req: &Request) -> Result<u32> {
    process::ignore_ctrl_c();
    if req.new_window {
        let h = process::shell_execute(&req.exe, &req.args, &req.start_folder)?;
        return match (req.wait, h) {
            (true, Some(h)) => process::wait(&h),
            _ => Ok(0),
        };
    }
    let options = process::SpawnOptions { current_dir: Some(&req.start_folder), ..Default::default() };
    let child = process::spawn(&format!("{} {}", req.exe, req.args), &options)?;
    drop(child.thread);
    process::wait(&child.process)
}

/// gsudo's `RunWithoutService`, other integrity (`StartAttachedWithIntegrity`).
fn run_with_integrity(req: &Request) -> Result<u32> {
    process::ignore_ctrl_c();
    if req.integrity < il::HIGH && !req.new_window {
        process::remove_admin_prefix_from_console_title();
    }
    let level = req.integrity;
    let start = |token: &win::Handle| {
        process::spawn_as_user(token, &req.exe, &req.args, &req.start_folder, req.new_window, !req.new_window)
    };

    let h = if level >= il::MEDIUM {
        // Unelevation: our linked (non-elevated) token, at `level`.
        let attempt = tokens::as_system(&["SeIncreaseQuotaPrivilege", "SeAssignPrimaryTokenPrivilege"], || {
            let token = tokens::linked_token(&tokens::current_process_token()?)?;
            tokens::set_integrity(&token, level)?;
            start(&token)
        });
        match attempt {
            Ok(h) => h,
            Err(e) => {
                log::debug(format!(
                    "Unable to get unelevated token. (Is UAC enabled?) Fallback to SaferApi Token but this process won't be able to elevate.{e:#}"
                ));
                let token = tokens::safer_token(tokens::safer::NORMAL_USER)?;
                tokens::set_integrity(&token, level)?;
                start(&token)?
            }
        }
    } else {
        let token = tokens::safer_token(tokens::safer_level_for(level))?;
        tokens::set_integrity(&token, level)?;
        start(&token)?
    };

    if req.wait {
        process::wait(&h)
    } else {
        Ok(0)
    }
}

/// The PROMPT gsudo sets (`Settings.Prompt` + `ConsoleHelper.SetPrompt`):
/// below High integrity the user's own PROMPT, else gsudo's elevated prompt.
fn prompt_for(integrity: u32) -> String {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    if integrity < il::HIGH {
        return win::registry_string(HKEY_CURRENT_USER, "Environment", "PROMPT")
            .or_else(|| {
                win::registry_string(
                    HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
                    "PROMPT",
                )
            })
            .unwrap_or_else(|| "$P$G".into());
    }
    // CurrentMajorVersionNumber exists from Windows 10 on (ANSI colours).
    let windows10 =
        win::registry_value_exists(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentMajorVersionNumber");
    let prompt = if windows10 { shell::ELEVATED_CMD_PROMPT } else { "$P# " };
    shell::expand_environment_variables(prompt)
}
