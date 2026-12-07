//! The *raw* command line.
//!
//! On Windows a program receives one string, not an argv array. Each program
//! splits it itself. Like gsudo, gsudo-rs splits it with its own rules (see
//! `args::real_command_line` and `shell::split_args`) and keeps quotes, so the
//! command is passed on the way the user's shell wrote it.

use windows_sys::Win32::System::Environment::GetCommandLineW;

/// The full command line of this process, as Windows gave it to us.
pub fn raw_command_line() -> String {
    unsafe { crate::win::from_wide_ptr(GetCommandLineW()) }
}
