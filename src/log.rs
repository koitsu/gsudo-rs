//! gsudo's `Logger`: "Level: message" on stderr, coloured, filtered by
//! `--loglevel` / `--debug` (default Info).

use std::fmt::Display;
use std::sync::atomic::{AtomicU8, Ordering};

use windows_sys::Win32::System::Console::{
    GetConsoleScreenBufferInfo, GetStdHandle, SetConsoleTextAttribute, CONSOLE_SCREEN_BUFFER_INFO,
};

use crate::win::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    All = 0,
    Debug = 1,
    Info = 2,
    Warning = 3,
    Error = 4,
    None = 5,
}

pub const LOG_LEVELS: &[(&str, LogLevel)] = &[
    ("All", LogLevel::All),
    ("Debug", LogLevel::Debug),
    ("Info", LogLevel::Info),
    ("Warning", LogLevel::Warning),
    ("Error", LogLevel::Error),
    ("None", LogLevel::None),
];

static LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn set_level(level: LogLevel) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn level() -> LogLevel {
    let v = LEVEL.load(Ordering::Relaxed);
    LOG_LEVELS.iter().map(|(_, l)| *l).find(|l| *l as u8 == v).unwrap_or(LogLevel::Info)
}

// Console colours (.NET ConsoleColor values).
pub const DARK_GRAY: u16 = 8;
pub const GRAY: u16 = 7;
pub const YELLOW: u16 = 14;
pub const RED: u16 = 12;

pub fn log(level: LogLevel, message: impl Display) {
    if (level as u8) < LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let color = match level {
        LogLevel::All | LogLevel::Debug => DARK_GRAY,
        LogLevel::Info => GRAY,
        LogLevel::Warning => YELLOW,
        _ => RED,
    };
    with_color(STD_ERROR_HANDLE, color, || eprintln!("{level:?}: {message}"));
}

pub fn debug(message: impl Display) {
    log(LogLevel::Debug, message)
}

/// Runs `f` with the console's foreground colour set to `color` (when the
/// stream is a console), then restores the previous colours.
pub fn with_color(std_handle: u32, color: u16, f: impl FnOnce()) {
    let h = unsafe { GetStdHandle(std_handle) };
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    if unsafe { GetConsoleScreenBufferInfo(h, &mut info) } == 0 {
        f();
        return;
    }
    unsafe { SetConsoleTextAttribute(h, (info.wAttributes & !0x0F) | color) };
    f();
    unsafe { SetConsoleTextAttribute(h, info.wAttributes) };
}

pub fn print_colored(color: u16, text: &str) {
    with_color(STD_OUTPUT_HANDLE, color, || println!("{text}"));
}
