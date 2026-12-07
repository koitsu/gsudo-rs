//! Command-line options: a port of gsudo's `CommandLineParser`
//! (src/gsudo/Helpers/CommandLineParser.cs) and `InputArguments`.
//!
//! Syntax: `gsudo-rs [options] [verb] [command to run]`. Options are matched
//! case-insensitively, short options can be bundled (`-sw`), and options with a
//! value accept `-i Low`, `-iLow`, `-i=Low`, `--integrity Low`, `--integrity=Low`.
//! gsudo options that need gsudo code gsudo-rs doesn't have are refused with
//! an explanation instead of being ignored.

use std::collections::VecDeque;

use crate::bail;
use crate::error::{Context, Result};

use crate::log::{self, LogLevel, LOG_LEVELS};

/// Integrity levels (gsudo's `IntegrityLevel` enum = mandatory label RIDs).
pub mod il {
    pub const LOW: u32 = 4096;
    pub const MEDIUM: u32 = 8192;
    pub const MEDIUM_RESTRICTED: u32 = 8193;
    pub const MEDIUM_PLUS: u32 = 8448;
    pub const HIGH: u32 = 12288;
    pub const SYSTEM: u32 = 16384;
}

const INTEGRITY_LEVELS: &[(&str, u32)] = &[
    ("Untrusted", 0),
    ("Low", 4096),
    ("Medium", 8192),
    ("MediumRestricted", 8193),
    ("MediumPlus", 8448),
    ("High", 12288),
    ("System", 16384),
    ("Protected", 20480),
    ("Secure", 28672),
];

pub fn integrity_name(rid: u32) -> String {
    INTEGRITY_LEVELS
        .iter()
        .find(|(_, v)| *v == rid)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| rid.to_string())
}

/// gsudo's `ExtensionMethods.ParseEnum` (.NET `Enum.TryParse`, ignoring case;
/// numbers are accepted too).
fn parse_enum<T: Copy>(s: &str, values: &[(&str, T)], type_name: &str, from_number: impl Fn(i64) -> Option<T>) -> Result<T> {
    let t = s.trim();
    if let Some((_, v)) = values.iter().find(|(n, _)| n.eq_ignore_ascii_case(t)) {
        return Ok(*v);
    }
    if let Some(v) = t.parse::<i64>().ok().and_then(from_number) {
        return Ok(v);
    }
    let names: Vec<&str> = values.iter().map(|(n, _)| *n).collect();
    bail!("\"{s}\" is not a valid {type_name}. Valid values are: {}", names.join(", "))
}

pub fn parse_integrity(s: &str) -> Result<u32> {
    parse_enum(s, INTEGRITY_LEVELS, "IntegrityLevel", |n| u32::try_from(n).ok())
}

fn parse_log_level(s: &str) -> Result<LogLevel> {
    parse_enum(s, LOG_LEVELS, "LogLevel", |n| LOG_LEVELS.iter().map(|(_, l)| *l).find(|l| *l as i64 == n))
}

/// gsudo's `InputArguments`.
#[derive(Debug, Default, Clone)]
pub struct Args {
    pub debug: bool,
    pub new_window: bool,
    pub keep_shell_open: bool,
    pub keep_window_open: bool,
    pub close_new_window: bool,
    pub wait: bool,
    pub global: bool,
    pub kill_cache: bool,
    pub direct: bool,
    pub integrity: Option<u32>,
    pub run_as_system: bool,
    pub trusted_installer: bool,
    pub starting_directory: Option<String>,
    pub disable_input: bool,
    /// gsudo's PowerShellLoadProfile setting (`--loadProfile`).
    pub load_profile: bool,
    /// gsudo's CopyEnvironmentVariables setting (`--copyEV`, `--preserve-env`).
    /// Has no effect in TokenSwitch mode, in gsudo too: the command already
    /// gets the caller's environment.
    pub copy_env: bool,
}

impl Args {
    /// gsudo's `InputArguments.GetIntegrityLevel()`.
    pub fn integrity_level(&self) -> u32 {
        if self.run_as_system {
            il::SYSTEM
        } else {
            self.integrity.unwrap_or(il::HIGH)
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Help,
    Version,
    /// `gsudo -k` on its own.
    KillCache,
    /// The command to run (empty: elevate the current shell). Tokens keep their quotes.
    Run(Vec<String>),
    /// Internal: the hidden elevated helper (gsudo's `gsudoelevate` verb).
    Elevate { pipe: String, client_pid: u32 },
}

fn eq_any(s: &str, list: &[&str]) -> bool {
    list.iter().any(|x| x.eq_ignore_ascii_case(s))
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

fn not_ported(what: &str, why: &str) -> crate::error::Error {
    crate::err!("gsudo-rs doesn't support {what} ({why}).")
}

/// Parses gsudo-rs's arguments (already split with gsudo's `SplitArgs`).
pub fn parse(args: Vec<String>) -> Result<(Args, Command)> {
    let mut p = Parser { args: args.into(), a: Args::default() };
    let command = match p.parse_options()? {
        Some(c) => c,
        None => p.parse_verb()?,
    };
    Ok((p.a, command))
}

struct Parser {
    args: VecDeque<String>,
    a: Args,
}

impl Parser {
    fn dequeue(&mut self) -> Result<String> {
        self.args.pop_front().context("Missing argument")
    }

    fn parse_options(&mut self) -> Result<Option<Command>> {
        while let Some(arg) = self.args.pop_front() {
            if eq_any(&arg, &["-h", "/h", "/?", "-?", "--help", "help"]) {
                return Ok(Some(Command::Help));
            } else if arg == "--" {
                // `--` ends the options.
                return Ok(None);
            } else if arg.starts_with("--") {
                if let (Some(c), _) = self.parse_option(None, &arg)? {
                    return Ok(Some(c));
                }
            } else if arg.eq_ignore_ascii_case("-noninteractive") {
                // ignored (gerardog/gsudo#305)
            } else if arg.starts_with('-') && !arg.eq_ignore_ascii_case("-encodedCommand") {
                // -encodedCommand is what PowerShell sends for `gsudo { script block }`:
                // it's part of the command (gerardog/gsudo#160).
                for c in arg.chars().skip(1) {
                    let (command, skip_remaining) = self.parse_option(Some(c), &arg)?;
                    if skip_remaining {
                        break;
                    }
                    if command.is_some() {
                        return Ok(command);
                    }
                }
            } else {
                self.args.push_front(arg);
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// gsudo's `ParseOption`. `arg_char` is set when parsing a bundle of short
    /// options (`-sw`), and `word` is then the whole bundle.
    fn parse_option(&mut self, arg_char: Option<char>, word: &str) -> Result<(Option<Command>, bool)> {
        let matches = |short: Option<char>, long: Option<&str>| match arg_char {
            Some(c) => short.is_some_and(|s| s.eq_ignore_ascii_case(&c)),
            None => long.is_some_and(|l| l.eq_ignore_ascii_case(word)),
        };

        if let Some(v) = self.option_with_argument(word, None, "--loglevel")? {
            log::set_level(parse_log_level(&v)?);
            return Ok((None, true));
        }
        if let Some(v) = self.option_with_argument(word, Some('i'), "--integrity")? {
            self.a.integrity = Some(parse_integrity(&v)?);
            return Ok((None, true));
        }
        if self.option_with_argument(word, Some('u'), "--user")?.is_some() {
            return Err(not_ported("-u / --user", "running as another user needs gsudo's credential handling and console modes, which aren't ported"));
        }

        let a = &mut self.a;
        if matches(Some('n'), Some("--new")) {
            a.new_window = true;
        } else if matches(Some('w'), Some("--wait")) {
            a.wait = true;
        } else if matches(None, Some("--keepshell")) {
            a.keep_shell_open = true;
            a.keep_window_open = false;
        } else if matches(None, Some("--keepwindow")) {
            a.keep_window_open = true;
            a.keep_shell_open = false;
        } else if matches(None, Some("--close")) {
            a.close_new_window = true;
            a.keep_window_open = false;
            a.keep_shell_open = false;
        } else if matches(Some('s'), Some("--system")) {
            a.run_as_system = true;
        } else if matches(Some('k'), Some("--reset-timestamp")) {
            a.kill_cache = true;
        } else if matches(None, Some("--global")) {
            a.global = true;
        } else if matches(None, Some("--ti")) {
            a.trusted_installer = true;
            a.run_as_system = true;
        } else if matches(None, Some("--loadProfile")) {
            a.load_profile = true;
        } else if matches(None, Some("--piped")) || matches(None, Some("--attached")) || matches(None, Some("--vt")) {
            return Err(not_ported(word, "gsudo-rs only has TokenSwitch mode; gsudo's Piped, Attached and VT console modes aren't ported"));
        } else if matches(None, Some("--copyEV")) {
            a.copy_env = true;
        } else if matches(None, Some("--copyNS")) {
            return Err(not_ported("--copyNS", "not ported: gsudo does it with a world-writable batch file in the machine TEMP folder that the elevated process then runs"));
        } else if matches(None, Some("--debug")) {
            log::set_level(LogLevel::All);
            a.debug = true;
        } else if matches(Some('v'), Some("--version")) {
            return Ok((Some(Command::Version), false));
        } else if matches(Some('h'), Some("--help")) {
            return Ok((Some(Command::Help), false));
        }
        // ms-sudo compatibility:
        else if matches(None, Some("--preserve-env")) {
            a.copy_env = true;
        } else if matches(None, Some("--new-window")) {
            a.new_window = true;
        }
        // case-sensitive -D {dir}
        else if arg_char == Some('D') && word == "-D" && self.args.front().is_some_and(|d| path_exists(d)) {
            self.a.starting_directory = Some(self.dequeue()?);
        } else if matches(None, Some("--chdir")) {
            let dir = crate::shell::unquote(&self.dequeue()?);
            if !path_exists(&dir) {
                bail!("Invalid directory: {dir}");
            }
            self.a.starting_directory = Some(dir);
        } else if matches(None, Some("--inline")) {
            a.new_window = false;
        } else if eq_any(word, &["--disable-input", "--disableInput"]) {
            a.disable_input = true;
        } else if matches(Some('d'), Some("--direct")) {
            a.direct = true;
        } else if word.starts_with('-') {
            match arg_char {
                Some(c) => bail!("Invalid option: {c} in {word}"),
                None => bail!("Invalid option: {word}"),
            }
        } else {
            // Not an option: requeue it and parse it as the command.
            self.args.push_front(word.to_string());
        }
        Ok((None, false))
    }

    /// gsudo's `IsOptionMatchWithArgument`.
    fn option_with_argument(&mut self, word: &str, short: Option<char>, long: &str) -> Result<Option<String>> {
        if let Some(s) = short {
            let short = format!("-{s}");
            if starts_with_ci(word, &short) {
                return self.option_argument(word, &short);
            }
        }
        if starts_with_ci(word, long) {
            return self.option_argument(word, long);
        }
        Ok(None)
    }

    fn option_argument(&mut self, word: &str, name: &str) -> Result<Option<String>> {
        if word.len() == name.len() {
            return Ok(Some(self.dequeue()?));
        }
        let mut start = name.len();
        if word.as_bytes()[start] == b'=' {
            start += 1;
        } else if name.len() != 2 {
            return Ok(None);
        }
        Ok(Some(word[start..].trim().to_string()))
    }

    /// gsudo's `ParseVerb`.
    fn parse_verb(&mut self) -> Result<Command> {
        if self.args.is_empty() {
            let a = &self.a;
            // `gsudo -k` alone is the "kill cache" verb.
            if a.kill_cache && !a.new_window && !a.run_as_system && !a.wait && !a.trusted_installer && !a.direct {
                self.a.kill_cache = false;
                return Ok(Command::KillCache);
            }
            return Ok(Command::Run(Vec::new()));
        }

        let arg = self.dequeue()?;
        if arg.eq_ignore_ascii_case("help") {
            return Ok(Command::Help);
        }
        if arg.eq_ignore_ascii_case("gsudoelevate") {
            let pipe = self.dequeue()?;
            let client_pid = self.dequeue()?.parse().context("bad client pid")?;
            return Ok(Command::Elevate { pipe, client_pid });
        }
        if eq_any(&arg, &["cache", "status", "config"]) {
            return Err(not_ported(
                &format!("`gsudo {}`", arg.to_ascii_lowercase()),
                "gsudo-rs has no credentials cache and no saved settings",
            ));
        }
        if eq_any(&arg, &["gsudoservice", "gsudoctrlc"]) {
            return Err(not_ported(&arg, "it's an internal gsudo verb"));
        }
        if arg.eq_ignore_ascii_case("run") {
            return Ok(Command::Run(self.args.drain(..).collect()));
        }

        self.args.push_front(arg);
        Ok(Command::Run(self.args.drain(..).collect()))
    }
}

/// shlwapi's `PathFileExistsW` (gsudo's `FileApi.PathExists`).
pub fn path_exists(path: &str) -> bool {
    let p = crate::win::wide(path);
    unsafe { windows_sys::Win32::UI::Shell::PathFileExistsW(p.as_ptr()) != 0 }
}

/// gsudo's `ArgumentsHelper.GetRealCommandLine`: our command line without argv[0].
pub fn real_command_line() -> String {
    let full = crate::cmdline::raw_command_line();
    let s = full.trim_start();
    if let Some(rest) = s.strip_prefix('"') {
        match rest.find('"') {
            Some(i) => rest[i + 1..].trim_start_matches(' ').to_string(),
            None => String::new(),
        }
    } else if let Some(i) = s.get(1..).and_then(|t| t.find(' ')) {
        s[i + 2..].trim_start_matches(' ').to_string()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<(Args, Command)> {
        parse(crate::shell::split_args(s))
    }

    fn run(v: &[&str]) -> Command {
        Command::Run(v.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn options_and_command() {
        let (a, c) = p("-s -w whoami /groups").unwrap();
        assert!(a.run_as_system && a.wait);
        assert_eq!(c, run(&["whoami", "/groups"]));

        // Bundled, case-insensitive.
        let (a, c) = p("-SnW cmd").unwrap();
        assert!(a.run_as_system && a.new_window && a.wait);
        assert_eq!(c, run(&["cmd"]));

        // --ti sets both.
        let (a, _) = p("--TI").unwrap();
        assert!(a.trusted_installer && a.run_as_system);

        // Options stop at the first non-option, and at --.
        let (a, c) = p("cmd /c -s").unwrap();
        assert!(!a.run_as_system);
        assert_eq!(c, run(&["cmd", "/c", "-s"]));
        let (_, c) = p("-- -s").unwrap();
        assert_eq!(c, run(&["-s"]));
    }

    #[test]
    fn option_values() {
        for s in ["-i Low x", "-iLow x", "-i=low x", "--integrity Low x", "--integrity=LOW x"] {
            let (a, c) = p(s).unwrap();
            assert_eq!(a.integrity, Some(il::LOW), "{s}");
            assert_eq!(c, run(&["x"]));
        }
        assert_eq!(p("-i 8448").unwrap().0.integrity, Some(il::MEDIUM_PLUS));
        let e = p("-i Bogus").unwrap_err().to_string();
        assert!(e.starts_with("\"Bogus\" is not a valid IntegrityLevel. Valid values are: Untrusted, Low,"), "{e}");
        // -i must be the start of the word, like gsudo: `-si` is invalid.
        assert_eq!(p("-si x").unwrap_err().to_string(), "Invalid option: i in -si");
    }

    #[test]
    fn errors_like_gsudo() {
        assert_eq!(p("-x").unwrap_err().to_string(), "Invalid option: x in -x");
        assert_eq!(p("--bogus").unwrap_err().to_string(), "Invalid option: --bogus");
        assert_eq!(p("-i").unwrap_err().to_string(), "Missing argument");
        assert_eq!(p("--chdir").unwrap_err().to_string(), "Missing argument");
    }

    #[test]
    fn verbs() {
        assert_eq!(p("").unwrap().1, run(&[]));
        assert_eq!(p("help").unwrap().1, Command::Help);
        assert_eq!(p("/?").unwrap().1, Command::Help);
        assert_eq!(p("-v").unwrap().1, Command::Version);
        assert_eq!(p("-k").unwrap().1, Command::KillCache);
        assert_eq!(p("-k cmd").unwrap().1, run(&["cmd"]));
        assert_eq!(p("run help").unwrap().1, run(&["help"]));
        // -encodedCommand is part of the command; -noninteractive is dropped.
        assert_eq!(p("-noninteractive -encodedCommand AAA").unwrap().1, run(&["-encodedCommand", "AAA"]));
        assert!(p("cache on").is_err());
        assert!(p("-u someone x").is_err());
        assert!(p("--vt x").is_err());
    }
}
