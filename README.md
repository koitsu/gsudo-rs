# gsudo-rs

A `sudo` for Windows written in Rust: run a command as administrator **in the
console you're already in**. It's an early prototype inspired by
[gsudo](https://github.com/gerardog/gsudo) (MIT) and is not affiliated with it.

The binary has only been tested on Windows 10 22H2 (Pro, 64-bit).

```powershell
gsudo-rs                      # elevated copy of your current shell
gsudo-rs notepad C:\Windows\System32\drivers\etc\hosts
gsudo-rs dir C:\Windows\CSC   # cmd built-in, works from cmd
gsudo-rs Get-Service wuauserv # PowerShell cmdlet, works from PowerShell
gsudo-rs "Get-Service wuauserv | Restart-Service"   # a whole PowerShell pipeline
```

## Written by AI: use at your own risk

All of the code in this project was written by an AI (Anthropic's Claude), as a
port of gsudo's C# source. A person directed the work and tested the program by
hand, but did not write or line-by-line review the code.

gsudo-rs runs programs as administrator, SYSTEM and TrustedInstaller, and swaps
security tokens in other processes. Mistakes in code like that can be security
problems, not just bugs. **It may contain security issues or bugs**, including
ones that let other software on the machine gain administrator rights, or that
make commands run with the wrong permissions. It has not had a security audit.

Don't rely on it where security matters, and review the code yourself before
trusting it. For everyday use, the original [gsudo](https://github.com/gerardog/gsudo)
is the mature, maintained tool.

## Building

Built with MSYS2's **CLANG64** toolchain (Rust target `x86_64-pc-windows-gnullvm`),
using the packages `mingw-w64-clang-x86_64-rust`, `mingw-w64-clang-x86_64-clang`
and `mingw-w64-clang-x86_64-lld`. From an **MSYS2 CLANG64** shell, in the
project folder:

```sh
cargo build --release
cargo test --release
mkdir -p dist && cp target/release/gsudo-rs.exe dist/
```

The program is `target/release/gsudo-rs.exe` (the last line copies it to
`dist/`). It only uses DLLs that ship with Windows (no MSYS2 DLLs), so it can be
copied anywhere and run from cmd or PowerShell. See [TESTING.md](TESTING.md) for
the test plan.

### No personal paths in the .exe

The only dependency is `windows-sys`. The popular `anyhow` error library is
**intentionally not used**; `src/error.rs` is a small replacement for it.

When Rust compiles a library downloaded from crates.io, it puts that library's
source path into the .exe for its panic messages. That path is in your Cargo
download folder, under your user profile (e.g. `C:\Users\<you>\.cargo\registry\...`),
so it gives away your Windows user name. `anyhow` causes this; `windows-sys` does
not. Stable Rust can hide the path only with a `--remap-path-prefix` flag that
everyone building the project would have to remember to set. Without `anyhow`,
a plain `cargo build` gives a clean .exe.

If you add a dependency, check that the release .exe still doesn't contain your
user profile path.

## How it works (TokenSwitch mode)

1. `gsudo-rs` creates a private named pipe and starts a hidden elevated copy of
   itself (`gsudoelevate`, as in gsudo). This is the UAC prompt.
2. It starts your command in **your** console, suspended.
3. The elevated helper checks that the request came from the right process,
   swaps the suspended process's security token for an elevated one, and
   raises the process's integrity label to High.
4. `gsudo-rs` resumes the process and waits for it, then exits with its exit code.
   (gsudo-rs's own errors exit with 999, gsudo's error code.)

Because the command really runs in your console, typing, colours, window
resizing, redirection (`> file`) and Ctrl+C work without any relaying.

## Options

The options are gsudo's, parsed the same way (a port of gsudo's
`CommandLineParser`): case-insensitive, short options can be combined (`-sw`),
values can be given as `-i Low`, `-iLow`, `-i=Low` or `--integrity=Low`, and
`--` ends the options. `gsudo-rs --help` lists them.

| Option | What it does |
|---|---|
| `-n`, `--new` (`--new-window`) | Start the command in a new console window and return at once |
| `-w`, `--wait` | With `-n`: wait for the command and return its exit code |
| `--keepShell` | Stay in the elevated shell after the command (`cmd /k`, `-NoExit`) |
| `--keepWindow` | With `-n`: "Press any key" before the new window closes |
| `--close` | Cancel `--keepShell` / `--keepWindow` |
| `--inline` | Cancel `-n` |
| `-i`, `--integrity {level}` | Untrusted, Low, Medium, MediumRestricted, MediumPlus, High (default), System |
| `-s`, `--system` | Run as `NT AUTHORITY\SYSTEM` |
| `--ti` | Run as SYSTEM in the `NT SERVICE\TrustedInstaller` group |
| `-d`, `--direct` | Skip shell detection: treat the command as a cmd command |
| `--chdir {dir}`, `-D {dir}` | Start in `{dir}` |
| `--loadProfile` | Load your PowerShell profile in the elevated PowerShell |
| `--disable-input` | Start the command with no input (a shell opens in a new window instead) |
| `--loglevel {level}` | All, Debug, Info (default), Warning, Error, None |
| `--debug` | Debug output, and show the elevated helper's window |
| `-k`, `--reset-timestamp` | Accepted; there's no credentials cache to clear |
| `--copyEV`, `--preserve-env` | Accepted; the command already gets your environment (as in gsudo's TokenSwitch mode) |
| `--global` | Accepted; it only matters to `gsudo config`, which isn't ported |
| `-h`, `--help`, `-v`, `--version` | Help and version |
| `run {command}` | Run `{command}` even if it looks like a gsudo verb |

Refused with an explanation, because the gsudo code behind them isn't ported:
`-u`/`--user`, `--copyNS`, `--piped`, `--attached`, `--vt`, `gsudo cache`,
`gsudo status`, `gsudo config`.

There is **no `!!`** (gsudo's "re-run the last command elevated", along with
`!prefix` and `!?text`). gsudo-rs doesn't treat `!!` specially: `gsudo-rs !!`
tries to run a command literally named `!!`, which fails.

Lower integrity levels than your own (`-i Low` from a normal window, `-i Medium`
from an elevated one) need no UAC prompt: gsudo-rs starts the command with a
restricted token directly, like gsudo.

## Running as SYSTEM or TrustedInstaller

`gsudo-rs -s <command>` runs as `NT AUTHORITY\SYSTEM`; `gsudo-rs --ti <command>`
runs as SYSTEM with the `NT SERVICE\TrustedInstaller` group, like gsudo's options of
the same names. The elevated helper:

- **SYSTEM:** copies the token of `winlogon.exe` in your session.
- **TrustedInstaller:** starts the TrustedInstaller service if needed
  (`sc.exe start TrustedInstaller`, then waits up to 10 seconds for
  `TrustedInstaller.exe`), then copies its token while impersonating SYSTEM.

The rest is the same token switch as above. From an already elevated window
there's no helper and no UAC prompt; gsudo-rs does the switch itself.

## Why Command Prompt and PowerShell are handled differently

Cmd and PowerShell are different languages, and many "commands" aren't programs:

gsudo-rs builds the elevated command the same way gsudo does (a port of
gsudo's `CommandToRunBuilder.ApplyShell`). It looks at the process that started
it (`cmd.exe`, `powershell.exe` or `pwsh.exe`) to decide:

| Started from | You type | How gsudo-rs runs it |
|---|---|---|
| cmd | `dir`, `copy`, `del`, `set`, … (cmd built-ins) | `cmd.exe /s /c "<your command>"` |
| cmd | A program or script found in the current folder or `PATH` (`.exe`, `.com`, `.bat`, `.cmd`) | Started directly |
| cmd | Anything else (unknown names, files with an association) | `cmd.exe /s /c "<your command>"` |
| PowerShell | Anything, including programs | `powershell.exe -NoLogo -NoProfile -Command "<your command>"` |
| `-d` (either) | Anything | As from cmd |
| either | Nothing | An elevated copy of the shell: `cmd.exe /k` (red `#` prompt) or `powershell.exe -NoLogo` |

Also like gsudo, `powershell.exe`, `whoami.exe`, `notepad.exe`, `vim.exe`,
`nano.exe` and Microsoft Store apps are started through `cmd /v:on /s /c "…"`
(gsudo's default `ExceptionList`, a workaround for problems they have when
started with a switched token). And GUI programs aren't waited for.

Other shells gsudo knows (Bash, WSL, Yori, BusyBox, TCC, Nushell) aren't
supported yet; from those, gsudo-rs uses cmd.exe, which is gsudo's fallback for
unknown shells.

PowerShell notes:
- PowerShell expands variables **before** gsudo-rs sees them, so
  `gsudo-rs Remove-Item $path` works as expected.
- A pipe (`|`) outside quotes is handled by your outer PowerShell. Put the
  whole pipeline in one quoted string to run all of it elevated.
- In Windows PowerShell 5.1, a bare `sc` means `Set-Content`; write `sc.exe` for the program.
- The elevated PowerShell starts with `-NoProfile` (unless `--loadProfile`), so
  functions and aliases from your profile aren't available there.
- Script blocks work as in gsudo: `gsudo-rs { Get-Date }`.
- Because PowerShell is started through `cmd /v:on`, a `!` in the command can
  be eaten by cmd's delayed expansion (gsudo does the same).
- PowerShell's `-Command` reports a failing command's exit code as `1`.

## Current limitations

- Only TokenSwitch mode exists. There's no credential cache, so every run shows a UAC prompt.
- Your account must be an administrator. Over-the-shoulder elevation (typing a
  *different* admin's password) isn't supported.
- No config file / registry settings (gsudo's defaults are used), no Bash/WSL-specific handling.
- `-i Untrusted` usually fails to start cmd or PowerShell at all (Windows
  error 0xC0000142). gsudo does the same.
- On Windows 11 with Windows Terminal as the default terminal, the hidden
  helper may flash a window briefly.
- Like gsudo and Microsoft's `sudo`, it relies on UAC, which Microsoft doesn't
  treat as a hard security boundary. Software already running as you can
  interfere with any of these tools.

## License

gsudo-rs is released under the [BSD 2-Clause License](LICENSE.txt).

Because it's a port of parts of gsudo, gsudo's MIT License and copyright notice
(Copyright (c) 2019 Gerardo Grignoli) also apply to that code; both licenses are
in [LICENSE](LICENSE.txt).
