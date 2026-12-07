# gsudo-rs test plan

The file to test is `gsudo-rs.exe` in the project's `dist` folder. Nothing needs
installing: it's a single file and writes nothing to disk. Run the commands
from inside the folder that contains `gsudo-rs.exe` (with `.\gsudo-rs` in
PowerShell), or add that folder to `PATH` for the session.

Part A shows no UAC prompts. Most tests after that show one UAC prompt per
command; there's no credential cache.

When a test fails, note the test number, the command, what you expected, the
full output, and the exit code (`echo %ERRORLEVEL%` in cmd, `$LASTEXITCODE` in
PowerShell).

---

## A. No elevation (no UAC prompt)

| # | Shell | Command | Expected |
|---|---|---|---|
| A1 | either | `gsudo-rs --version` (also `-v`, `-V`) | `gsudo-rs v0.1.0` in yellow, then a line crediting gsudo |
| A2 | either | `gsudo-rs --help` (also `-h`, `-?`, `/?`, `help`) | gsudo-style help |
| A3 | cmd | `gsudo-rs --dry-run whoami` | `Error: Invalid option: --dry-run` (gsudo has no dry run) |
| A6 | cmd | `gsudo-rs -x`, then `echo %ERRORLEVEL%` | Red `Error: Invalid option: x in -x`, then `999` |
| A7 | cmd | `gsudo-rs -i Bogus cmd` | `Error: "Bogus" is not a valid IntegrityLevel. Valid values are: Untrusted, Low, …` |
| A8 | cmd | `gsudo-rs -i Low whoami /groups \| findstr /i "Label"` | `Low Mandatory Level`. No UAC prompt (lowering needs none) |
| A9 | cmd | `gsudo-rs -k` | `Info: No active credentials found to invalidate.` (gsudo-rs never caches) |
| A10 | cmd | `gsudo-rs -u someone cmd` | `Error: gsudo-rs doesn't support -u / --user (…)`, 999 |

## B. Basic elevation: Command Prompt (non-admin window)

| # | Command | Expected |
|---|---|---|
| B1 | `gsudo-rs net session` | UAC prompt. Then "There are no entries in the list." (a non-admin gets "Access is denied") |
| B2 | `gsudo-rs whoami /groups \| findstr /i "Mandatory"` | Shows **High Mandatory Level** |
| B3 | `gsudo-rs cmd /c exit 7` then `echo %ERRORLEVEL%` | `7` |
| B4 | `gsudo-rs net session`, click **No** at the UAC prompt | Red `Error: The operation was canceled by the user.`, error level 999, nothing runs |
| B5 | `gsudo-rs dir C:\Windows\CSC` | Directory listing (needs admin; a non-admin gets "Access is denied") |
| B6 | `cd /d C:\Windows\Web` then `gsudo-rs cd` | Prints `C:\Windows\Web` (current folder carried over) |
| B7 | `set GSUDO_TEST=hello` then `gsudo-rs set GSUDO_TEST` | `GSUDO_TEST=hello` (environment carried over) |
| B8 | `gsudo-rs` (no command) | An elevated cmd **in the same window**, with no "Microsoft Windows [Version …]" banner, its prompt showing the current folder and a red `#` instead of `>`, even if you've set your own `PROMPT` first (same as gsudo). `net session` works in it. `exit` returns to your normal prompt (with `>`) |

## C. Console behaviour (cmd or PowerShell)

| # | Command | Expected |
|---|---|---|
| C1 | `gsudo-rs ping -t 127.0.0.1`, then press **Ctrl+C** | Ping stops, you're back at your prompt, and the window doesn't close |
| C2 | `gsudo-rs whoami /groups > "%TEMP%\gs.txt"` (cmd) | The file contains "High Mandatory Level"; nothing printed on screen |
| C3 | `echo hello \| gsudo-rs findstr hello` (cmd) | `hello` |
| C4 | `gsudo-rs choice /c yn` | Waits for your key press; Y/N work |
| C5 | `gsudo-rs cmd /c "color 0a & echo green & pause"` | Text turns green in *your* window; any key ends it |

## D. PowerShell (non-admin window)

| # | Command | Expected |
|---|---|---|
| D1 | `gsudo-rs "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')"` | `True` |
| D2 | `gsudo-rs Get-Service wuauserv` | Service details |
| D3 | `$p = 'C:\Windows\CSC'; gsudo-rs Get-ChildItem $p` | Listing (variable expanded before elevation) |
| D4 | `gsudo-rs sc.exe query wuauserv` | sc.exe output. (A bare `sc` means `Set-Content` in Windows PowerShell 5.1; that's expected) |
| D5 | `gsudo-rs cmd /c exit 5; $LASTEXITCODE` | `1`. PowerShell's `-Command` reports any failure as 1, the same as gsudo |
| D6 | `gsudo-rs Get-Item C:\does-not-exist; $LASTEXITCODE` | A red "Cannot find path" error, then `1` |
| D7 | `gsudo-rs` (no command) | Elevated PowerShell in the same window; `exit` returns to the normal one |
| D8 | `gsudo-rs { whoami /groups \| Select-String Mandatory }` | Script block form (gsudo's "Usage from PowerShell"): `High Mandatory Level` |

## E. Safety checks

| # | Steps | Expected |
|---|---|---|
| E1 | Run `gsudo-rs ping -t 127.0.0.1`. In Task Manager → Details, right-click a column header → Select columns → tick **Elevated**. Find `PING.EXE` | Elevated = **Yes** |
| E2 | While E1 runs, in a **separate non-admin** window: `taskkill /im PING.EXE` | "Access is denied" (a normal program can't touch the elevated one). Stop ping with Ctrl+C afterwards |
| E3 | From an **already elevated** (Run as administrator) window: `gsudo-rs net session` | **No** UAC prompt; it just runs |
| E4 | During any B test, watch the screen | Note whether a second window flashes up briefly (the hidden helper). Not a failure, but tell me |

## F. SYSTEM and TrustedInstaller (`-s`, `--ti`)

F1–F4 run from a **non-admin** cmd window and show one UAC prompt each.

| # | Command | Expected |
|---|---|---|
| F0 | `gsudo-rs -Sw whoami` | Combined, case-insensitive short options (`-S` = `-s`, `-w`): `nt authority\system` |
| F1 | `gsudo-rs -s whoami` | `nt authority\system` |
| F2 | `gsudo-rs -s whoami /groups \| findstr /i "Mandatory"` | **System Mandatory Level** |
| F3 | `gsudo-rs --ti whoami /groups \| findstr /i "TrustedInstaller"` | A line for `NT SERVICE\TrustedInstaller`. (`whoami` alone still prints `nt authority\system`, same as gsudo) |
| F4 | `gsudo-rs -s` (no command) | A SYSTEM cmd in the same window with the red `#` prompt; `whoami` says `nt authority\system`; `exit` returns |
| F5 | From an **already elevated** window: `gsudo-rs -s whoami` | `nt authority\system`, with **no** UAC prompt |
| F6 | From the SYSTEM shell opened in F4: `gsudo-rs -s` | `Error: Already running as the specified user/permission-level (and no command specified). Exiting...`, error level 999 |
| F7 | From the SYSTEM shell opened in F4: `gsudo-rs whoami` | Runs with no prompt: `nt authority\system` |
| F8 | In PowerShell (non-admin): `gsudo-rs --ti "Get-Acl C:\Windows\System32\drivers\etc\hosts \| Format-List"` | The ACL listing; no errors |
| F9 | `gsudo-rs -i System whoami` | Yellow `Warning: Elevating as System because of IntegrityLevel=System parameter.`, then `nt authority\system` |

## G. Other gsudo options (non-admin cmd window unless noted)

| # | Command | Expected |
|---|---|---|
| G1 | `gsudo-rs -n` | UAC prompt, then an elevated cmd opens in a **new window** (red `#` prompt); your window returns at once |
| G2 | `gsudo-rs -n -w cmd /c exit 4` then `echo %ERRORLEVEL%` | A new window flashes; `4` (`-w` waits for it) |
| G3 | `gsudo-rs -n --keepWindow ping -n 2 127.0.0.1` | New window shows the ping, then `Press any key to continue . . .` |
| G4 | `gsudo-rs --keepShell dir C:\` | `dir` runs, then you're left in an elevated cmd **in this window** (red `#`); `exit` returns |
| G5 | `gsudo-rs --chdir C:\Windows cmd /c cd` | `C:\Windows` |
| G6 | `gsudo-rs -D C:\Windows cmd /c cd` | `C:\Windows` (ms-sudo style; `-D` is case-sensitive) |
| G7 | PowerShell: `gsudo-rs -d dir` | cmd's `dir` listing (`-d` skips shell detection and uses cmd). `gsudo-rs -d Get-Date` fails with "'Get-Date' is not recognized…" |
| G8 | PowerShell: `gsudo-rs --loadProfile Get-Date` | Your PowerShell profile runs (anything it prints appears), then the date |
| G9 | `gsudo-rs --disable-input choice /c yn` | Doesn't wait for a key (stdin is closed): choice ends with an error |
| G10 | `gsudo-rs --disable-input` (no command) | `Info: Elevating shell in a new console window because of SecurityEnforceUacIsolation`; the elevated shell opens in a new window |
| G11 | `gsudo-rs -i MediumPlus whoami /groups \| findstr /i "Label"` | UAC prompt, then **Medium Plus Mandatory Level** |
| G12 | From an **already elevated** window: `gsudo-rs -i Medium whoami /groups \| findstr /i "Label"` | No UAC prompt; **Medium Mandatory Level** |
| G13 | `gsudo-rs --debug whoami` | Grey `Debug:` lines here, including `Command to run: …cmd.exe /v:on /s /c ""C:\Windows\system32\whoami.EXE""`; the helper's window is **visible** with its own debug lines and "Service shutdown. This window will close in 10 seconds" |
| G14 | `gsudo-rs notepad` | UAC prompt; an elevated Notepad opens and your prompt returns at once (GUI programs aren't waited for) |
| G15 | `gsudo-rs --loglevel None -x` then `echo %ERRORLEVEL%` | Nothing printed; `999` |
