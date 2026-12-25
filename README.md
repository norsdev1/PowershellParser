# PowerShellParser

**English** · [Türkçe](README.tr.md)

PowerShellParser shows the PowerShell commands and scripts that Windows kept, decodes the hidden ones and marks the suspicious ones. It never runs any of them. It is made for manual PC checks in FiveM and other games.

made by Nors

## Use
Run `build\PowerShellParser.exe`. Windows asks for administrator rights, because event logs and other users' files are protected. It needs Windows 10 or 11, 64-bit, and nothing else.

## What it reads
| Source | What it is |
|---|---|
| History | Commands typed in a PowerShell window, for every user. The file keeps the order but no times: only the last command has one |
| Script blocks | Scripts in the event log (event 4104), with their parts put together. Without extra logging Windows only records scripts it finds suspicious |
| Commands | Single commands in the event log (events 4103 and 800) |
| Starts | How PowerShell was started and when it was closed (events 400, 403 and 600) |
| Transcripts | Commands in PowerShell transcript files |
| Script files | `.ps1`, `.psm1` and `.psd1` files in the users' Desktop, Downloads, Documents, Temp and PowerShell folders. The time is the last change, not a run |

PowerShell 7 is read too, if it writes to its own event log.

The same command from the same user and source is one row; the details show the number of runs. History keeps every line.

## Findings
Red and yellow commands have a finding. The details below the list say why it is worth a closer look: downloaded code, deleted traces, turned off protection, hidden windows, cheat related words and more. **A finding is not proof.** Normal programs and tweak tools use some of these commands too.

Encoded and hidden text is decoded layer by layer: `-EncodedCommand`, Base64, GZip, Deflate, character codes, joined and formatted text, backticks and `^`. Encryption and XOR are not decoded.

## Filters
**Suspicious**, **Removes traces**, **Script not on disk** and **Since logon** must all match when several are on. Of the sources (**History**, **Script blocks** ...) one is enough.

## PowerShell Bypass
This button looks for signs that the records were deleted or not written: deleted or empty history files, cleared, deleted or turned off event logs, logs that start late, PowerShell starts that are missing from the log, the event log service, policies, commands that remove traces, and PowerShell 2.0. FAIL is a clear sign, WARN means "look closer".

## Controls
- Click a row to see the full command, its decoded text and its values below. The X or Esc closes that panel, a double-click opens it again. **Copy** copies the full command.
- Drop an `.evtx`, history, transcript or script file, a folder or a `.zip` on the window to read copied files. `PowerShellParser.exe <path>` does the same. **Back to this PC** returns.
- Keys: F5 refresh · Ctrl+F search · Ctrl+C copy the selected row · Enter details · arrows, PgUp, PgDn, Home, End move · Esc close.

If it ever stops unexpectedly, it writes `PowerShellParser-error.txt` next to the exe.

## Build
It uses no third-party libraries, only Windows itself. With MinGW-w64, run `build.bat` (Windows) or `./build_mingw.sh` (Linux).

- `src/core`: decoding, reading the records, findings. `tests/selftest.cpp` checks it.
- `src/win`: event logs, files, the bypass checks and the window.
