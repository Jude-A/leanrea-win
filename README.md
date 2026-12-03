# leanrea-win

A Windows port of [leanrea](https://github.com/aicodeking/leanrea), the one-file Claude Code skill for reverse engineering shipped software with plain CLI tools and no MCP.

Same idea as the original: a short `SKILL.md` that tells the agent the fastest command for each kind of target, and the agent runs the real tools itself. This version swaps the macOS toolchain (`otool`, `lipo`, `codesign`, `plutil`, brew) for Windows tools, and runs everything from the Git Bash shell that Claude Code uses on Windows.

## What it covers

- **Native PE (EXE/DLL):** imports and exports, protections (ASLR, NX, CFG), Authenticode, VersionInfo, resources, packer and compiler detection, disassembly with import names resolved, cross-references with radare2, pseudocode with Ghidra, and real function names from Microsoft's public symbols for Microsoft-built binaries.
- **.NET:** ilspycmd, ReadyToRun detection, single-file bundles (`--bundle-entry`, sfextract), NativeAOT hint.
- **Electron:** where Windows apps live (electron-builder, Squirrel, MSIX), asar extraction, IPC channels, preloads, fuses.
- **Installers:** NSIS (7z), Inno Setup up to 6.4+ (innounp, including `install_script.iss`), MSI (lessmsi), MSIX/Appx.
- **Others:** Go, Rust, ELF, APK, WASM, Hermes, SQLite, pcap/HAR, firmware, websites, runtime (Procmon, ETW, cdb).

## Windows traps it documents

These cost real time when the agent drives Windows tools from Git Bash:

- MSYS rewrites arguments that start with `/` (`dumpbin /exports` becomes `C:/Program Files/Git/exports`), and collapses `\\` to `\` in arguments passed to native programs.
- Native tools print CRLF, which breaks `$` anchors in regexes.
- PowerShell 5.1 `>` and piped `sigcheck64` output are UTF-16.
- Tools installed after Claude Code started are not on its PATH; `.cmd`/`.bat` shims are not found by bash and a failing `.bat` waits on "press a key".

## Install

1. Put the skill in place (replace an existing `leanrea` if you have one):

   ```sh
   git clone https://github.com/Jude-A/leanrea-win.git
   mkdir -p ~/.claude/skills ~/tools/bin
   cp -r leanrea-win/leanrea ~/.claude/skills/
   cp leanrea-win/wrappers/* ~/tools/bin/
   ```

2. Install the tools you need. The skill works with whatever is present and falls back when a tool is missing; the `Install` section of `SKILL.md` lists every source (winget IDs, GitHub releases, dotnet tools, pip, cargo). GitHub release zips go to `~/tools/<tool>` (for example `~/tools/ghidra_12.2_PUBLIC`, `~/tools/radare2-6.2.6-w64`, `~/tools/jadx`, `~/tools/wabt-1.0.42`); the wrappers in `~/tools/bin` find the newest version there.

3. Notes:
   - Ghidra 12 needs JDK 25+. jadx and apktool run on JDK 21+.
   - If Ghidra headless fails with a Felix error "The data file must be inside the data dir", set `VMARGS=-Dapplication.settingsdir=C:/Users/<you>/tools/ghidra-settings` in Ghidra's `support/launch.properties`.
   - `binwalk -e` needs the right to create symlinks (Developer Mode or admin). The skill extracts with `7z` instead.

## Layout

```
leanrea/SKILL.md          the skill (frontmatter name: leanrea)
leanrea/DecompileAll.java Ghidra headless post-script: decompile functions matching a regex to one .c file
wrappers/                 sh wrappers for Git Bash: jadx, apktool, r2/radare2/rabin2, analyzeHeadless, ilspycmd, cdb, WABT
```

## What was tested

Every command in the skill was run at least once on Windows 11, on copies of real targets: system binaries (curl.exe, kernel32.dll), third-party signed DLLs, a Go CLI, a Rust CLI, .NET Framework and .NET single-file apps, several Electron apps (electron-builder and MSIX), NSIS, Inno Setup 6.1 and 6.4, MSI and MSIX installers, an APK, a WASM module, a firmware image, a SQLite database and a generated pcap.

Not tested: the Hermes decompiler (no Hermes bundle was available), x64dbg (GUI only), and Procmon/ETW capture (they need admin rights).

## Credits

Original skill and idea: [aicodeking/leanrea](https://github.com/aicodeking/leanrea) (MIT). This port keeps its license and copyright notice.
