---
name: leanrea
description: Reverse engineer shipped Windows software with plain local CLI tools from Git Bash, no MCP. Covers native PE (EXE/DLL imports, exports, Authenticode, VersionInfo, resources, disassembly), .NET, Electron, NSIS/Inno/MSI/MSIX installers, Go/Rust/WASM binaries, APKs, SQLite, pcaps and websites. Use to explain how a feature works, extract versions/deps, compare builds, or rebuild a feature on Windows.
---

# leanrea-win: fast path (Windows, Git Bash)

You already know these tools. This file lists the fastest command per target, and the Windows traps.

## Rules
- Read-only on targets. Copy first into `D=$TMPDIR/re/<name>` (`$TMPDIR` = `/tmp` = `%TEMP%`); never write in the install dir. Reuse an extraction if one exists.
- Route by `file -b T` first (it reports PE32/PE32+, `Mono/.Net assembly`, `Nullsoft Installer`, `MSI Installer`). Cheapest inventory next; decompile last.
- Bundlers hide code (`.vite/`, `.webpack/`): search extracted trees with `rg -uu`.
- Never `cat` a big or minified file. Slice: `rg -o '.{0,200}NEEDLE.{0,200}' F | head`. Dump a disassembly once to a file, then grep it.
- Batch probes into ONE call with `;` and `echo '--- name'` markers; cap output with `head` / `-m`.
- Mark each claim **seen** (file:offset, symbol, string) or **inferred**. Not found = **unknown**, not "absent". Static reading is not observed execution.
- Missing tool: use the fallback in the same row. Install only with the user's OK (see Install).
- Aim for 2–4 tool calls: one batched recon, one or two slices, then answer.

## Shell: Git Bash; PowerShell only for Windows-native data
Prefix each recon call with this (tools installed after Claude Code started are not on its PATH; dumpbin never is; `~/tools/bin` holds sh wrappers for jadx, apktool, r2/rabin2, analyzeHeadless, ilspycmd, cdb, WABT):
```sh
P=$(powershell -NoProfile -c '[Environment]::GetEnvironmentVariable("Path","Machine")+";"+[Environment]::GetEnvironmentVariable("Path","User")' | tr -d '\r'); export PATH="$PATH:$(cygpath -up "$P"):$HOME/tools/bin:$HOME/.dotnet/tools:$HOME/.cargo/bin:/c/Program Files/Wireshark:$(ls -d ~/.rustup/toolchains/*/lib/rustlib/*/bin 2>/dev/null | head -1)"; DUMPBIN=$("/c/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe" -latest -find 'VC\Tools\MSVC\**\bin\Hostx64\x64\dumpbin.exe' 2>/dev/null | head -1)
```
Traps:
- **MSYS rewrites `/x` args** to native exes: `dumpbin /exports` → `C:/Program Files/Git/exports`. Use `-flag` (dumpbin, sigcheck, reg, logman accept it), or `MSYS_NO_PATHCONV=1 cmd`. `rg --path-separator /` must be `//`.
- **MSYS collapses `\\` to `\`** in args to native exes (rg, node, jq): write a literal backslash as `\x5c` (`[/\x5c]src`).
- **CRLF** from native tools (7z, dumpbin, PowerShell) breaks `$` anchors: `rg --crlf` or `| tr -d '\r'`.
- **Encodings**: PS 5.1 `>`/`Out-File` write UTF-16LE (grep/jq break; rg copes): redirect in bash instead. `sigcheck64` piped output is UTF-16: `| iconv -f UTF-16LE -t UTF-8`.
- **Paths**: quote everything (`Program Files`, `WindowsApps`). Give native tools `"$(cygpath -w "$T")"`. rg prints mixed `C:/a\b` paths.
- **`.cmd`/`.bat` shims** (ilspycmd ≥ 9, Ghidra) are not found by bash PATH lookup and a failing `.bat` waits on "press a key": call them through a sh wrapper with `< /dev/null`.
- **PowerShell**: single-quote the script (bash eats `$_`), pass paths via env: `P="$(cygpath -w T)" powershell -NoProfile -c '... $env:P ...'`.

## First move: one call each, paste and run (after the setup line)
Native PE:
```sh
T=./app.exe; D=$TMPDIR/re/$(basename "$T"); mkdir -p $D; cp "$T" $D/; T=$D/$(basename "$T"); file -b $T; diec $T 2>/dev/null; echo '--- HDR'; llvm-readobj --file-headers $T | rg 'Machine:|TimeDateStamp|Subsystem:|DLL_CHARACTERISTICS|CLRRuntimeHeaderSize'; echo '--- SIG+VER'; P="$(cygpath -w $T)" powershell -NoProfile -c '$s=Get-AuthenticodeSignature $env:P; "$($s.Status) $($s.SignatureType) | $($s.SignerCertificate.Subject)"; (Get-Item $env:P).VersionInfo | Format-List CompanyName,FileDescription,ProductName,FileVersion,OriginalFilename' | tr -d '\r' | rg .; echo '--- IMPORTS'; llvm-readobj --coff-imports $T | rg -o 'Name: \S+|Symbol: \w+' | sed 's/^Symbol: /  /' | head -200; echo '--- EXPORTS'; llvm-readobj --coff-exports $T | rg -o 'Name: \S+' | head -150; echo '--- RSRC'; 7z l -slt $T | rg -o '^Path = \.rsrc.*' | head; echo '--- STRINGS'; strings64 -nobanner -n 7 $T 2>/dev/null | rg '[a-z]{3}|[A-Z_]{6}' | rg -v 'A[TUVW]A[TUVW]|^[_$.@?]' | head -400; llvm-objdump -d --no-show-raw-insn -C -M intel $T > $D/dis.txt; python -I -c "import pefile,sys;p=pefile.PE(sys.argv[1],fast_load=True);p.parse_data_directories([1,13]);[print(hex(i.address),d.dll.decode(),(i.name or b'#%d'%i.ordinal).decode()) for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])+getattr(p,'DIRECTORY_ENTRY_DELAY_IMPORT',[]) for i in d.imports]" $T > $D/iat.txt; awk 'NR==FNR{m[$1]=$2"!"$3;next} /# 0x/{if($NF in m)$0=$0" <"m[$NF]">"} 1' $D/iat.txt $D/dis.txt > $D/dis.named.txt; echo '--- API CALLS'; rg -c '<[^ ]+\.dll!' $D/dis.named.txt
```
Then the API trail: `rg -n '<[^ ]+\.dll!(CreateFileW|RegOpenKeyExW|WinHttpOpen)' $D/dis.named.txt | head`, and read upward (`sed -n 'N-80,Np'`) to the `<func>:` label; stripped PEs only label exports, so stop at the previous `int3` padding.

Electron:
```sh
A="$LOCALAPPDATA/Programs/App/resources/app.asar"; X=$TMPDIR/re/asar; rm -rf $X; mkdir -p $X.src; cp "$A" $X.src/; cp -r "$A.unpacked" $X.src/ 2>/dev/null; npx -y @electron/asar extract $X.src/app.asar $X && jq '{name,version,main}' $X/package.json; find $X -path '*/node_modules' -prune -o -type f \( -name '*.js' -o -name '*.node' \) -print | head -40; ls $X.src/app.asar.unpacked/node_modules 2>/dev/null; echo '--- PRELOADS'; rg -uu -l --glob '!node_modules' 'exposeInMainWorld' $X | head; echo '--- CHANNELS'; rg -uu -o -N --no-filename "\.(invoke|send|sendSync|on|once|handle|handleOnce)\([\"'][\w$.:/-]{3,120}[\"']" $(rg -uu -l --glob '!node_modules' 'exposeInMainWorld|ipcMain\.' $X) | sort -u | head -150; echo '--- FUSES'; cp "$(dirname "$A")"/../*.exe $X.src/ 2>/dev/null; for E in $X.src/*.exe; do npx -y @electron/fuses read --app "$E" 2>/dev/null | rg 'Fuse Version' -A12 && break; done
```
Then slice: `rg -uu -o --glob '!node_modules' '.{0,250}NEEDLE.{0,250}' $X | head -20`. Minified code renames `ipcRenderer` (`a=c.ipcRenderer`), so channels are grepped as literals.

Go: `go version -m T` alone usually answers. Without Go: `rg -a -o -m1 'go1\.[0-9.]+' T; rg -a '^(path|mod|dep|build)\t' T | head -100`.

## Router
| Target (detect) | Fastest path |
|---|---|
| Native PE | Imports/exports: `llvm-readobj --coff-imports --coff-exports T` (incl. delay-load) or `"$DUMPBIN" -nologo -imports -exports T`; deps: `"$DUMPBIN" -nologo -dependents T`. checksec = `DLL_CHARACTERISTICS` (DYNAMIC_BASE, NX_COMPAT, GUARD_CF, HIGH_ENTROPY_VA). Signature: `Get-AuthenticodeSignature` (`Catalog` = system file, valid on a copy too) or `sigcheck64 -nobanner -a -h T` (first run `-accepteula`: ask). Resources: `7z x -o$D/rsrc T '.rsrc/*'` (version.txt, MANIFEST, icons). Packer/compiler/signer: `diec T`. Strings fallback: `rg -a -o '[ -~]{7,}' T` + UTF-16 `rg -a -o '(?-u)(?:[\x20-\x7e]\x00){7,}' T \| tr -d '\0'`. |
| Native code logic | Who calls an API: `r2 -q -e scr.color=0 -c 'aaa; axt sym.imp.WS2_32.dll_WSAIoctl' T` (gives the enclosing `fcn.ADDR`; `afl` lists functions, `pdf @ fcn.ADDR` prints one). Imports: `rabin2 -i T`. Text dump: `llvm-objdump -d -M intel` + `iat.txt` above. `"$DUMPBIN" -nologo -disasm:nobytes T` = MSVC view. Pseudocode (Ghidra 12 needs JDK 25+; slow: full analysis first): `analyzeHeadless "$(cygpath -w $D/gh)" p -import "$(cygpath -w T)" -scriptPath "$(cygpath -w ~/.claude/skills/leanrea)" -postScript DecompileAll.java "$(cygpath -w $D/dec.c)" 'FUN_140045ba8' -deleteProject` (regex on Ghidra names; r2 `fcn.X` = Ghidra `FUN_X`). Microsoft-built PEs (System32, inbox tools) have public PDBs: `cdb -z "$(cygpath -w T)" -c ".symfix; .reload /f T.exe; ln 0xADDR; x mod!*Name*; q"` names any address (seen: `FUN_140045ba8` = `curl!tcpkeepalive`). |
| .NET (`Mono/.Net assembly`, `CLRRuntimeHeaderSize` ≠ 0) | `ilspycmd -p -o X T`, then `rg`. P/Invoke: `rg -uu 'DllImport\|LibraryImport' X`. `"$DUMPBIN" -nologo -clrheader T`: no `IL Only` + ManagedNativeHeader ≠ 0 = ReadyToRun (IL still decompiles). Single-file (native apphost, `rg -a -c '(?-u)\x8b\x12\x02\xb9\x6a\x61\x20\x38\x72\x7b\x93\x02' T` ≥ 1): `ilspycmd -l c T` errors out listing the managed entries, then `ilspycmd --bundle-entry App.dll -p -o X T` (ilspycmd ≥ 11); or `sfextract T -o X` to dump all files (deps.json, runtimeconfig, native libs). NativeAOT (`rg -a -c 'S_P_CoreLib_\|RhpNewFast' T`): native rows. |
| Electron | `%LOCALAPPDATA%\Programs\<App>\resources\` (electron-builder), `%LOCALAPPDATA%\<App>\app-x.y.z\` (Squirrel), `C:\Program Files\<App>\`, MSIX `...\WindowsApps\<Pkg>\app\resources\`: `find "$LOCALAPPDATA" -maxdepth 5 -name app.asar`. No asar = plain `resources/app/` (VS Code): rg in place. `main` is often a loader. Surface: `rg -uu -o '.{0,120}(webPreferences\|preload:\|nodeIntegration\|contextIsolation\|sandbox\|\.node\b).{0,160}' X`. `--inspect` works only if `EnableNodeCliInspectArguments` is Enabled. |
| Web bundle / Hermes | Maps: `rg -uu -l --glob '*.map' '"sourcesContent"' X`, then `jq -r '.sources[]' M` and `jq -r '.sourcesContent[N]' M` (original TS/JS). Minified: `npx -y prettier --parser babel F > F.pretty.js`, read by line range. Hermes (`index.android.bundle`, magic `c6 1f bc 03`): `hbc-file-parser F`, `hbc-disassembler F out.hasm`, `hbc-decompiler F out.js` (pip `hermes-dec`). `.jsc` (bytenode): strings only. |
| NSIS (`Nullsoft Installer`) | `7z x -o$D T`. electron-builder: `$PLUGINSDIR/app-64.7z` → `7z x` → `resources/app.asar`. |
| Inno Setup | Version: `rg -a -o -m1 'Inno Setup Setup Data \([0-9.]+\)' T`. `innounp -v T` (list), `innounp -x -m -b -d"$(cygpath -w $D)" T`: files under `{app}\`, plus `install_script.iss` ([Files], [Registry], [Run]) and `embedded/CompiledCode.bin` (Pascal script). `innoextract -e -d $D T` works only up to 6.3. |
| MSI (`MSI Installer`) | `lessmsi l -t Property "$(cygpath -w T)"` (`-t File`, `-t CustomAction`), `lessmsi x "$(cygpath -w T)" "$(cygpath -w $D)\\"` (trailing `\`). Cached MSIs: `C:\Windows\Installer\*.msi`. |
| MSIX / Appx | `unzip -q T -d $D` (bundle: unzip the inner `*_x64.msix`), then `rg -o '<Identity[^>]+>\|<Application [^>]{0,200}\|Capability Name="[^"]+"' $D/AppxManifest.xml`. Installed: `N='*Name*' powershell -NoProfile -c 'Get-AppxPackage $env:N \| % { "$($_.Name) $($_.Version) $($_.InstallLocation)" }'`; WindowsApps is readable, copy out. |
| Go | `go version -m T`. `go tool nm T \| rg ' main\.'` unless ldflags has `-s` ("no symbols"); then names from pclntab: `rg -a -o 'MODPATH/[\w/.-]+\.\w+' T \| sort -u`. |
| Rust | `cargo audit bin T` (full deps + CVEs if built with cargo-auditable, else a partial list recovered from panic paths; fetches the RustSec db). Compiler: `rg -a -o '/rustc/[0-9a-f]{40}' T \| sort -u`. Crates: `rg -a -o '[a-z0-9_-]+-[0-9]+\.[0-9]+\.[0-9]+[/\x5c]src' T \| sort -u`. |
| ELF / Mach-O | `llvm-readobj --needed-libs --file-headers T`, `llvm-nm -D --defined-only T`, `llvm-objdump -d -M intel T`. |
| APK / Flutter | `unzip -l a.apk`; `apktool d --no-src -f -o X/res a.apk` (decoded `AndroidManifest.xml`: package, permissions, components); `jadx -d X/src --show-bad-code a.apk` then `rg` in `X/src/sources` (a few "finished with errors" are normal). `libflutter.so` = Flutter (`blutter`; snapshot hash: 32 hex at `f5 f5 dc dc`+20 in `libapp.so`); `libhermes.so` = React Native. |
| WASM | `wasm-objdump -x T \| rg -A20 '^(Import\|Export)\['` (imports `__wbindgen_*` = Rust wasm-bindgen), `wasm2wat T -o T.wat`, `wasm2c T -o T.c` (C view; the Windows WABT build has no `wasm-decompile`). |
| SQLite | Copy db + `-wal`. `sqlite3 "file:$(cygpath -w C)?mode=ro" '.tables'`, `.schema`, `SELECT * FROM t LIMIT 20`. App state: `%APPDATA%\<App>\` (`*.vscdb`, `Local Storage\leveldb`). |
| pcap / HAR | `tshark -r C -q -z conv,tcp`; `tshark -r C -T fields -e dns.qry.name -e tls.handshake.extensions_server_name -e http.request.full_uri \| sort -u`. HAR: `jq -r '.log.entries[].request \| .method+" "+.url'`. |
| Firmware | Scan: `binwalk F` (binwalk 3, `cargo install binwalk`; offsets + types, `-E` entropy). `binwalk -e` needs symlink rights (Developer Mode/admin, os error 1314): instead `7z x -o$D F` (cramfs, squashfs, ext, cpio, GPT…) or carve `dd if=F of=$D/p.bin bs=1 skip=OFF count=LEN`, or binwalk/unblob in WSL. Route each extracted binary here (ELF row). |
| Website | `curl -sL URL`, fetch the script srcs, slice. Runtime: Playwright `page.on('request')`. |
| Runtime | Procmon (admin, filter via `-LoadConfig f.pmc`): `Procmon64 -Quiet -Minimized -BackingFile "$(cygpath -w $D)\log.pml"`, `-Terminate`, `-OpenLog log.pml -SaveAs log.csv`. ETW: `logman query providers \| rg -i NAME`, `logman start t -p PROV -o t.etl -ets` (admin). Debug: x64dbg (GUI), `cdb -pv -p PID` (non-invasive attach; `cdb` wrapper resolves the WinDbg MSIX path). Modules: `powershell -NoProfile -c 'Get-Process X \| % Modules \| % ModuleName'`. Registry: `reg query 'HKCU\Software\X' -s`. |

## Speed patterns
- Imports (the capability map: WinHttp*, Crypt*, Reg*, CreateProcessW) + exports + strings + VersionInfo usually answer without disassembly. JS: native call → caller → IPC registration → preload.
- Compare versions by diffing inventories before code. Rebuild minimally, then check same inputs/outputs.

## Install (only with the user's OK)
`winget install -e --id` `GoLang.Go` (UAC; a pending UAC blocks later winget installs) · `LLVM.LLVM` (or `rustup component add llvm-tools`) · `Microsoft.Sysinternals.Sigcheck`/`.Strings`/`.ProcessMonitor` · `jqlang.jq` · `horsicq.DIE-engine` · `JurgenRathlev.innounp` · `dscharrer.innoextract` · `activescott.lessmsi` · `SQLite.SQLite` · `Microsoft.OpenJDK.21` (jadx, apktool) · `Microsoft.OpenJDK.25` (Ghidra 12) · `Microsoft.DotNet.SDK.10` · `WiresharkFoundation.Wireshark` (tshark; not on PATH) · `x64dbg.x64dbg` · `Microsoft.WinDbg` (cdb inside the MSIX). WABT `wabt-<v>-windows-x64.tar.gz` (+ `.sha256`) · `cargo install --locked binwalk cargo-audit` · `pip install hermes-dec`. GitHub zips into `~/tools/<tool>`, plus the repo's `wrappers/` copied to `~/tools/bin`: Ghidra (`NationalSecurityAgency/ghidra`, check the SHA-256 in the release notes; if headless dies with Felix "data file must be inside the data dir", set `VMARGS=-Dapplication.settingsdir=C:/Users/<you>/tools/ghidra-settings` in `support/launch.properties`), radare2 `*-w64.zip` (`checksums.txt`), jadx `jadx-<v>.zip`, apktool `apktool_<v>.jar`. `dotnet tool install -g ilspycmd` (SDK 7 only: `--version 8.2.0.7535`, no bundle support) / `sfextract` · `pip install pefile` · `cargo install cargo-audit` · npx caches `@electron/asar`, `@electron/fuses`.
