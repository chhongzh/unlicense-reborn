# Changelog

## [Unreleased]
### Added
- Integrate the community forks into one code base, preserving original
  commit authorship: nananu7, whiteo, david568303, Fyyre, koast18, much12,
  bubbles-wow, xeonise, phit666, Nyabsi, xHector1337.
- OEP detection strategies `--oep-strategy auto|guard|poll|hook`, a Win32
  `FridaProcessController` (OpenProcess/ReadProcessMemory/WriteProcessMemory/
  VirtualProtectEx/VirtualQueryEx), 3.x freeze flow and IAT scan widening,
  and MSVC CRT entry-point correction of dumped 3.x images (bubbles-wow).
- Themida 2.x pointer-table imports, import stub caves, pointer redirection
  and 5-byte relative call patching through stubs (Fyyre).
- Static and runtime .NET detection with a settle delay, and the opt-in
  `UNLICENSE_GUARD` combined guard agent (koast18).
- `SetCurrentDirectoryW` emulation and the IDA Themida reference scripts
  (much12).
- Native Stalker wrapper tracing, sacrificial probe process, frame-relative
  imports, runtime module reconstruction, overlay preservation and per-page
  protection patching (david568303).
- Replace `fire` with a `click` CLI: `unpack`, `detect`, `inspect`, `doctor`
  and `mcp`, with `--json` structured output, stable exit codes and
  `--args` for target command-line arguments.
- MCP server via `fastmcp` exposing `inspect_pe`, `detect_packer`,
  `unpack_executable`, `environment_info` and the `unpack_workflow` prompt.
- `unlicense/target_info.py` backing `detect`, `inspect`, `doctor` and MCP.
- Migrate packaging to PEP 621 with `uv` (`.python-version` 3.14, `uv.lock`,
  dependency groups, uv-based CI). `pyscylla` is optional at import time so
  the tool also installs on CPython 3.15; dumping reports a clear error
  there.
- `AGENTS.md` describing the CLI, MCP tools, result schema and exit codes.
- Add an IDA script (`scripts/ida_find_themida_refs.py`, or `.idc` without IDAPython) listing references from the dump's `.text` section into Themida's sections

### Removed
- PyInstaller packaging (`unlicense.spec`, the PyInstaller CI workflow, the
  `pyinstaller` dev dependency) and the CPython 3.8 Windows 7 build script and
  requirements file. Unlicense is distributed only as a pure-Python package
  installed with `uv tool` (or run from a checkout with `uv run`).

### Fixed
- Improve reliability of DLL unpacking
- Fix DLL unpacking by safely releasing loader lock on x86 and x64
- Set spawned process working directory and absolute path to allow resolving local dependencies
- Fix out-of-bounds reads that aborted the import call site scan near the end of a section
- Do not patch import call sites that are too short to hold the replacement instruction
- Discard export hashes claimed by several exports instead of resolving wrappers to an arbitrary one
- Treat wrappers that emulate to a non-export as unresolved
- Bound wrapper emulation and ignore its result when it did not resolve
- Fix the IAT candidate size, start search and page walk for Themida/WinLicense 3.x
- Pass the DLL and its entry point to `rundll32` as a single argument
- Use the SysWOW64 `rundll32` when running a 32-bit interpreter
- Load DLLs with their own directory on the loader search path
- Fix a hang when unprotecting potential OEP ranges one page at a time
- Report the OEP of a DLL through the `DllMain` path on execution faults reported as reads
- Only emit ANSI colors when the console can interpret them
- Fix a temporary file name collision while dumping

### Changed
- Batch import call site patches to cut the number of RPC round-trips
- Gate the frida agent's per-event logging behind `--verbose`

### Added
- Add compact Themida 2.x wrapper diagnostics and in-memory PE candidate
  reporting.
- Add an opt-in native Frida Stalker fallback for exception-driven wrappers.
  It follows worker threads created by bundled applications and reports trace
  counters for troubleshooting paths that were not executed.
- Add opt-in, bounded natural-execution tracing in a sacrificial 32-bit target,
  translating call sites by image RVA and exports back by module and name.
- Add host-side hard deadlines to OEP setup and wrapper-tracing RPCs so a
  stalled Frida agent cannot block the controller indefinitely.
- Add bounded sacrificial-process startup retries with visible progress and use
  the requested OEP timeout instead of an unrelated fixed ten-second limit.
- Add a bounded JSON post-build validation report for the OEP, executable entry
  section, import directories, resources, and bundle overlay.
- Discover executed Themida 2.x imports from exported-API return addresses
  during native tracing. This recovers wrappers located inside a large unpacked
  `.text` section that the original outside-section heuristic cannot see.

### Fixed
- Recognize Themida 2.x's complete LoadLibraryA/W and LoadLibraryExA/W hook
  family and rebuild those call sites as real imports. These hooks were
  previously classified as internal application calls, leaving standalone
  dumps dependent on protector-owned heap records that are invalid after a
  restart.
- Detect the exact Themida 2.x private-state integrity guard that dereferences a
  process-only allocation after restart and replace its entry with the guard's
  normal success result. This avoids an access violation in the protector
  runtime without using target-specific addresses or modifying application
  code.
- Preserve a clean snapshot of every PE section at the blocked OEP when native
  tracing is enabled. After import reconstruction, restore that snapshot in
  the output while retaining the rebuilt IAT call sites. This prevents late
  tracing from serializing stale heap pointers, locks, handles, and linked-list
  state into the executable.
- Recover six-byte frame-relative import calls such as `FF 95 disp32`
  (`CALL [EBP+disp32]`) observed in Themida's runtime sections. They are now
  safely rewritten in place as `FF 15 [IAT]`, including call sites outside the
  original `.text` section with page protections restored after patching.
- Treat consecutive entries into same-named forwarded exports (for example
  `kernel32!Sleep` followed by `KERNELBASE!Sleep`) as one loader-stable import
  instead of an address conflict.
- Disable automatic Scylla IAT searching when verified import recovery is
  empty. Its advanced heuristic returned `0x330a1c` bytes of unrelated memory
  for the test bundle; even a trimmed fragment caused an access violation
  inside `pyscylla.fix_iat`. The native fixer now only receives IATs built from
  verified Unlicense resolutions.
- Record bounded examples of exported API calls that native tracing observed
  but could not safely patch, including the return window and destination.
  This makes unsupported call-site patterns diagnosable without another noisy
  full trace.
- Terminate the live target immediately after memory capture and IAT
  materialization; Scylla/LIEF file reconstruction no longer leaves the
  protected application running in the background.
- When Themida 2.x recovery produces no imports, skip `fix_iat(0, 0)` and
  preserve the memory dump's existing import directory instead of rebuilding
  it from an empty table.
- Revalidate every dynamically observed call site on the host and only patch
  six-byte Themida patterns with one stable export destination. Conflicting or
  ordinary five-byte calls are preserved rather than overwritten.
- Return native wrapper-trace results before Frida Stalker code-cache
  reclamation and scale the bounded collection deadline with the trace window.
  This prevents a successful 60-second trace of a heavily threaded bundle from
  being discarded by the previous fixed ten-second collection timeout.
- Normalize all CLI boolean values independently of capitalization. With Fire
  0.4, a value such as `--active_wrapper_probe=false` previously arrived as a
  truthy string and unexpectedly enabled the sacrificial trace.
- Always honor an explicit `--native_trace_timeout` when sacrificial tracing is
  also enabled. Native tracing now runs first and the clone is only used for
  wrappers that remain unresolved.
- Treat export control-flow loops as bounded, deterministic hash input instead
  of emitting per-function abort warnings, retain every export involved in a
  fingerprint collision, and defer ambiguous matches to emulation/native
  tracing instead of selecting an address by enumeration order.
- Replace synthetic per-wrapper thread execution with one bounded natural-run
  trace in a clone blocked at its real OEP. This lets exception-driven wrappers
  receive their genuine thread state and arguments.
- Terminate sacrificial process trees before making any cleanup RPC, preventing
  a timed-out Frida dispatcher from deadlocking cleanup and leaving multiple
  target instances alive.
- Handle an empty resolved-import set without requesting a zero-byte remote
  allocation, and report a destroyed dump session without an uncaught traceback.
- Simulate Windows heap APIs while resolving import wrappers instead of
  executing the real heap implementation with an incomplete emulated PEB.
- Bound wrapper emulation and keep synthetic heap allocation local to Unicorn
  so a paused target cannot stall a nested Frida RPC indefinitely.
- Simulate RTL string and boundary-descriptor cleanup calls used as wrapper
  noise, and report INT3-based wrappers without treating them as resolved.
- Avoid printing raw ANSI color sequences in the Windows 7 console.
- Re-arm OEP pages after `NtProtectVirtualMemory` completes and detect any
  protection range that overlaps the expected code, fixing missed OEP events
  in subsequent protected instances.
- Stop the EXE OEP-discovery exception handler from swallowing faults after the
  OEP is found, allowing INT3/access-violation import wrappers to reach their
  own Themida exception handlers during native probing.
- Recognize wrapper candidates that return without reaching an export as
  internal calls instead of corrupting them into fake imports.
- Use separate Scylla input/output paths and preserve the original PE overlay
  after LIEF rebuilding so appended bundle payloads are not truncated.
- Keep post-`NtProtectVirtualMemory` OEP rearming isolated to sacrificial
  targets and remove execute permission only, preventing the primary target
  from faulting while Themida is still preparing its code section.
- Retry intermittent primary and sacrificial OEP startup automatically.
- Preserve non-export call targets already located inside external DLLs instead
  of hash-matching them to unrelated exports, preventing observed false import
  rewrites such as an msvcrt target becoming `WLDAP32!ldap_set_dbg_routine`.

## [0.4.0] - 2023-08-14
### Added
- Add a `--no_imports` option that allows dumping PEs at the original entry point without fixing imports

### Fixed
- Fix a potential deadlock when dumping DLLs
- Improve version detection for Themida/Winlicense 2.x
- Improve version detection for Themida/Winlicense 3.x
- Improve .text section detection for Themida/Winlicense 3.x
- Fix `lief.not_found` exception happening when dumping certain MinGW EXEs
- Fix TLS callback detection for some 32-bit EXEs
- Handle wrapped imports from Themida/Winlicense 3.1.4.0
- Improve IAT search algorithm for Themida/Winlicense 3.x
- Allow unpacking EXEs that require admin privilege at medium integrity level
- Properly skip DllMain invocations on thread creation/deletion when dumping DLLs

### Changed
- Silence some misleading "error" logs that were emitted

## [0.3.0] - 2022-07-22
### Fixed
- Fix a couple of bugs with the IAT search and resolution for Themida/Winlicense 3.x
- Fix potentially invalid IAT truncations for Themida/WinLicense 3.x
- OEP detection now works in a runtime-agnostic manner (and handles virtualized entry points and Delphi executables)
- TLS callbacks are now properly detected and skipped

## [0.2.0] - 2022-05-31
### Added
- Handle unpacking of 32-bit and 64-bit DLLs
- Handle unpacking of 32-bit and 64-bit .NET assembly PEs (EXE only)
- OEP detection times out after 10 seconds by default. The duration can be
  changed through the CLI.

### Fixed
- Improve .text section detection for Themida/Winlicense 2.x

## [0.1.1] - 2022-04-06
### Fixed
- Fix IAT patching in some cases for Themida/Winlicense 3.x
- Fix inability to read remote chunks of memory bigger than 128 MiB
- Improve version detection to handle packed Delphi executables
- Improve IAT search algorithm for Themida/Winlicense 3.x
- Gracefully handle bitness mismatch between interpreter and target PEs
- Fix IAT truncation issue for IATs bigger than 4 KiB

## [0.1.0] - 2021-11-13

Initial release with support for Themida/Winlicense 2.x and 3.x.  
This release has been tested on Themida 2.4 and 3.0.
