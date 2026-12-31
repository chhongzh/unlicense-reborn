# Unlicense Reborn <img src="assets/unlicense.ico" width="40">

[![CI status](https://github.com/chhongzh/unlicense-reborn/actions/workflows/check.yml/badge.svg?branch=integration)](https://github.com/chhongzh/unlicense-reborn/actions/workflows/check.yml) [![Minimum Python version](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/) [![License](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

A Python 3 tool to dynamically unpack executables protected with
Themida/WinLicense 2.x and 3.x.

> **This is an integration fork** of
> [ergrelet/unlicense](https://github.com/ergrelet/unlicense) that merges the
> work of its community forks (whiteo, david568303, Fyyre, koast18, much12,
> nananu7, bubbles-wow and others listed under Credits) into one code base.
> Original commit authorship is preserved in the git history. See
> [CHANGELOG.md](CHANGELOG.md) for the full list of fixes and features.

Warning: This tool will execute the target executable. Make sure to use this
tool in a VM if you're unsure about what the target executable does.

Note: You need to use a 32-bit Python interpreter to dump 32-bit executables.

Note: dumping needs the `pyscylla` package, which currently publishes wheels
for CPython 3.11 to 3.14 only. On CPython 3.15 the tool installs and runs
`detect`, `inspect`, `doctor` and the MCP server, but `unpack` reports that
`pyscylla` is unavailable. Use a 3.11-3.14 interpreter (or the Win7 build
below) to dump targets.

### Windows 7 legacy targets

The existing published release build uses Python 3.9 or newer and therefore
cannot run on Windows 7.  For a target that only runs on Windows 7, build
Unlicense with **CPython 3.8.10**, the final CPython release with Windows 7
support:

```powershell
# Build x64 Unlicense with a 64-bit Python 3.8 interpreter.
powershell -ExecutionPolicy Bypass -File .\scripts\build_win7.ps1 `
  -PythonPath C:\Python38-x64\python.exe

# Build x86 Unlicense separately with a 32-bit Python 3.8 interpreter.
powershell -ExecutionPolicy Bypass -File .\scripts\build_win7.ps1 `
  -PythonPath C:\Python38-x86\python.exe
```

Run the matching build and the protected target together inside the same
Windows 7 SP1 guest (or an isolated Windows 7 test machine):

```powershell
.\unlicense-win7-x86.exe unpack .\protected-x86.exe --verbose --timeout 60 `
  --diagnostic-output unlicense-diagnostics.json
```

Some licensed applications include the executable name in their runtime
identity checks. To test such a target without overwriting the protected
input, write the dump into a separate runtime directory while preserving its
original filename:

```powershell
.\unlicense-win7-x86.exe unpack C:\protected\Titanium.exe --verbose `
  --timeout 60 --native-trace-timeout 60000 `
  --diagnostic-output Titanium-diagnostics.json `
  --output-directory C:\runtime-copy
```

This produces `C:\runtime-copy\Titanium.exe`. Populate that directory with
the target's normal DLLs, license files, and data before running the result.
Unlicense refuses to overwrite either the protected input or an existing file
at the identity-preserving output path.

When native tracing causes a bundled local DLL to appear only temporarily,
Unlicense preserves it before terminating the initialized target. If its
backing file has already been removed, the tool reconstructs the named DLL
from its mapped PE sections. The diagnostic and validation JSON reports list
each `materialized_runtime_modules` result as copied, reconstructed, already
present, or failed.

The optional diagnostic report contains PE metadata, loaded-module names,
small byte windows around detected import wrappers, and emulation failures. It
does not contain the complete protected or unpacked executable. Themida 2.x
heap-based wrappers are emulated without entering the real Windows heap, which
allows import resolution to continue past calls such as `RtlAllocateHeap`.
When native tracing is enabled, the report also stores per-wrapper probe
addresses, counters, timeouts, and errors so failures can be diagnosed without
sharing the protected executable.

Exception-driven wrappers can optionally be resolved by briefly executing the
target after its OEP under Frida Stalker:

```powershell
.\unlicense-win7-x86.exe unpack .\protected-x86.exe --verbose --timeout 60 `
  --native-trace-timeout 1500 `
  --diagnostic-output unlicense-diagnostics.json
```

The native fallback is disabled by default because it lets the target execute
normally for the requested number of milliseconds. Use it only in an isolated
test system where target-side effects are acceptable.

Trace collection has its own bounded 10-to-30-second deadline, scaled from the
requested native trace window. Stalker is detached from every observed thread,
but its code cache is left for process teardown instead of being reclaimed
synchronously; on heavily threaded Windows 7 bundles that reclamation could
block Frida long enough to discard an otherwise successful trace.

The same native window also discovers import call sites that actually reach a
DLL export, even when the intermediate wrapper remains inside the unpacked
`.text` section. Only the existing six-byte Themida patterns are accepted, and
the host revalidates each call site before patching it. A call site observed
with different export destinations or without enough patch space is left
untouched and reported in the diagnostic JSON.
Frame-relative six-byte calls such as `FF 95 disp32` (`CALL [EBP+disp32]`) are
also supported. Their original register-relative slot is replaced in place by
an absolute reference to the reconstructed IAT. Forwarded exports that enter a
same-named KERNELBASE implementation retain the first public import module.

If neither static nor native wrapper recovery produces an import, Unlicense
preserves the dumped image's existing import directory and bypasses Scylla's
empty-table reconstruction. Automatic Scylla IAT searching is intentionally
disabled: its permissive advanced heuristic can return unrelated mapped memory
and malformed candidates have been observed to crash the native fixer before
Python can recover. The validation JSON records the selected
`iat_reconstruction_strategy` and runtime IAT range.

`--native-trace-timeout` and `--active-wrapper-probe` may be combined. The
explicit native-trace window always runs first on the dump target; a
sacrificial instance is started afterwards only for wrappers that remain
unresolved. The native timeout is never discarded merely because the
sacrificial fallback is enabled.

If tracing the dump target is undesirable, 32-bit targets can instead trace
the normal startup path in one sacrificial target instance:

```powershell
.\unlicense-win7-x86.exe unpack .\protected-x86.exe --verbose --timeout 60 `
  --active-wrapper-probe `
  --active-probe-timeout 5000 `
  --diagnostic-output unlicense-diagnostics.json
```

The dump target remains blocked at its OEP. All unresolved wrapper addresses
are translated to the clone by module RVA, Stalker is installed once, and the
clone is released for the requested window so the program reaches APIs through
its genuine exception handlers and arguments. Resolved exports are translated
back by module and name instead of assuming equal ASLR addresses. No wrapper is
called from a synthetic thread and only one clone is live at a time.

`--active-probe-timeout` controls the natural-execution window (100 to 60000
milliseconds, default 5000). Sacrificial startup uses the main `--timeout`
budget and retries twice by default; use
`--active-probe-startup-retries 0` to disable retries. Cleanup does not depend
on a responsive Frida script: Unlicense force-terminates the clone and its child
process tree first, preventing timed-out RPCs from leaving instances behind.
Use this option only in a disposable, isolated VM snapshot because the clone
executes normally during the trace window. The primary target also retries once
by default when early WinLicense startup is intermittent; set
`--oep-startup-retries 0` to disable that retry.

### OEP strategies

`--oep-strategy` selects how the original entry point is detected:

* `auto` (default): `guard` for Themida 2.x and DLLs, `hook` for Themida 3.x
  executables.
* `guard`: hardware-breakpoint / exception guard. Required by Themida 2.x
  native tracing.
* `hook`: hooks `NtProtectVirtualMemory` and dense-polls the OEP page.
* `poll`: user-mode page polling only, no agent-side OEP hooks. Combine with
  the 3.x freeze flow when hooks disturb the protector.

### .NET assemblies

.NET executables are detected statically (COM descriptor directory) and at
runtime (`clr.dll` loading). Unlicense lets the runtime settle for
`DOTNET_SETTLE_SECONDS` before dumping so the module constructor has unpacked
the assembly. .NET DLLs are not supported.

### License guard diagnostics

Set `UNLICENSE_GUARD=1` to load the opt-in combined guard agent
(`hwbreak_agent.js` + `spike2_agent.js` + `frida.js`). Set
`UNLICENSE_GUARD_SKIP_OEP=1` to arm the guard without the OEP hook for
diagnosing guard-only failures.

The rebuilt output preserves the original executable overlay, which is
important for single-file bundles that append DLLs or metadata after the PE
sections. Unlicense also writes `unpacked_<target>.validation.json` beside the
dump. This bounded post-build check records the recovered entry point, section
layout, import/IAT directories, resource preservation, and overlay size.
The live target is terminated as soon as memory capture finishes, before the
file-only reconstruction phase.

Unlicense is not a remote dumper: Frida starts the target locally and Scylla
opens that local process ID.  Consequently, running Unlicense on Windows 10/11
while the target runs in a Windows 7 VM will not work without replacing the
Scylla dumping backend.  If the protected target detects virtual machines, use
an isolated physical/dual-boot Windows 7 system instead.  Take a snapshot (when
using a VM) and disconnect unneeded network access before executing a target.

The guest should have Windows 7 SP1, the Universal CRT update (KB2999226), and a
Windows 7-compatible Visual C++ runtime, such as the 14.29.x redistributable.
The Unlicense build architecture must match the target architecture.

## Features

* Handles Themida/Winlicense 2.x and 3.x
* Handles 32-bit and 64-bit PEs (EXEs and DLLs)
* Handles 32-bit and 64-bit .NET assemblies (EXEs only)
* Recovers the original entry point (OEP) automatically
* Recovers the (obfuscated) import table automatically
* Selectable OEP detection strategies (`guard`, `hook`, `poll`, `auto`)
* Pointer-table imports, import stubs and 5-byte relative call patching
* Pass command-line arguments to the protected program (`--args`)
* `click`-based CLI with structured JSON output and stable exit codes
* MCP server (`unlicense mcp`) for AI agents and editors
* `uv`-managed packaging with a Python 3.15 pin

## Known Limitations

* Doesn't handle .NET assembly DLLs
* Doesn't produce runnable dumps in most cases
* Resolving imports for 32-bit executables packed with Themida 2.x is pretty slow
* Requires a valid license file to unpack WinLicense-protected executables that
  require license files to start

## How To

### Install

The project is managed with [uv](https://docs.astral.sh/uv/) and pins Python
3.15 in `.python-version`. To dump targets, use Python 3.11-3.14 because
`pyscylla` has no 3.15 wheel yet:

```powershell
uv python install 3.14
uv sync --python 3.14
uv run unlicense --help
```

To install the CLI globally from source:

```powershell
uv tool install git+https://github.com/chhongzh/unlicense-reborn.git
```

or with `pip`:

```powershell
pip install git+https://github.com/chhongzh/unlicense-reborn.git
```

CI builds standalone 32-bit and 64-bit executables on every push. Open the
latest [PyInstaller Check run](https://github.com/chhongzh/unlicense-reborn/actions/workflows/pyinstaller.yml)
and download the `unlicense-py3.14-x86` or `unlicense-py3.14-x64` artifact.
Note that GitHub keeps those artifacts for 3 days and only serves them to
signed-in users.

You can also build the executable yourself by running PyInstaller against
`unlicense.spec`. Remember to build with a 32-bit interpreter if you need to
dump 32-bit targets.

Prebuilt executables of upstream 0.4.0 are available in the
[upstream releases](https://github.com/ergrelet/unlicense/releases), but they
predate every fix listed in the CHANGELOG.

### Use

If you don't want to deal with the command-line interface (CLI) you can drag
and drop the target binary onto the appropriate (32-bit or 64-bit) `unlicense`
executable; a bare path is routed to `unpack`.

The CLI is built with `click`:

```
Usage: unlicense [OPTIONS] COMMAND [ARGS]...

  Unpack executables protected with Themida/WinLicense 2.x and 3.x.

Options:
  --version   Show the version and exit.
  -h, --help  Show this message and exit.

Commands:
  detect   Detect the packer version of PE_FILE.
  doctor   Report the Python environment and dependency availability.
  inspect  Show sections, data directories and dump compatibility of PE_FILE.
  mcp      Run the Model Context Protocol server exposing unlicense as tools.
  unpack   Unpack PE_TO_DUMP and rebuild its imports.
```

Unpack a target:

```powershell
unlicense unpack .\protected.exe --verbose --timeout 60 --json
```

Useful `unpack` options:

* `--oep-strategy [auto|guard|poll|hook]` (default `auto`)
* `--args "..."` passes command-line arguments to the protected program or
  DLL entry point
* `--output-directory DIR` writes the dump under `DIR` keeping the input name
* `--force-oep RVA` (hex or decimal) and `--target-version [2|3]`
* `--no-imports` dumps the image without import recovery
* `--diagnostic-output FILE` writes the Themida 2.x diagnostic JSON
* `--native-trace-timeout MS`, `--active-wrapper-probe`,
  `--active-probe-timeout MS`, `--active-probe-startup-retries N`
* `--json` prints the structured result on stdout and errors as
  `{"status": "error", "exit_code": N, "error": "..."}`

Exit codes: `0` success, `2` unsupported target or usage error, `1` runtime
failure. Run `unlicense inspect target.exe --json` to inspect sections and
dump compatibility before unpacking, and `unlicense doctor --json` to check
the environment.

### MCP server (AI-native)

`unlicense mcp` runs a [fastmcp](https://github.com/jlowin/fastmcp) server over
stdio (default) or HTTP:

```powershell
unlicense mcp                      # stdio, for MCP clients
unlicense mcp --transport http --host 127.0.0.1 --port 8765
```

Example client configuration (Claude Desktop / Claude Code / other MCP hosts):

```json
{
  "mcpServers": {
    "unlicense": {
      "command": "unlicense",
      "args": ["mcp"]
    }
  }
}
```

Tools: `inspect_pe(path)`, `detect_packer(path)`, `unpack_executable(path,
...)`, `environment_info()`. Prompt: `unpack_workflow(path)`. Every tool
returns JSON-serializable dicts and reports failures as
`{"status": "error", "exit_code": N, "error": "..."}` instead of raising.
`AGENTS.md` documents the tool schemas, exit codes and result fields for
coding agents.

### Analyze the dump

Unlicense doesn't devirtualize code protected with Themida's VM or mutation
macros. To find which parts of a dump still depend on Themida, open the dump in
IDA and run `scripts/ida_find_themida_refs.py` (IDA 7.4 or later with
IDAPython) or `scripts/ida_find_themida_refs.idc` (IDA 7.0 or later, no Python
needed) with File > Script file... It lists every jump, call and code pointer from the
`.text` section into Themida's sections (likely VM entries, mutated code,
SDK calls...) and saves them as a CSV file next to the IDB.

## Credits

Original author: [Erwan Grelet](https://github.com/ergrelet). This fork keeps
the upstream GPL-3.0-or-later license.

Integrated fork work, with authorship preserved in the git history:

* [whiteo](https://github.com/whiteo/unlicense): scanner bounds, patchability,
  export-hash collisions, emulation bounds, IAT fixes, loader lock, ANSI
  detection, batch memory writes, verbose gating.
* [david568303](https://github.com/david568303): native Frida Stalker wrapper
  tracing, sacrificial probe process, frame-relative imports, runtime module
  preservation, overlay preservation, per-page protection patching, Win7
  CPython 3.8 build path.
* [Fyyre](https://github.com/Fyyre): pointer-table imports, import stubs,
  5-byte relative call patching, LIEF 0.14/1.0 compatibility, `.loadcon`
  detection, suspended `CreateProcessW` spawn, rundll32 ordinal entry, x64 OEP
  resolution.
* [koast18](https://github.com/koast18): `.text` probe fix, static and runtime
  .NET detection, opt-in license guard agents.
* [much12](https://github.com/much12): `SetCurrentDirectoryW` emulation, IDA
  Themida reference scripts.
* [nananu7](https://github.com/nananu7): fixes merged into the integration
  branch.
* [bubbles-wow](https://github.com/bubbles-wow): OEP strategies (`guard`,
  `hook`, `poll`), Win32 process controller, 3.x IAT scan widening, CRT OEP
  correction, freeze flow.
* [xeonise](https://github.com/xeonise), [phit666](https://github.com/phit666),
  [Nyabsi](https://github.com/Nyabsi),
  [xHector1337](https://github.com/xHector1337): target-argument passing and
  packaging modernization ideas.
