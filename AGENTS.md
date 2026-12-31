# AGENTS.md

Guidance for coding agents working in this repository.

## What this is

Unlicense Reborn dynamically unpacks Windows executables protected with
Themida/WinLicense 2.x and 3.x. It spawns the target under Frida, waits for the
original entry point (OEP), dumps the image with pyscylla and rebuilds imports
with LIEF. Windows only. Targets are executed locally, so only unpack samples
you are allowed to run, preferably in a VM.

## Layout

- `unlicense/application.py`: click CLI (`unpack`, `detect`, `inspect`,
  `doctor`, `mcp`), orchestration, result dict, exit codes.
- `unlicense/frida_exec.py`: Frida spawn/attach, `FridaProcessController`
  (Win32 memory access), OEP triggers, guard/hook/poll strategies.
- `unlicense/resources/frida.js`: agent-side OEP detection and memory RPCs.
- `unlicense/winlicense2.py`: 2.x wrapper scan, hash matching, emulation, IAT
  rebuild, call-site patching, import stubs.
- `unlicense/winlicense3.py`: 3.x IAT search/unwrap, dump post-processing.
- `unlicense/emulation.py`: Unicorn wrapper emulation.
- `unlicense/imports.py`: wrapped import scanner and slot model.
- `unlicense/dump_utils.py`: pyscylla dump/fix/rebuild, LIEF post-processing,
  `.NET` detection.
- `unlicense/target_info.py`: `get_target_info`, `get_environment_info`.
- `unlicense/mcp_server.py`: fastmcp server.
- `unlicense/oep_polling.py`, `external_exports.py`, `license_guard.py`,
  `runtime_modules.py`, `process_control.py`, `lief_utils.py`.

## CLI contract

`unlicense unpack PE_TO_DUMP [OPTIONS]` returns exit code:

- `0` success
- `1` missing file, output would overwrite the input or an existing file
- `2` unsupported/undetected packer, bad option, strategy not valid for DLLs
- `4` OEP or `.text` section not detected
- `5` dump or .NET dump failed

A bare path as the first argument (`unlicense target.exe`) is routed to
`unpack`. `--json` prints a single JSON object on stdout; logs go to stderr.
Error objects are `{"status": "error", "exit_code": N, "error": "..."}`.
Success objects have keys: `status`, `target`, `version`, `oep_strategy`,
`dotnet`, `image_base`, `oep`, `oep_rva`, `output`, `validation_report`,
`validation`, `diagnostic_report`, `duration_seconds`.

## MCP tools

`unlicense mcp [--transport stdio|http] [--host H] [--port P]`.

- `inspect_pe(path)` -> same dict as `unlicense inspect --json`
- `detect_packer(path)` -> subset: path, is_pe, architecture, machine,
  is_dotnet, detected_version, supported_versions, interpreter_can_dump
- `unpack_executable(path, timeout=10, oep_strategy="auto", target_version=None,
  force_oep=None, no_imports=False, native_trace_timeout=0,
  active_wrapper_probe=False, active_probe_timeout=5000,
  output_directory=None, diagnostic_output=None, target_arguments=None,
  verbose=False)` -> unpack result or error dict
- `environment_info()` -> same dict as `unlicense doctor --json`
- Prompt `unpack_workflow(path)`

## Development

```powershell
uv sync                    # Python 3.14 pinned; dev group installed
uv run pytest -q -p no:faulthandler
uv run yapf -r -d unlicense tests
uv run mypy --strict unlicense
node --check unlicense/resources/frida.js
```

`pyscylla` publishes wheels for CPython 3.11-3.14 only. The default pin is
3.14 so dumping works out of the box. On 3.15 the package imports and tests
pass, but dumping needs 3.11-3.14 (`uv sync --python 3.14`).

There is no compiled build (no PyInstaller spec or workflow). Users install
the pure-Python package with `uv tool install git+https://github.com/chhongzh/unlicense-reborn.git`
or run it from a checkout with `uv run unlicense`.

Do not push to GitHub unless asked. Preserve original author attribution when
merging fork work.
