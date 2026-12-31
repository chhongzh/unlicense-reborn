"""Model Context Protocol server exposing unlicense as tools.

Run with `unlicense mcp` (stdio by default) or `unlicense mcp --transport
http --port 8765`. Every tool returns a JSON-serializable dictionary, so an
agent can chain `inspect_pe` -> `detect_packer` -> `unpack_executable` and read
the validation report from the unpack result.
"""

import logging
from typing import Any, Dict, Optional

from .application import UnlicenseError, run_unlicense
from .target_info import get_environment_info, get_target_info

LOG = logging.getLogger(__name__)

INSTRUCTIONS = """\
unlicense dynamically unpacks executables protected with Themida/WinLicense
2.x and 3.x on Windows. Typical workflow:
1. inspect_pe(path) to check architecture, .NET status, sections and whether
   the current interpreter can dump the target.
2. detect_packer(path) to confirm the Themida/WinLicense major version.
3. unpack_executable(path, ...) to run the protected target under Frida,
   recover the original entry point and imports, and write the dump. The
   result contains the output path and the structural validation report.
Dumping requires pyscylla (Python 3.11-3.14); detection and inspection work
on any supported Python. Targets are executed locally: only unpack samples
you are allowed to run.
"""


def build_server() -> Any:
    from fastmcp import FastMCP  # pylint: disable=import-outside-toplevel

    mcp = FastMCP("unlicense", instructions=INSTRUCTIONS)

    @mcp.tool()
    def inspect_pe(path: str) -> Dict[str, Any]:
        """Inspect a PE file: architecture, packer version, .NET status,
        sections, data directories, overlay size and dump compatibility."""
        return get_target_info(path)

    @mcp.tool()
    def detect_packer(path: str) -> Dict[str, Any]:
        """Detect whether a PE file is protected by Themida/WinLicense and
        which major version (2 or 3) it is."""
        info = get_target_info(path)
        keys = ("path", "exists", "is_pe", "error", "architecture", "machine",
                "is_dotnet", "detected_version", "supported_versions",
                "interpreter_can_dump")
        return {key: info.get(key) for key in keys}

    @mcp.tool()
    def unpack_executable(
        path: str,
        timeout: int = 10,
        oep_strategy: str = "auto",
        target_version: Optional[int] = None,
        force_oep: Optional[int] = None,
        no_imports: bool = False,
        native_trace_timeout: int = 0,
        active_wrapper_probe: bool = False,
        active_probe_timeout: int = 5000,
        output_directory: Optional[str] = None,
        diagnostic_output: Optional[str] = None,
        target_arguments: Optional[str] = None,
        verbose: bool = False,
    ) -> Dict[str, Any]:
        """Unpack a Themida/WinLicense protected PE file and rebuild its
        imports. Returns {"status": "ok", "output": ..., "validation": ...}
        or {"status": "error", "exit_code": ..., "error": ...}. This runs the
        protected target locally under Frida."""
        try:
            return run_unlicense(
                path,
                verbose=verbose,
                no_imports=no_imports,
                force_oep=force_oep,
                target_version=target_version,
                timeout=timeout,
                diagnostic_output=diagnostic_output,
                native_trace_timeout=native_trace_timeout,
                active_wrapper_probe=active_wrapper_probe,
                active_probe_timeout=active_probe_timeout,
                output_directory=output_directory,
                oep_strategy=oep_strategy,
                target_arguments=target_arguments,
            )
        except UnlicenseError as error:
            return {
                "status": "error",
                "exit_code": error.exit_code,
                "error": error.message,
            }
        except Exception as error:  # noqa: BLE001 - report, do not crash MCP
            LOG.exception("unpack_executable failed")
            return {
                "status": "error",
                "exit_code": 1,
                "error": f"{type(error).__name__}: {error}",
            }

    @mcp.tool()
    def environment_info() -> Dict[str, Any]:
        """Report the Python version, platform and dependency availability
        (including whether dumping via pyscylla is available)."""
        return get_environment_info()

    @mcp.prompt()
    def unpack_workflow(path: str) -> str:
        """Suggested workflow for unpacking `path`."""
        return (
            f"Inspect {path} with inspect_pe, confirm the packer version "
            f"with detect_packer, then call unpack_executable on {path} and "
            "report the output path and any validation issues.")

    return mcp


def run_mcp_server(transport: str = "stdio",
                   host: str = "127.0.0.1",
                   port: int = 8765) -> None:
    mcp = build_server()
    if transport == "http":
        mcp.run(transport="http", host=host, port=port)
    else:
        mcp.run(transport="stdio")
