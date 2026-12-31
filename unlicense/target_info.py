"""Structured, JSON-serializable inspection of a PE target."""

import os
import platform
import struct
import sys
from importlib import metadata
from typing import Any, Dict, List, Optional

import lief

from . import dump_utils
from .dump_utils import (describe_data_directories, interpreter_can_dump_pe,
                         is_dotnet_pe, probe_text_sections)
from .lief_utils import (header_machine, lief_pe_data_directories,
                         lief_pe_sections, section_mem_execute,
                         section_name_str)
from .version_detection import detect_winlicense_version

SUPPORTED_VERSIONS = [2, 3]
_MACHINE_ARCHITECTURES = {
    "I386": ("x86", 4),
    "AMD64": ("x86_64", 8),
    "ARM": ("arm", 4),
    "ARM64": ("arm64", 8),
}


def _machine_name(binary: lief.PE.Binary) -> str:
    return str(header_machine(binary)).split(".")[-1]


def _pe_overlay_size(pe_file_path: str) -> Optional[int]:
    try:
        binary = lief.PE.parse(pe_file_path)
        file_size = os.path.getsize(pe_file_path)
    except Exception:  # noqa: BLE001 - best-effort metadata
        return None
    if binary is None:
        return None
    pe_size = dump_utils._get_pe_size(pe_file_path)  # pylint: disable=protected-access
    if pe_size is None:
        return None
    return max(0, file_size - pe_size)


def get_target_info(pe_file_path: str) -> Dict[str, Any]:
    """Return everything unlicense can tell about `pe_file_path` without
    running it: architecture, packer version, .NET status, sections, data
    directories and dump compatibility."""
    path = os.path.abspath(pe_file_path)
    info: Dict[str, Any] = {
        "path": path,
        "exists": os.path.isfile(path),
        "is_pe": False,
        "error": None,
    }
    if not info["exists"]:
        info["error"] = "file does not exist"
        return info

    info["size"] = os.path.getsize(path)
    try:
        binary = lief.PE.parse(path)
    except Exception as error:  # noqa: BLE001 - malformed PE
        binary = None
        info["error"] = f"failed to parse PE: {error}"
    if binary is None:
        if info["error"] is None:
            info["error"] = "failed to parse PE"
        return info

    info["is_pe"] = True
    machine = _machine_name(binary)
    architecture, pointer_size = _MACHINE_ARCHITECTURES.get(
        machine, (machine, None))
    info.update({
        "machine":
        machine,
        "architecture":
        architecture,
        "pointer_size":
        pointer_size,
        "image_base":
        hex(binary.optional_header.imagebase),
        "entry_point_rva":
        hex(binary.optional_header.addressof_entrypoint),
        "is_dotnet":
        is_dotnet_pe(path),
        "detected_version":
        detect_winlicense_version(path),
        "supported_versions":
        SUPPORTED_VERSIONS,
        "interpreter_can_dump":
        interpreter_can_dump_pe(path),
        "data_directories":
        describe_data_directories(path),
        "overlay_size":
        _pe_overlay_size(path),
    })

    sections: List[Dict[str, Any]] = []
    for section in lief_pe_sections(binary):
        sections.append({
            "name":
            section_name_str(section),
            "virtual_address":
            hex(section.virtual_address),
            "virtual_size":
            section.virtual_size,
            "raw_size":
            section.sizeof_raw_data,
            "executable":
            bool(section.has_characteristic(section_mem_execute())),
        })
    info["sections"] = sections

    text_ranges = probe_text_sections(path) or []
    info["text_sections"] = [{
        "base": hex(r.base),
        "size": r.size,
    } for r in text_ranges]
    return info


def get_environment_info() -> Dict[str, Any]:
    """Report interpreter, platform and dependency availability."""
    dependencies: Dict[str, Any] = {}
    for package in ("frida", "unicorn", "lief", "capstone", "xxhash",
                    "pyscylla", "click", "fastmcp"):
        try:
            dependencies[package] = metadata.version(package)
        except metadata.PackageNotFoundError:
            dependencies[package] = None
    return {
        "python": sys.version.split()[0],
        "python_executable": sys.executable,
        "platform": platform.platform(),
        "machine": platform.machine(),
        "pointer_size": struct.calcsize("P"),
        "dependencies": dependencies,
        "pyscylla_available": dump_utils.pyscylla_available(),
        "capabilities": {
            "dump": dump_utils.pyscylla_available(),
            "detect": True,
            "inspect": True,
            "mcp": True,
        },
    }
