import ctypes
import functools
import logging
import os
import struct
import subprocess
import threading
import time
from ctypes import wintypes
from importlib import resources
from pathlib import Path
from typing import (List, Callable, Dict, Any, Optional, Tuple, TypeVar)

import frida
import frida.core

from . import license_guard
from .external_exports import enumerate_external_exports
from .oep_polling import (TextOepWatcher, _enumerate_modules,
                          get_remote_module_base)
from .process_control import (ProcessController, Architecture, MemoryRange,
                              ProcessControllerException,
                              QueryProcessMemoryError, ReadProcessMemoryError,
                              WriteProcessMemoryError)

LOG = logging.getLogger(__name__)
# See issue #7: messages cannot exceed 128MiB
MAX_DATA_CHUNK_SIZE = 64 * 1024 * 1024
PATCH_BATCH_SIZE = 5000
# Frida's exception classes don't share a public common base across all
# versions, so enumerate the ones that can be raised while tearing down an
# already-dead process or an already-destroyed/detached session.
_TEARDOWN_ERRORS = (frida.InvalidOperationError, frida.ProcessNotFoundError,
                    frida.TransportError, frida.core.RPCException)

OepReachedCallback = Callable[[int, int, bool], None]
T = TypeVar("T")

PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400

MEM_COMMIT = 0x1000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t)
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL
kernel32.WriteProcessMemory.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t)
]
kernel32.WriteProcessMemory.restype = wintypes.BOOL
kernel32.VirtualProtectEx.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD)
]
kernel32.VirtualProtectEx.restype = wintypes.BOOL
kernel32.VirtualQueryEx.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t
]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t

_READABLE_PROTECTIONS = frozenset({
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY
})
_WRITABLE_PROTECTIONS = frozenset({
    PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY
})
_EXECUTABLE_PROTECTIONS = frozenset({
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY
})


def _protection_to_string(protect: int) -> str:
    base = protect & 0xFF
    return ("r" if base in _READABLE_PROTECTIONS else "-") + \
           ("w" if base in _WRITABLE_PROTECTIONS else "-") + \
           ("x" if base in _EXECUTABLE_PROTECTIONS else "-")


def _string_to_protection(protection: str) -> int:
    protection = (protection + "---")[:3]
    can_read, can_write, can_execute = (protection[0] == "r",
                                        protection[1] == "w",
                                        protection[2] == "x")
    if can_execute:
        if can_write:
            return PAGE_EXECUTE_READWRITE
        if can_read:
            return PAGE_EXECUTE_READ
        return PAGE_EXECUTE
    if can_write:
        return PAGE_READWRITE
    if can_read:
        return PAGE_READONLY
    return PAGE_NOACCESS


def _call_with_timeout(operation: Callable[[], T], timeout_ms: int,
                       description: str) -> T:
    """Run a blocking Frida RPC with a host-side hard deadline."""
    completed = threading.Event()
    result: List[T] = []
    errors: List[BaseException] = []

    def invoke() -> None:
        try:
            result.append(operation())
        except BaseException as error:
            errors.append(error)
        finally:
            completed.set()

    worker = threading.Thread(target=invoke,
                              name=f"frida-rpc-{description}",
                              daemon=True)
    worker.start()
    if not completed.wait(max(0.1, timeout_ms / 1000.0)):
        raise TimeoutError(f"{description} timed out after {timeout_ms} ms")
    if errors:
        raise errors[0]
    return result[0]


def _wrapper_trace_collection_timeout(trace_timeout_ms: int) -> int:
    """Return a bounded deadline for serializing a completed native trace.

    Collection has to unfollow every observed target thread and serialize the
    trace result.  A fixed ten-second deadline is too short for large bundled
    applications after a long trace, but this RPC must still remain bounded if
    the injected agent becomes unresponsive.
    """
    return max(10000, min(30000, max(0, trace_timeout_ms) // 2 + 5000))


class FridaProcessController(ProcessController):

    def __init__(self,
                 pid: int,
                 main_module_name: str,
                 frida_session: frida.core.Session,
                 frida_script: frida.core.Script,
                 oep_watcher: Optional[TextOepWatcher] = None):
        frida_rpc = frida_script.exports

        # Initialize ProcessController
        super().__init__(pid, main_module_name,
                         _str_to_architecture(frida_rpc.get_architecture()),
                         frida_rpc.get_pointer_size(),
                         frida_rpc.get_page_size())

        # Initialize FridaProcessController specifics
        self._frida_rpc = frida_rpc
        self._frida_script = frida_script
        self._frida_session = frida_session
        self.process_exited = threading.Event()
        self._oep_watcher = oep_watcher
        self._exported_functions_cache: Optional[Dict[int, Dict[str,
                                                                Any]]] = None
        self._export_by_name_cache: Optional[Dict[Tuple[str, str], int]] = None
        self._export_by_short_name_cache: Optional[Dict[str, int]] = None
        # One handle for every external memory operation (read/write/protect/
        # query), so that they keep working while the target is frozen.
        handle = kernel32.OpenProcess(
            PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION
            | PROCESS_QUERY_INFORMATION, False, pid)
        if not handle:
            raise OSError(f"OpenProcess failed for pid {pid} "
                          f"(error {ctypes.get_last_error()})")
        self._process_handle: Optional[int] = int(handle)

    def __del__(self) -> None:
        try:
            self._close_process_handle()
        except Exception:  # noqa: BLE001 - never raise from a destructor
            pass

    def preload_frida_data(self) -> None:
        # Fetch everything the frozen dumping code will need over Frida now,
        # while the target still runs (RPCs deadlock once it is frozen).
        exports = self.enumerate_exported_functions()
        module_ranges = _enumerate_modules(self.pid)
        by_name: Dict[Tuple[str, str], int] = {}
        by_short_name: Dict[str, int] = {}
        self._cache_exports(exports, module_ranges, by_name, by_short_name)
        # The bulk enumeration excludes the main module, and the frozen code
        # also resolves kernel32 exports by name (e.g. ExitProcess in
        # _unwrap_iat). Fetch all modules' exports and explicitly resolve the
        # known kernel32 lookup while the target is still alive.
        all_exports = self._fetch_exported_functions("")
        self._cache_exports(all_exports, module_ranges, by_name, by_short_name)
        exit_process_addr = self._frida_rpc.find_export_by_name(
            "kernel32.dll", "ExitProcess")
        if exit_process_addr is not None:
            address = int(exit_process_addr, 16)
            by_name.setdefault(("kernel32.dll", "exitprocess"), address)
            by_short_name.setdefault("exitprocess", address)
        self._export_by_name_cache = by_name
        self._export_by_short_name_cache = by_short_name

    def preload_external_data(self) -> None:
        # Build the caches the frozen dumping code needs using only Win32
        # reads, since Frida RPCs cannot be served on a suspended process.
        _modules, exports = enumerate_external_exports(
            self.pid, self.read_process_memory)
        main_module = self.main_module_name.lower()
        exports_by_address: Dict[int, Dict[str, Any]] = {}
        by_name: Dict[Tuple[str, str], int] = {}
        by_short_name: Dict[str, int] = {}
        for module_name, export_name, address in exports:
            module_key = module_name.lower()
            export_key = export_name.lower()
            by_name.setdefault((module_key, export_key), address)
            by_short_name.setdefault(export_key, address)
            if module_key != main_module:
                exports_by_address.setdefault(
                    address, {
                        "type": "function",
                        "name": export_name,
                        "address": hex(address),
                    })
        self._exported_functions_cache = exports_by_address
        self._export_by_name_cache = by_name
        self._export_by_short_name_cache = by_short_name

    @staticmethod
    def _cache_exports(exports: Dict[int, Dict[str, Any]],
                       module_ranges: List[Tuple[str, int, int]],
                       by_name: Dict[Tuple[str, str],
                                     int], by_short_name: Dict[str,
                                                               int]) -> None:
        for address, export in exports.items():
            name = export.get("name")
            if not isinstance(name, str):
                continue
            for module_name, module_base, module_size in module_ranges:
                if module_base <= address < module_base + module_size:
                    by_name.setdefault((module_name.lower(), name.lower()),
                                       address)
                    break
            by_short_name.setdefault(name.lower(), address)

    def _require_not_frozen(self, method: str, detail: str = "") -> None:
        if self._frozen:
            suffix = f" {detail}" if detail else ""
            raise RuntimeError("cannot use frida RPC while process is frozen "
                               f"({method}{suffix})")

    def find_module_by_address(self, address: int) -> Optional[Dict[str, Any]]:
        self._require_not_frozen("find_module_by_address", hex(address))
        value: Optional[Dict[str,
                             Any]] = self._frida_rpc.find_module_by_address(
                                 hex(address))
        return value

    def find_module_by_name(self,
                            module_name: str) -> Optional[Dict[str, Any]]:
        self._require_not_frozen("find_module_by_name", module_name)
        value: Optional[Dict[str, Any]] = self._frida_rpc.find_module_by_name(
            module_name)
        return value

    def adopt_ready_target(self, oep: int) -> None:
        self._require_not_frozen("adopt_ready_target", hex(oep))
        self._frida_rpc.adopt_ready_target(hex(oep))

    def find_range_by_address(
            self,
            address: int,
            include_data: bool = False) -> Optional[MemoryRange]:
        info = self._query_memory(address)
        if info is None or info.State != MEM_COMMIT:
            return None
        base = int(info.BaseAddress or 0)
        size = int(info.RegionSize)
        protection = _protection_to_string(int(info.Protect))
        data = self.read_process_memory(base, size) if include_data else None
        return MemoryRange(base=base,
                           size=size,
                           protection=protection,
                           data=data)

    def find_export_by_name(self, module_name: str,
                            export_name: str) -> Optional[int]:
        if self._export_by_name_cache is not None:
            address = self._export_by_name_cache.get(
                (module_name.lower(), export_name.lower()))
            if address is None and self._export_by_short_name_cache is not None:
                # Forwarded exports resolve into another module's range.
                address = self._export_by_short_name_cache.get(
                    export_name.lower())
            if address is not None:
                return address
        self._require_not_frozen("find_export_by_name",
                                 f"{module_name}!{export_name}")
        export_address: Optional[str] = self._frida_rpc.find_export_by_name(
            module_name, export_name)
        if export_address is None:
            return None
        return int(export_address, 16)

    def enumerate_modules(self) -> List[str]:
        self._require_not_frozen("enumerate_modules")
        value: List[str] = self._frida_rpc.enumerate_modules()
        return value

    def enumerate_pe_candidates(self) -> List[Dict[str, Any]]:
        self._require_not_frozen("enumerate_pe_candidates")
        value: List[Dict[str, Any]] = self._frida_rpc.enumerate_pe_candidates()
        return value

    def trace_wrapped_imports(
            self,
            wrappers: List[Dict[str, Any]],
            timeout_ms: int,
            active_probe: bool = False,
            active_probe_timeout_ms: int = 5000,
            active_probe_profile: str = "zero") -> Dict[int, int]:
        self._require_not_frozen("trace_wrapped_imports")
        self.last_observed_imports = []
        rpc_grace_ms = 10000
        collection_grace_ms = _wrapper_trace_collection_timeout(timeout_ms)

        def setup_trace() -> None:
            self._frida_rpc.setup_wrapper_trace(wrappers,
                                                self.main_module_name)

        _call_with_timeout(setup_trace, rpc_grace_ms, "setup wrapper trace")
        if active_probe:

            def probe_trace() -> None:
                self._frida_rpc.probe_wrapper_trace(active_probe_timeout_ms,
                                                    active_probe_profile)

            _call_with_timeout(probe_trace,
                               active_probe_timeout_ms + rpc_grace_ms,
                               "active wrapper probe")
        if timeout_ms > 0:
            self._frida_script.post({"type": "block_on_oep"})
            time.sleep(timeout_ms / 1000.0)

        def collect_trace() -> Dict[str, Any]:
            trace_result: Dict[str,
                               Any] = self._frida_rpc.collect_wrapper_trace()
            return trace_result

        trace_data = _call_with_timeout(collect_trace, collection_grace_ms,
                                        "collect wrapper trace")
        value: List[Dict[str, Any]] = trace_data.get("results", [])
        observed_imports: List[Dict[str, Any]] = trace_data.get(
            "observedImports", [])
        self.last_observed_imports = observed_imports
        stats: Optional[Dict[str, Any]] = trace_data.get("stats")
        self.last_wrapper_trace_stats = stats
        if stats is not None:
            LOG.info(
                "Native trace stats: threads=%d blocks=%d wrapper_hits=%d "
                "export_hits=%d return_hits=%d observed_imports=%d "
                "observed_conflicts=%d forwarded_aliases=%d "
                "unpatchable_exports=%d "
                "active_probes=%d active_returns=%d skipped_final_apis=%d "
                "active_errors=%d", len(stats.get("threadIds", [])),
                stats.get("compiledBlocks", 0), stats.get("wrapperHits", 0),
                stats.get("exportHits", 0), stats.get("returnHits", 0),
                len(observed_imports), stats.get("observedImportConflicts", 0),
                stats.get("forwardedExportAliases", 0),
                stats.get("unpatchableExportReturns", 0),
                stats.get("activeProbes", 0),
                stats.get("activeProbeReturns", 0),
                stats.get("skippedFinalApis", 0),
                len(stats.get("activeProbeErrors", [])))
            for probe_error in stats.get("activeProbeErrors", []):
                LOG.debug("Active wrapper probe error: %s", probe_error)

        traced = {
            int(result["callAddress"], 16): int(result["address"], 16)
            for result in value
        }
        # Do not propagate one observed result to every call site sharing the
        # same wrapper address. Dispatch wrappers can choose different exports
        # from call-site state; only an actually executed call is authoritative.
        return traced

    def enumerate_module_ranges(
            self,
            module_name: str,
            include_data: bool = False) -> List[MemoryRange]:
        target = module_name.lower()
        ranges: List[MemoryRange] = []
        for name, module_base, module_size in _enumerate_modules(self.pid):
            if name.lower() != target:
                continue
            module_end = module_base + module_size
            address = module_base
            while address < module_end:
                info = self._query_memory(address)
                if info is None:
                    break
                region_base = int(info.BaseAddress or 0)
                region_size = int(info.RegionSize)
                if region_size == 0:
                    break
                next_address = region_base + region_size
                if (info.State == MEM_COMMIT
                        and module_base <= region_base < module_end):
                    protection = _protection_to_string(int(info.Protect))
                    if "r" in protection:
                        data = self.read_process_memory(
                            region_base, region_size) if include_data else None
                        ranges.append(
                            MemoryRange(region_base, region_size, protection,
                                        data))
                address = max(next_address, address + self.page_size)
        return ranges

    def _fetch_exported_functions(
        self,
        excluded_module_name: Optional[str] = None
    ) -> Dict[int, Dict[str, Any]]:
        self._require_not_frozen("enumerate_exported_functions")
        excluded = (self.main_module_name
                    if excluded_module_name is None else excluded_module_name)
        value: List[Dict[
            str, Any]] = self._frida_rpc.enumerate_exported_functions(excluded)
        return {int(e["address"], 16): e for e in value}

    def enumerate_exported_functions(self,
                                     update_cache: bool = False
                                     ) -> Dict[int, Dict[str, Any]]:
        if self._exported_functions_cache is None or update_cache:
            self._exported_functions_cache = self._fetch_exported_functions()
        return self._exported_functions_cache

    def allocate_process_memory(self, size: int, near: int) -> int:
        self._require_not_frozen("allocate_process_memory")
        buffer_addr = self._frida_rpc.allocate_process_memory(size, near)
        return int(buffer_addr, 16)

    def query_memory_protection(self, address: int) -> str:
        info = self._query_memory(address)
        if info is None or info.State != MEM_COMMIT:
            raise QueryProcessMemoryError(
                f"no committed memory at {hex(address)}")
        return _protection_to_string(int(info.Protect))

    def set_memory_protection(self, address: int, size: int,
                              protection: str) -> bool:
        if size <= 0:
            return True
        handle = self._require_handle()
        # VirtualProtectEx works on whole pages: extend the window to the
        # pages that contain [address, address + size).
        page_size = self.page_size
        start = address - (address % page_size)
        end = address + size
        end += (-end) % page_size
        old_protect = wintypes.DWORD(0)
        if not kernel32.VirtualProtectEx(
                handle, ctypes.c_void_p(start), end - start,
                _string_to_protection(protection), ctypes.byref(old_protect)):
            LOG.warning("VirtualProtectEx failed at %s (error %d)", hex(start),
                        ctypes.get_last_error())
            return False
        LOG.debug("Changed protection at %s-%s: %s (%s) -> %s", hex(start),
                  hex(end), _protection_to_string(old_protect.value),
                  hex(old_protect.value), protection)
        return True

    def read_process_memory(self, address: int, size: int) -> bytes:
        if size <= 0:
            return b""
        handle = self._require_handle()
        buffer = (ctypes.c_char * size)()
        bytes_read = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
                handle, ctypes.c_void_p(address), buffer, size,
                ctypes.byref(bytes_read)):
            raise ReadProcessMemoryError(
                f"ReadProcessMemory failed at {hex(address)} "
                f"(error {ctypes.get_last_error()})")
        if bytes_read.value != size:
            raise ReadProcessMemoryError(
                f"ReadProcessMemory short read at {hex(address)}: "
                f"{bytes_read.value} of {size} bytes")
        return buffer.raw

    def write_process_memory(self, address: int, data: List[int]) -> None:
        raw = bytes(data)
        if not raw:
            return
        handle = self._require_handle()
        buffer = (ctypes.c_char * len(raw)).from_buffer_copy(raw)
        bytes_written = ctypes.c_size_t(0)
        if not kernel32.WriteProcessMemory(handle, ctypes.c_void_p(address),
                                           buffer, len(raw),
                                           ctypes.byref(bytes_written)):
            raise WriteProcessMemoryError(
                f"WriteProcessMemory failed at {hex(address)} "
                f"(error {ctypes.get_last_error()})")
        if bytes_written.value != len(raw):
            raise WriteProcessMemoryError(
                f"WriteProcessMemory short write at {hex(address)}: "
                f"{bytes_written.value} of {len(raw)} bytes")

    def terminate_process(self) -> None:
        # Never make an RPC before terminating. A timed-out synchronous Frida
        # RPC can keep the script dispatcher occupied indefinitely; attempting
        # notify_dumping_finished() through that same dispatcher deadlocks the
        # cleanup and leaves every sacrificial target alive. taskkill operates
        # outside Frida and /T also removes children created by bundled apps.
        watcher = getattr(self, "_oep_watcher", None)
        if watcher is not None:
            try:
                watcher.stop()
                # Resume a thread parked at the OEP before tearing down.
                watcher.release_thread()
            except Exception as error:  # noqa: BLE001 - best effort teardown
                LOG.debug("Failed to stop OEP watcher: %s", error)
        try:
            self._close_process_handle()
        except Exception as error:  # noqa: BLE001 - best effort teardown
            LOG.debug("Failed to close process handle: %s", error)
        try:
            subprocess.run(["taskkill", "/PID",
                            str(self.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,
                           timeout=5,
                           check=False,
                           creationflags=getattr(subprocess,
                                                 "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.SubprocessError) as process_error:
            LOG.debug("Failed to terminate process tree PID=%d: %s", self.pid,
                      process_error)

        try:
            frida.kill(self.pid)
        except _TEARDOWN_ERRORS as frida_error:
            LOG.debug("Failed to kill process (already dead?): %s",
                      frida_error)

        try:
            self._frida_session.detach()
        except _TEARDOWN_ERRORS as frida_error:
            LOG.debug("Failed to detach session: %s", frida_error)

        process_exited = getattr(self, "process_exited", None)
        if process_exited is not None:
            process_exited.set()

    def _close_process_handle(self) -> None:
        handle = getattr(self, "_process_handle", None)
        self._process_handle = None
        if handle:
            kernel32.CloseHandle(handle)

    def _require_handle(self) -> int:
        handle = self._process_handle
        if handle is None:
            raise ProcessControllerException("process handle is closed")
        return handle

    def _query_memory(self,
                      address: int) -> Optional[MEMORY_BASIC_INFORMATION]:
        handle = self._require_handle()
        info = MEMORY_BASIC_INFORMATION()
        result = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address),
                                         ctypes.byref(info),
                                         ctypes.sizeof(info))
        if not result:
            return None
        return info


def _command_line_quotes(argument: str) -> bool:
    """Frida quotes an argv element that contains one of these."""
    return any(ch in argument for ch in (" ", "\t", "\n", "\v", "\""))


def _rundll32_entry(pe_path: Path) -> str:
    """
    First export rundll32 can call. Ordinal 0 is skipped: it is a NULL
    name to GetProcAddress, and rundll32 reports a missing entry.
    """
    ordinal = _first_export_ordinal(pe_path)
    if ordinal is None:
        return "#1"
    return "#" + str(ordinal)


def _first_export_ordinal(pe_path: Path) -> Optional[int]:
    with pe_path.open("rb") as pe_file:
        pe_file.seek(0x3C)
        e_lfanew_raw = pe_file.read(4)
        if len(e_lfanew_raw) != 4:
            return None
        e_lfanew = struct.unpack("<I", e_lfanew_raw)[0]
        pe_file.seek(e_lfanew + 6)
        number_of_sections = struct.unpack("<H", pe_file.read(2))[0]
        pe_file.seek(e_lfanew + 20)
        size_of_optional = struct.unpack("<H", pe_file.read(2))[0]
        pe_file.seek(e_lfanew + 24)
        magic = struct.unpack("<H", pe_file.read(2))[0]
        if magic == 0x10B:
            data_directory = e_lfanew + 24 + 96
        elif magic == 0x20B:
            data_directory = e_lfanew + 24 + 112
        else:
            return None

        pe_file.seek(data_directory)
        export_rva, export_size = struct.unpack("<II", pe_file.read(8))
        if export_rva == 0 or export_size == 0:
            return None

        pe_file.seek(e_lfanew + 24 + size_of_optional)
        sections: List[Tuple[int, int, int, int]] = []
        for _ in range(number_of_sections):
            header = pe_file.read(40)
            if len(header) != 40:
                return None
            virtual_size, virtual_addr, raw_size, raw_ptr = struct.unpack_from(
                "<IIII", header, 8)
            sections.append((virtual_addr, max(virtual_size,
                                               raw_size), raw_ptr, raw_size))

        def rva_to_offset(rva: int) -> Optional[int]:
            for virtual_addr, span, raw_ptr, raw_size in sections:
                if virtual_addr <= rva < virtual_addr + span:
                    delta = rva - virtual_addr
                    if delta >= raw_size:
                        return None
                    return raw_ptr + delta
            return None

        export_offset = rva_to_offset(export_rva)
        if export_offset is None:
            return None
        pe_file.seek(export_offset + 16)
        ordinal_base, number_of_functions = struct.unpack(
            "<II", pe_file.read(8))
        pe_file.seek(export_offset + 28)
        functions_rva = struct.unpack("<I", pe_file.read(4))[0]
        functions_offset = rva_to_offset(functions_rva)
        if functions_offset is None or number_of_functions == 0:
            return None

        pe_file.seek(functions_offset)
        for index in range(number_of_functions):
            function_raw = pe_file.read(4)
            if len(function_raw) != 4:
                return None
            function_rva = struct.unpack("<I", function_raw)[0]
            if function_rva == 0:
                continue
            ordinal = int(ordinal_base) + index
            if ordinal == 0:
                continue
            return ordinal
    return None


def _str_to_architecture(frida_arch: str) -> Architecture:
    if frida_arch == "ia32":
        return Architecture.X86_32
    if frida_arch == "x64":
        return Architecture.X86_64
    raise ValueError


def _get_rundll32_path() -> str:
    interpreter_is_32_bit = struct.calcsize("P") * 8 == 32
    system_root = os.environ.get("SystemRoot", "C:\\Windows")
    if interpreter_is_32_bit:
        syswow64_path = os.path.join(system_root, "SysWOW64", "rundll32.exe")
        if os.path.isfile(syswow64_path):
            return syswow64_path

    return os.path.join(system_root, "System32", "rundll32.exe")


def _prepend_to_path(directory: str) -> None:
    os.environ["PATH"] = os.pathsep.join(
        [directory, os.environ.get("PATH", "")])


_CREATE_SUSPENDED = 0x00000004


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(wintypes.BYTE)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


def _spawn_exe_suspended(
        pe_path: Path,
        target_arguments: Optional[str] = None) -> Tuple[int, int, int]:
    # frida.spawn debugs the new process. WinLicense treats that debug port
    # as a debugger and blocks on "A debugger has been found".
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOW),
        ctypes.POINTER(_PROCESS_INFORMATION)
    ]
    kernel32.CreateProcessW.restype = wintypes.BOOL
    startup = _STARTUPINFOW()
    startup.cb = ctypes.sizeof(startup)
    created = _PROCESS_INFORMATION()
    application_name = str(pe_path)
    command_line = f'"{application_name}"'
    if target_arguments:
        command_line += " " + target_arguments
    command_line_buffer = ctypes.create_unicode_buffer(command_line)
    if not kernel32.CreateProcessW(application_name, command_line_buffer, None,
                                   None, False, _CREATE_SUSPENDED, None,
                                   str(pe_path.parent), ctypes.byref(startup),
                                   ctypes.byref(created)):
        raise OSError(ctypes.get_last_error(), "CreateProcessW failed")
    return int(created.dwProcessId), int(created.hThread), int(
        created.hProcess)


def _kernel32() -> ctypes.WinDLL:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _resume_suspended(thread: int, process: int) -> None:
    kernel32 = _kernel32()
    kernel32.ResumeThread(wintypes.HANDLE(thread))
    kernel32.CloseHandle(wintypes.HANDLE(thread))
    kernel32.CloseHandle(wintypes.HANDLE(process))


def _terminate_suspended(thread: int, process: int) -> None:
    kernel32 = _kernel32()
    kernel32.TerminateProcess(wintypes.HANDLE(process), 1)
    kernel32.CloseHandle(wintypes.HANDLE(thread))
    kernel32.CloseHandle(wintypes.HANDLE(process))


HOOK_DENSE_POLL_INTERVAL = 0.0005


class HookOepTrigger:
    """Turns observed main-module NtProtectVirtualMemory events into denser
    polling.

    Detection itself is always performed by TextOepWatcher, which polls all
    threads from spawn. An event that makes any part of an original executable
    section executable only adds its calling thread to the watcher's priority
    set; events are never a prerequisite for detection.
    """

    def __init__(self, watcher: TextOepWatcher,
                 executable_section_ranges: List[MemoryRange],
                 image_base: int) -> None:
        self._watcher = watcher
        self._ranges = [(image_base + r.base, image_base + r.base + r.size)
                        for r in executable_section_ranges]
        self._armed = False

    def on_protect_event(self, payload: Dict[str, Any]) -> None:
        new_protect = int(payload['NEW']) & 0xFF
        if new_protect not in _EXECUTABLE_PROTECTIONS:
            return
        base = int(payload['BASE'], 16)
        size = int(payload['SIZE'])
        if size <= 0:
            return
        end = base + size
        if not any(base < range_end and range_start < end
                   for range_start, range_end in self._ranges):
            return
        thread_id = int(payload['TID'])
        self._watcher.add_priority_threads([thread_id])
        if not self._armed:
            self._armed = True
            LOG.info("OEP hook trigger: code sections now executable; dense "
                     "polling armed (priority: unpacker threads)")
        else:
            LOG.debug("OEP hook trigger: priority will include thread %d",
                      thread_id)


def _resolve_module_base(controller: ProcessController,
                         module_name: str) -> Optional[int]:
    """Find the base address of `module_name`, running or suspended.

    Toolhelp works for a running process; for a process created suspended
    before its loader ran, fall back to the Frida agent's own module list.
    """
    try:
        for name, base, _size in _enumerate_modules(controller.pid):
            if name.lower() == module_name.lower():
                return base
    except OSError as error:
        LOG.debug("Toolhelp module enumeration failed: %s", error)
    try:
        module = controller.find_module_by_name(module_name)
    except Exception as error:  # noqa: BLE001 - fall back to RuntimeError
        LOG.debug("Frida module lookup failed: %s", error)
        return None
    if not isinstance(module, dict):
        return None
    raw_base = module.get("base")
    if isinstance(raw_base, int):
        return raw_base
    if isinstance(raw_base, str):
        try:
            return int(raw_base, 16)
        except ValueError:
            return None
    return None


def _guard_message_handler(
    guard_handler: Callable[[Dict[str, Any], Any],
                            None], hook_state: Dict[str,
                                                    Optional[HookOepTrigger]]
) -> Callable[[Dict[str, Any], Any], None]:

    def handler(message: Dict[str, Any], data: Any) -> None:
        payload = message.get("payload") if isinstance(message, dict) else None
        if (isinstance(payload, dict)
                and payload.get("event") == "oep_hook_protect"):
            trigger = hook_state.get("trigger")
            if trigger is not None:
                trigger.on_protect_event(payload)
            return
        guard_handler(message, data)

    return handler


def spawn_and_instrument(
        pe_path: Path,
        text_section_ranges: List[MemoryRange],
        notify_oep_reached: OepReachedCallback,
        verbose: bool = False,
        setup_timeout_ms: int = 15000,
        post_protect_oep_rearm: bool = False,
        oep_strategy: str = "guard",
        park_oep_thread: bool = False,
        target_arguments: Optional[str] = None) -> ProcessController:
    pid: int
    pe_directory = str(pe_path.resolve().parent)
    target_is_dll = pe_path.suffix == ".dll"
    suspended_thread = 0
    suspended_process = 0
    if target_is_dll:
        # Use `rundll32` to load the DLL. "#0" is not an export: the ordinal
        # base is 1, and ordinal 0 is a NULL GetProcAddress name, so rundll32
        # reported "Missing entry: #0" and returned.
        rundll32_path = _get_rundll32_path()
        _prepend_to_path(pe_directory)
        dll_path = str(pe_path.absolute())
        entry = _rundll32_entry(pe_path)
        # A path Frida would quote is passed on its own so the entry stays
        # outside the quotes.
        argv: List[Any]
        if _command_line_quotes(dll_path):
            argv = [rundll32_path, dll_path, entry]
        else:
            argv = [rundll32_path, dll_path + "," + entry]
        if target_arguments:
            argv += target_arguments.split()
        pid = frida.spawn(rundll32_path, argv=argv, cwd=pe_directory)
    else:
        # frida.spawn debugs the new process. WinLicense treats that debug
        # port as a debugger and blocks on "A debugger has been found", so
        # the executable is created suspended and resumed once the agent is
        # loaded.
        pid, suspended_thread, suspended_process = _spawn_exe_suspended(
            pe_path, target_arguments)

    session: Optional[frida.core.Session] = None
    try:
        main_module_name = pe_path.name
        session = frida.attach(pid)
        guard = license_guard.guard_enabled()
        skip_oep_tracer = os.environ.get("UNLICENSE_GUARD_SKIP_OEP") == "1"
        hook_state: Dict[str, Optional[HookOepTrigger]] = {"trigger": None}
        if guard and skip_oep_tracer:
            # Diagnostic: the guard alone, with no frida.js in the script.
            source = license_guard.guard_only_source()
            on_message_callback = _guard_message_handler(
                license_guard.message_handler(
                    functools.partial(_notify_oep_reached,
                                      notify_oep_reached)), hook_state)
        elif guard:
            # One script for both jobs. A Frida script has a single exception
            # handler: frida.js's would silently disarm the guard's PAGE_GUARD
            # mechanism, and the guard's would disable OEP detection. See
            # license_guard.
            source = license_guard.combined_source()
            on_message_callback = _guard_message_handler(
                license_guard.message_handler(
                    functools.partial(_notify_oep_reached,
                                      notify_oep_reached)), hook_state)
        else:
            source = resources.open_text("unlicense.resources",
                                         "frida.js").read()
            on_message_callback = functools.partial(_frida_callback,
                                                    notify_oep_reached,
                                                    hook_state)
        script = session.create_script(source)
        script.on('message', on_message_callback)
        script.load()

        frida_rpc = script.exports
        process_controller = FridaProcessController(pid, main_module_name,
                                                    session, script)

        def _on_detached(reason: str, crash: Any) -> None:
            LOG.warning("Frida session detached: %s", reason)
            if crash is not None:
                LOG.warning("Frida detach crash details: %s", crash)
            if reason == "process-terminated":
                process_controller.process_exited.set()

        session.on("detached", _on_detached)
        if target_is_dll and not (guard and skip_oep_tracer):
            frida_rpc.add_dll_search_path(pe_directory)

        def setup_oep() -> None:
            frida_rpc.setup_oep_tracing(pe_path.name,
                                        [[r.base, r.size]
                                         for r in text_section_ranges],
                                        verbose, post_protect_oep_rearm,
                                        oep_strategy)

        if guard and skip_oep_tracer:
            LOG.info("UNLICENSE_GUARD_SKIP_OEP=1: not arming the OEP tracer")
        elif oep_strategy == "poll":
            LOG.info("OEP strategy 'poll': not installing Frida OEP tracing")
        else:
            _call_with_timeout(setup_oep, setup_timeout_ms,
                               "setup OEP tracing")

        if oep_strategy in ("hook", "poll"):
            image_base = _resolve_module_base(process_controller, pe_path.name)
            if image_base is None:
                raise RuntimeError(
                    "Failed to find base address of module '%s'" %
                    pe_path.name)
            LOG.info("Resolved image base for '%s': %s", pe_path.name,
                     hex(image_base))
            if oep_strategy == "hook":
                oep_watcher = TextOepWatcher(
                    pid,
                    image_base,
                    text_section_ranges,
                    notify_oep_reached,
                    dense_poll_interval=HOOK_DENSE_POLL_INTERVAL,
                    park_oep_thread=park_oep_thread)
                hook_state["trigger"] = HookOepTrigger(oep_watcher,
                                                       text_section_ranges,
                                                       image_base)
            else:
                oep_watcher = TextOepWatcher(pid,
                                             image_base,
                                             text_section_ranges,
                                             notify_oep_reached,
                                             park_oep_thread=park_oep_thread)
            process_controller._oep_watcher = oep_watcher
            oep_watcher.start()

        # The OEP is only reachable once the licence is accepted; point the
        # guard at the licence and start it while the process is still stopped.
        armed = license_guard.arm(script, pe_path) if guard else False
        if suspended_thread == 0:
            frida.resume(pid)
        else:
            _resume_suspended(suspended_thread, suspended_process)
            suspended_thread = 0
            suspended_process = 0
        if armed:
            # Stalker only takes effect on a running thread.
            license_guard.start_tracing(script)
        return process_controller
    except Exception:
        # A failed attach/script setup otherwise leaves a suspended orphan.
        if suspended_process != 0:
            _terminate_suspended(suspended_thread, suspended_process)
        if session is not None:
            try:
                session.detach()
            except _TEARDOWN_ERRORS:
                pass
        try:
            frida.kill(pid)
        except _TEARDOWN_ERRORS:
            pass
        raise


def _notify_oep_reached(notify_oep_reached: OepReachedCallback,
                        payload: Dict[str, Any]) -> None:
    """Adapt the merged script's oep_reached message to the callback."""
    notify_oep_reached(int(payload['BASE'], 16), int(payload['OEP'], 16),
                       bool(payload['DOTNET']))


def _frida_callback(notify_oep_reached: OepReachedCallback,
                    hook_state: Dict[str, Optional[HookOepTrigger]],
                    message: Dict[str, Any], _data: Any) -> None:
    msg_type = message['type']
    if msg_type == 'error':
        LOG.error(message)
        LOG.error(message['stack'])
        return

    if msg_type == 'send':
        payload = message['payload']
        event = payload.get('event', '')
        if event == 'oep_hook_protect':
            trigger = hook_state.get("trigger")
            if trigger is not None:
                trigger.on_protect_event(payload)
            return
        if event == 'oep_reached':
            # RPCs are not usable from `on_message`, so dumping is deferred
            notify_oep_reached(int(payload['BASE'],
                                   16), int(payload['OEP'], 16),
                               bool(payload['DOTNET']))
            return

    raise NotImplementedError('Unknown message received')
