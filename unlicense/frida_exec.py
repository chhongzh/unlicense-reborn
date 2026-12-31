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
from .process_control import (ProcessController, Architecture, MemoryRange,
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

    def __init__(self, pid: int, main_module_name: str,
                 frida_session: frida.core.Session,
                 frida_script: frida.core.Script):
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
        self._exported_functions_cache: Optional[Dict[int, Dict[str,
                                                                Any]]] = None

    def find_module_by_address(self, address: int) -> Optional[Dict[str, Any]]:
        value: Optional[Dict[str,
                             Any]] = self._frida_rpc.find_module_by_address(
                                 hex(address))
        return value

    def find_module_by_name(self,
                            module_name: str) -> Optional[Dict[str, Any]]:
        value: Optional[Dict[str, Any]] = self._frida_rpc.find_module_by_name(
            module_name)
        return value

    def adopt_ready_target(self, oep: int) -> None:
        self._frida_rpc.adopt_ready_target(hex(oep))

    def find_range_by_address(
            self,
            address: int,
            include_data: bool = False) -> Optional[MemoryRange]:
        value: Optional[Dict[str,
                             Any]] = self._frida_rpc.find_range_by_address(
                                 hex(address))
        if value is None:
            return None
        return self._frida_range_to_mem_range(value, include_data)

    def find_export_by_name(self, module_name: str,
                            export_name: str) -> Optional[int]:
        export_address: Optional[str] = self._frida_rpc.find_export_by_name(
            module_name, export_name)
        if export_address is None:
            return None
        return int(export_address, 16)

    def enumerate_modules(self) -> List[str]:
        value: List[str] = self._frida_rpc.enumerate_modules()
        return value

    def enumerate_pe_candidates(self) -> List[Dict[str, Any]]:
        value: List[Dict[str, Any]] = self._frida_rpc.enumerate_pe_candidates()
        return value

    def trace_wrapped_imports(
            self,
            wrappers: List[Dict[str, Any]],
            timeout_ms: int,
            active_probe: bool = False,
            active_probe_timeout_ms: int = 5000,
            active_probe_profile: str = "zero") -> Dict[int, int]:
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
                "active_errors=%d",
                len(stats.get("threadIds",
                              [])), stats.get("compiledBlocks", 0),
                stats.get("wrapperHits", 0), stats.get("exportHits", 0),
                stats.get("returnHits", 0), len(observed_imports),
                stats.get("observedImportConflicts", 0),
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

        def convert_range(dict_range: Dict[str, Any]) -> MemoryRange:
            return self._frida_range_to_mem_range(dict_range, include_data)

        value: List[Dict[str, Any]] = self._frida_rpc.enumerate_module_ranges(
            module_name)
        return list(map(convert_range, value))

    def enumerate_exported_functions(self,
                                     update_cache: bool = False
                                     ) -> Dict[int, Dict[str, Any]]:
        if self._exported_functions_cache is None or update_cache:
            value: List[Dict[
                str, Any]] = self._frida_rpc.enumerate_exported_functions(
                    self.main_module_name)
            exports_dict = {int(e["address"], 16): e for e in value}
            self._exported_functions_cache = exports_dict
            return exports_dict
        return self._exported_functions_cache

    def allocate_process_memory(self, size: int, near: int) -> int:
        buffer_addr = self._frida_rpc.allocate_process_memory(size, near)
        return int(buffer_addr, 16)

    def query_memory_protection(self, address: int) -> str:
        try:
            protection: str = self._frida_rpc.query_memory_protection(
                hex(address))
            return protection
        except frida.core.RPCException as rpc_exception:
            raise QueryProcessMemoryError from rpc_exception

    def set_memory_protection(self, address: int, size: int,
                              protection: str) -> bool:
        result: bool = self._frida_rpc.set_memory_protection(
            hex(address), size, protection)
        return result

    def read_process_memory(self, address: int, size: int) -> bytes:
        read_data = bytearray(size)
        try:
            for offset in range(0, size, MAX_DATA_CHUNK_SIZE):
                chunk_size = min(MAX_DATA_CHUNK_SIZE, size - offset)
                data = self._frida_rpc.read_process_memory(
                    hex(address + offset), chunk_size)
                if data is None:
                    raise ReadProcessMemoryError(
                        "read_process_memory failed (invalid parameters?)")
                read_data[offset:offset + chunk_size] = data
            return bytes(read_data)
        except frida.core.RPCException as rpc_exception:
            raise ReadProcessMemoryError from rpc_exception

    def write_process_memory(self, address: int, data: List[int]) -> None:
        try:
            self._frida_rpc.write_process_memory(hex(address), data)
        except frida.core.RPCException as rpc_exception:
            raise WriteProcessMemoryError from rpc_exception

    def write_multiple_process_memory(
            self, patches: List[Tuple[int, List[int]]]) -> None:
        try:
            for offset in range(0, len(patches), PATCH_BATCH_SIZE):
                batch = patches[offset:offset + PATCH_BATCH_SIZE]
                self._frida_rpc.write_multiple_process_memory(
                    [[hex(address), data] for address, data in batch])
        except frida.core.RPCException as rpc_exception:
            raise WriteProcessMemoryError from rpc_exception

    def terminate_process(self) -> None:
        # Never make an RPC before terminating. A timed-out synchronous Frida
        # RPC can keep the script dispatcher occupied indefinitely; attempting
        # notify_dumping_finished() through that same dispatcher deadlocks the
        # cleanup and leaves every sacrificial target alive. taskkill operates
        # outside Frida and /T also removes children created by bundled apps.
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

    def _frida_range_to_mem_range(self, dict_range: Dict[str, Any],
                                  with_data: bool) -> MemoryRange:
        base = int(dict_range["base"], 16)
        size = dict_range["size"]
        data = None
        if with_data:
            data = self.read_process_memory(base, size)
        return MemoryRange(base=base,
                           size=size,
                           protection=dict_range["protection"],
                           data=data)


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
        sections = []
        for _ in range(number_of_sections):
            header = pe_file.read(40)
            if len(header) != 40:
                return None
            virtual_size, virtual_addr, raw_size, raw_ptr = struct.unpack_from(
                "<IIII", header, 8)
            sections.append((virtual_addr, max(virtual_size, raw_size),
                             raw_ptr, raw_size))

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
        ordinal_base, number_of_functions = struct.unpack("<II",
                                                          pe_file.read(8))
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
            ordinal = ordinal_base + index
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


def _spawn_exe_suspended(pe_path: Path) -> Tuple[int, int, int]:
    # frida.spawn debugs the new process. WinLicense treats that debug port
    # as a debugger and blocks on "A debugger has been found".
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    startup = _STARTUPINFOW()
    startup.cb = ctypes.sizeof(startup)
    created = _PROCESS_INFORMATION()
    if not kernel32.CreateProcessW(
            str(pe_path), None, None, None, False, _CREATE_SUSPENDED, None,
            str(pe_path.parent), ctypes.byref(startup), ctypes.byref(created)):
        raise OSError(ctypes.get_last_error(), "CreateProcessW failed")
    return int(created.dwProcessId), int(created.hThread), int(created.hProcess)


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


def spawn_and_instrument(pe_path: Path,
                         text_section_ranges: List[MemoryRange],
                         notify_oep_reached: OepReachedCallback,
                         verbose: bool = False,
                         setup_timeout_ms: int = 15000,
                         post_protect_oep_rearm: bool = False
                         ) -> ProcessController:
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
        if _command_line_quotes(dll_path):
            argv = [rundll32_path, dll_path, entry]
        else:
            argv = [rundll32_path, dll_path + "," + entry]
        pid = frida.spawn(rundll32_path, argv=argv, cwd=pe_directory)
    else:
        # frida.spawn debugs the new process. WinLicense treats that debug
        # port as a debugger and blocks on "A debugger has been found", so
        # the executable is created suspended and resumed once the agent is
        # loaded.
        pid, suspended_thread, suspended_process = _spawn_exe_suspended(
            pe_path)

    session: Optional[frida.core.Session] = None
    try:
        main_module_name = pe_path.name
        session = frida.attach(pid)
        guard = license_guard.guard_enabled()
        skip_oep_tracer = os.environ.get("UNLICENSE_GUARD_SKIP_OEP") == "1"
        if guard and skip_oep_tracer:
            # Diagnostic: the guard alone, with no frida.js in the script.
            source = license_guard.guard_only_source()
            on_message_callback = license_guard.message_handler(
                functools.partial(_notify_oep_reached, notify_oep_reached))
        elif guard:
            # One script for both jobs. A Frida script has a single exception
            # handler: frida.js's would silently disarm the guard's PAGE_GUARD
            # mechanism, and the guard's would disable OEP detection. See
            # license_guard.
            source = license_guard.combined_source()
            on_message_callback = license_guard.message_handler(
                functools.partial(_notify_oep_reached, notify_oep_reached))
        else:
            source = resources.open_text("unlicense.resources",
                                         "frida.js").read()
            on_message_callback = functools.partial(_frida_callback,
                                                    notify_oep_reached)
        script = session.create_script(source)
        script.on('message', on_message_callback)
        script.load()

        frida_rpc = script.exports
        process_controller = FridaProcessController(pid, main_module_name,
                                                    session, script)

        def _on_detached(reason: str, _crash: Any) -> None:
            if reason == "process-terminated":
                process_controller.process_exited.set()

        session.on("detached", _on_detached)
        if target_is_dll and not (guard and skip_oep_tracer):
            frida_rpc.add_dll_search_path(pe_directory)

        def setup_oep() -> None:
            frida_rpc.setup_oep_tracing(pe_path.name,
                                        [[r.base, r.size]
                                         for r in text_section_ranges],
                                        verbose, post_protect_oep_rearm)

        if guard and skip_oep_tracer:
            LOG.info("UNLICENSE_GUARD_SKIP_OEP=1: not arming the OEP tracer")
        else:
            _call_with_timeout(setup_oep, setup_timeout_ms,
                               "setup OEP tracing")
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
                    message: Dict[str, Any], _data: Any) -> None:
    msg_type = message['type']
    if msg_type == 'error':
        LOG.error(message)
        LOG.error(message['stack'])
        return

    if msg_type == 'send':
        payload = message['payload']
        event = payload.get('event', '')
        if event == 'oep_reached':
            # RPCs are not usable from `on_message`, so dumping is deferred
            notify_oep_reached(int(payload['BASE'],
                                   16), int(payload['OEP'], 16),
                               bool(payload['DOTNET']))
            return

    raise NotImplementedError('Unknown message received')
