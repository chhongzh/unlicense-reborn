import json
import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, NoReturn, Optional, Set, Tuple

import click
import lief

from . import frida_exec, oep_polling, winlicense2, winlicense3
from .dump_utils import (describe_data_directories, dump_dotnet_assembly,
                         dump_pe, get_section_ranges, interpreter_can_dump_pe,
                         is_dotnet_pe, probe_text_sections)
from .lief_utils import lief_pe_sections, section_mem_execute
from .logger import setup_logger
from .process_control import MemoryRange, ProcessController
from .target_info import get_environment_info, get_target_info
from .version_detection import detect_winlicense_version

# Supported Themida/WinLicense major versions
SUPPORTED_VERSIONS = [2, 3]
LOG = logging.getLogger("unlicense")

# How long to let a .NET process settle before dumping it. The runtime has to
# map the assembly and run the (unpacking) module constructor first; dumping
# earlier captures a still-encrypted image.
DOTNET_SETTLE_SECONDS = 10


def _print_banner() -> None:
    print("Original: unlicense by ergrelet - "
          "https://github.com/ergrelet/unlicense")
    print(
        "Patched by whiteo, david568303, Fyyre, koast18, much12, nananu7, "
        "bubbles-wow - https://github.com/chhongzh/unlicense-reborn\n",
        flush=True)


class UnlicenseError(Exception):
    """A failure with a stable process exit code."""

    def __init__(self, exit_code: int, message: str) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.message = message


def _fail(exit_code: int, message: str, *args: Any) -> NoReturn:
    text = message % args if args else message
    LOG.error("%s", text)
    raise UnlicenseError(exit_code, text)


def _should_pause() -> bool:
    # Pause only when started without a command (e.g. double-clicked from the
    # file explorer), so the console window does not vanish.
    return len(sys.argv) <= 1 and sys.stdout.isatty()


def main() -> None:
    args = sys.argv[1:]
    if "--json" not in args and (not args
                                 or args[0] in ("unpack", "-h", "--help")):
        _print_banner()
    pause = _should_pause()
    try:
        cli.main(prog_name="unlicense")
    finally:
        if pause:
            _pause_before_exit()


def _get_original_executable_sections(
        pe_file_path: str,
        text_section_ranges: List[MemoryRange]) -> List[MemoryRange]:
    """All executable PE sections except the packer stub section holding the
    packed entry point; probed .text sections are always included."""
    binary = lief.PE.parse(pe_file_path)
    if binary is None:
        LOG.warning("Failed to parse PE '%s'; using probed .text sections",
                    pe_file_path)
        return list(text_section_ranges)
    entry_point = binary.optional_header.addressof_entrypoint
    text_ranges = [(r.base, r.base + r.size) for r in text_section_ranges]
    ranges: List[MemoryRange] = []
    seen_bases: Set[int] = set()
    for section in lief_pe_sections(binary):
        if not section.has_characteristic(section_mem_execute()):
            continue
        va = section.virtual_address
        size = max(section.virtual_size, section.sizeof_raw_data)
        in_text = any(start <= va < end for start, end in text_ranges)
        is_stub = (va <= entry_point < va + size
                   or section.sizeof_raw_data == 0)
        if is_stub and not in_text:
            LOG.debug("Excluded packer stub section at (0x%x, 0x%x)", va, size)
            continue
        LOG.debug("Probed original executable section at (0x%x, 0x%x)", va,
                  size)
        ranges.append(MemoryRange(va, section.virtual_size or size, "r-x"))
        seen_bases.add(va)
    for text_range in text_section_ranges:
        if text_range.base not in seen_bases:
            ranges.append(text_range)
            seen_bases.add(text_range.base)
    return ranges


def _pause_before_exit() -> None:
    if not sys.stdout.isatty():
        return

    try:
        import msvcrt  # pylint: disable=import-outside-toplevel
        print("\nPress any key to exit...", flush=True)
        msvcrt.getch()
    except Exception:  # pylint: disable=broad-except
        pass


def _normalize_cli_bool(value: Any, option_name: str) -> bool:
    """Normalize booleans because Fire 0.4 treats lowercase values as text."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"true", "1", "yes", "on"}:
            return True
        if normalized in {"false", "0", "no", "off"}:
            return False
    raise ValueError(
        f"--{option_name} expects true/false, yes/no, on/off, or 1/0; "
        f"received {value!r}")


def run_unlicense(
    pe_to_dump: str,
    verbose: bool = False,
    pause_on_oep: bool = False,
    no_imports: bool = False,
    force_oep: Optional[int] = None,
    target_version: Optional[int] = None,
    timeout: int = 10,
    oep_startup_retries: int = 1,
    diagnostic_output: Optional[str] = None,
    native_trace_timeout: int = 0,
    active_wrapper_probe: bool = False,
    active_probe_timeout: int = 5000,
    active_probe_startup_retries: int = 2,
    output_directory: Optional[str] = None,
    oep_strategy: str = "auto",
    target_arguments: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Unpack executables protected with Themida/WinLicense 2.x and 3.x.

    Returns a JSON-serializable result dictionary; raises `UnlicenseError`
    with a stable exit code on failure.

    OEP strategies (--oep_strategy): 'auto' (default: 'guard' for Themida 2.x
    and DLLs, 'hook' for Themida 3.x EXEs), 'hook' (detect the same way as
    'poll'; observe NtProtectVirtualMemory only to raise the polling density
    and prioritize the calling threads, falling back to regular polling when
    nothing is observed), 'poll' (poll all threads for the first execution of
    any original executable section), 'guard' (catch guard page exceptions).
    """
    started_at = time.monotonic()
    setup_logger(LOG, verbose)
    LOG.info(
        "Trace configuration: native=%d ms, sacrificial=%s, "
        "sacrificial_window=%d ms", native_trace_timeout,
        "enabled" if active_wrapper_probe else "disabled",
        active_probe_timeout)

    # Make sure child processes won't try to run as administrator
    _force_run_as_invoker()

    pe_path = Path(pe_to_dump)
    if not pe_path.is_file():
        _fail(1, "'%s' isn't a file or doesn't exist", pe_path)

    output_file_path: Optional[str] = None
    if output_directory is not None:
        output_root = Path(output_directory).resolve()
        output_path = output_root / pe_path.name
        if output_path == pe_path.resolve():
            _fail(
                1, "The identity-preserving output must not overwrite the "
                "protected input. Choose a separate directory.")
        if output_path.exists():
            _fail(
                1, "Identity-preserving output '%s' already exists; move "
                "or remove it before retrying", output_path)
        output_root.mkdir(parents=True, exist_ok=True)
        output_file_path = str(output_path)
        LOG.info("Identity-preserving output enabled: '%s'", output_path)

    # Detect Themida/Winlicense version if needed
    if target_version is None:
        target_version = detect_winlicense_version(pe_to_dump)
        if target_version is None:
            _fail(2, "Failed to automatically detect packer version")
    elif target_version not in SUPPORTED_VERSIONS:
        _fail(2, "Target version '%d' is not supported", target_version)
    LOG.info("Detected packer version: %d.x", target_version)

    # Check PE architecture and bitness
    if not interpreter_can_dump_pe(pe_to_dump):
        _fail(
            3, "Target PE cannot be dumped with this interpreter. "
            "This is most likely a 32 vs 64 bit mismatch.")

    section_ranges = get_section_ranges(pe_to_dump)
    text_section_ranges = probe_text_sections(pe_to_dump)
    if text_section_ranges is None:
        _fail(4, "Failed to automatically detect .text section")

    if oep_strategy == "auto":
        oep_strategy = ("guard" if target_version == 2
                        or pe_path.suffix.lower() == ".dll" else "hook")
    if oep_strategy not in ("guard", "poll", "hook"):
        _fail(
            2, "Invalid OEP detection strategy: '%s' "
            "(expected 'auto', 'guard', 'poll' or 'hook')", oep_strategy)
    if (oep_strategy in ("poll", "hook") and pe_path.suffix.lower() == ".dll"):
        _fail(2, "The '%s' OEP detection strategy only supports EXE files",
              oep_strategy)
    LOG.info("OEP detection strategy: %s", oep_strategy)
    if oep_strategy == "guard":
        oep_section_ranges = text_section_ranges
    else:
        oep_section_ranges = _get_original_executable_sections(
            pe_to_dump, text_section_ranges)

    # .NET images enter through the mscoree shim, so the native OEP tracer
    # never fires for them and the DOTNET branch after the OEP wait would be
    # unreachable. Detect them on disk first and dump once the runtime has
    # settled.
    dotnet_on_disk = is_dotnet_pe(pe_to_dump)
    LOG.info("Data directories: %s", describe_data_directories(pe_to_dump))
    LOG.info(".NET image detected: %r", dotnet_on_disk)
    if dotnet_on_disk:
        _dump_dotnet_after_settle(pe_path, text_section_ranges, verbose,
                                  output_file_path, target_arguments)
        return _build_result(pe_path, started_at, target_version, oep_strategy,
                             0, 0, True, output_file_path, diagnostic_output)

    process_controller, dumped_image_base, dumped_oep, is_dotnet = \
        _create_primary_process(pe_path, oep_section_ranges, float(timeout),
                                oep_startup_retries, verbose,
                                oep_strategy=oep_strategy,
                                park_oep_thread=target_version == 3,
                                target_arguments=target_arguments)
    if process_controller is None:
        _fail(4, "Original entry point wasn't reached after all attempts")
    process_frozen = False
    try:
        LOG.info("OEP reached: OEP=%s BASE=%s DOTNET=%r", hex(dumped_oep),
                 hex(dumped_image_base), is_dotnet)
        if pause_on_oep:
            input("Thread blocked, press ENTER to proceed with the dumping.")

        if force_oep is not None:
            dumped_oep = dumped_image_base + force_oep
            LOG.info("Using given OEP RVA value instead (%s)", hex(force_oep))

        # Pick the range that contains the OEP
        text_section_range = text_section_ranges[0]
        for section_range in text_section_ranges:
            if section_range.contains(dumped_oep - dumped_image_base):
                text_section_range = section_range

        # .NET assembly dumping works the same way regardless of the version
        if is_dotnet:
            if dumped_oep == 0:
                # The CLR was detected while running (the on-disk COM
                # descriptor was zeroed by WinLicense); let the runtime finish
                # mapping and decrypting the assembly before dumping.
                time.sleep(DOTNET_SETTLE_SECONDS)
            LOG.info("Dumping .NET assembly ...")
            if not dump_dotnet_assembly(process_controller, dumped_image_base,
                                        output_file_path):
                _fail(5, ".NET assembly dump failed")
        # Do not bother recovering imports and start dumping if requested
        elif no_imports:
            if not dump_pe(process_controller,
                           pe_to_dump,
                           dumped_image_base,
                           dumped_oep,
                           0,
                           0,
                           True,
                           output_file_path=output_file_path):
                _fail(5, "Dump failed")
        # Fix imports and dump the executable
        elif target_version == 2:
            assert text_section_ranges is not None
            probe_ranges = text_section_ranges

            def create_probe_process(
            ) -> Tuple[Optional[ProcessController], Optional[int]]:
                return _create_probe_process(
                    pe_path,
                    probe_ranges,
                    max(10.0, float(timeout)),
                    max(15000, min(60000, active_probe_timeout * 2)),
                    active_probe_startup_retries,
                    verbose=verbose,
                    target_arguments=target_arguments)

            winlicense2.fix_and_dump_pe(
                process_controller,
                pe_to_dump,
                dumped_image_base,
                dumped_oep,
                text_section_range,
                diagnostic_output,
                native_trace_timeout,
                active_wrapper_probe,
                active_probe_timeout,
                create_probe_process if active_wrapper_probe else None,
                image_section_ranges=section_ranges,
                output_file_path=output_file_path)
        elif target_version == 3:
            if diagnostic_output is not None:
                LOG.warning(
                    "Diagnostic reports currently cover Themida 2.x only")
            if oep_strategy in ("poll", "hook"):
                # The thread that reached the OEP is already parked by the
                # watcher; let the remaining threads keep resolving the IAT
                # until it settles (or the bounded wait times out), then
                # freeze the whole process and fetch everything through Win32
                # APIs only.
                try:
                    oep_polling.wait_for_iat_resolution(
                        process_controller, dumped_image_base, section_ranges,
                        oep_section_ranges)
                except oep_polling.TargetProcessTerminatedError as exc:
                    _fail(5, "%s", exc)
                oep_polling.suspend_process(process_controller.pid)
                process_frozen = True
                process_controller.set_frozen(True)
                LOG.info("Process frozen at OEP")
                process_controller.preload_external_data()
            winlicense3.fix_and_dump_pe(process_controller,
                                        pe_to_dump,
                                        dumped_image_base,
                                        dumped_oep,
                                        section_ranges,
                                        text_section_range,
                                        output_file_path=output_file_path,
                                        oep_section_ranges=oep_section_ranges,
                                        skip_oep_fix=force_oep is not None)
    finally:
        if process_frozen:
            try:
                oep_polling.resume_process(process_controller.pid)
                process_controller.set_frozen(False)
            except OSError:
                LOG.warning("Failed to resume the target process")
        # Try to kill the process on exit
        process_controller.terminate_process()

    return _build_result(pe_path, started_at, target_version, oep_strategy,
                         dumped_image_base, dumped_oep, is_dotnet,
                         output_file_path, diagnostic_output)


def _build_result(pe_path: Path, started_at: float, version: int,
                  oep_strategy: str, image_base: int, oep: int, dotnet: bool,
                  output_file_path: Optional[str],
                  diagnostic_output: Optional[str]) -> Dict[str, Any]:
    expected_output = output_file_path or f"unpacked_{pe_path.name}"
    validation_path = f"{expected_output}.validation.json"
    validation = None
    if Path(validation_path).is_file():
        try:
            with open(validation_path, encoding="utf-8") as report_file:
                validation = json.load(report_file)
        except (OSError, ValueError) as error:
            LOG.debug("Failed to read validation report: %s", error)
    return {
        "status":
        "ok",
        "target":
        str(pe_path),
        "version":
        version,
        "oep_strategy":
        oep_strategy,
        "dotnet":
        dotnet,
        "image_base":
        hex(image_base),
        "oep":
        hex(oep),
        "oep_rva":
        hex(max(0, oep - image_base)),
        "output":
        expected_output if Path(expected_output).is_file() else None,
        "validation_report":
        validation_path if Path(validation_path).is_file() else None,
        "validation":
        validation,
        "diagnostic_report":
        diagnostic_output,
        "duration_seconds":
        round(time.monotonic() - started_at, 3),
    }


def _dump_dotnet_after_settle(pe_path: Path,
                              text_section_ranges: List[MemoryRange],
                              verbose: bool,
                              output_file_path: Optional[str],
                              target_arguments: Optional[str] = None) -> None:
    LOG.info(".NET image detected (COM descriptor present), dumping without "
             "OEP tracing")
    process_controller = frida_exec.spawn_and_instrument(
        pe_path,
        text_section_ranges,
        lambda *_: None,
        verbose=verbose,
        target_arguments=target_arguments)
    try:
        time.sleep(DOTNET_SETTLE_SECONDS)
        main_ranges = process_controller.main_module_ranges
        if not main_ranges:
            _fail(4, "Failed to read the image base of the .NET process")
        image_base = main_ranges[0].base
        LOG.info("Dumping .NET assembly (base=%s)", hex(image_base))
        if not dump_dotnet_assembly(process_controller, image_base,
                                    output_file_path):
            _fail(5, ".NET assembly dump failed")
    finally:
        process_controller.terminate_process()


def _force_run_as_invoker() -> None:
    os.environ["__COMPAT_LAYER"] = "RUNASINVOKER"


def _wait_for_event_with_progress(
        event: threading.Event,
        timeout_seconds: float,
        description: str,
        progress_interval: float = 5.0,
        exit_event: Optional[threading.Event] = None) -> bool:
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    started = time.monotonic()
    while True:
        if exit_event is not None and exit_event.is_set():
            LOG.error("Process exited while waiting for %s", description)
            return False
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return event.is_set()
        if event.wait(min(max(0.1, progress_interval), remaining)):
            return True
        elapsed = time.monotonic() - started
        LOG.info("Waiting for %s: %.0f/%.0f seconds", description, elapsed,
                 timeout_seconds)


def _wait_for_oep_or_clr(controller: ProcessController,
                         oep_reached: threading.Event,
                         timeout_seconds: float,
                         description: str,
                         poll_interval: float = 0.5,
                         progress_interval: float = 5.0) -> Optional[str]:
    """Wait for the OEP event or for clr.dll to appear, whichever is first.

    Returns "oep", "clr", or None on timeout or early process exit.
    """
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    started = time.monotonic()
    next_progress = started + progress_interval
    while True:
        if controller.process_exited.is_set():
            LOG.error("Process exited while waiting for %s", description)
            return None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "oep" if oep_reached.is_set() else None
        if oep_reached.wait(min(poll_interval, remaining)):
            return "oep"
        try:
            modules = controller.enumerate_modules()
            if "clr.dll" in [str(name).lower() for name in modules]:
                return "clr"
        except Exception as error:  # module enumeration is best effort
            LOG.debug("Module enumeration failed: %s", error)
        now = time.monotonic()
        if now >= next_progress:
            LOG.info("Waiting for %s: %.0f/%.0f seconds", description,
                     now - started, timeout_seconds)
            next_progress = now + progress_interval


def _create_primary_process(
    pe_path: Path,
    text_section_ranges: List[MemoryRange],
    startup_wait_seconds: float,
    startup_retries: int,
    verbose: bool = False,
    oep_strategy: str = "guard",
    park_oep_thread: bool = False,
    target_arguments: Optional[str] = None,
) -> Tuple[Optional[ProcessController], int, int, bool]:
    attempts = max(1, min(5, startup_retries + 1))
    for attempt in range(1, attempts + 1):
        oep_reached = threading.Event()
        controller: Optional[ProcessController] = None
        state: Dict[str, Any] = {
            "image_base": 0,
            "oep": 0,
            "dotnet": False,
        }

        def notify_oep(image_base: int,
                       oep: int,
                       dotnet: bool,
                       event: threading.Event = oep_reached,
                       attempt_state: Dict[str, Any] = state) -> None:
            attempt_state["image_base"] = image_base
            attempt_state["oep"] = oep
            attempt_state["dotnet"] = dotnet
            event.set()

        LOG.info("Starting primary target attempt %d/%d", attempt, attempts)
        try:
            controller = frida_exec.spawn_and_instrument(
                pe_path,
                text_section_ranges,
                notify_oep,
                verbose=verbose,
                oep_strategy=oep_strategy,
                park_oep_thread=park_oep_thread,
                target_arguments=target_arguments)
            wait_result = _wait_for_oep_or_clr(
                controller, oep_reached, max(0.1, startup_wait_seconds),
                f"primary target attempt {attempt}/{attempts}")
            if wait_result == "oep":
                return (controller, int(state["image_base"]),
                        int(state["oep"]), bool(state["dotnet"]))
            if wait_result == "clr":
                # WinLicense zeroes the on-disk COM descriptor and loads the
                # CLR itself; the native OEP never fires for these images.
                image_base = int(state["image_base"])
                if not image_base:
                    try:
                        main_ranges = controller.main_module_ranges
                        if main_ranges:
                            image_base = main_ranges[0].base
                    except Exception as error:
                        LOG.debug("Could not read main module ranges: %s",
                                  error)
                LOG.info("clr.dll loaded before any OEP event -- treating "
                         "this as a .NET image")
                return controller, image_base, 0, True
            LOG.warning(
                "Primary target attempt %d/%d did not reach its OEP before "
                "%.0f seconds", attempt, attempts, startup_wait_seconds)
        except Exception as error:
            LOG.warning("Primary target attempt %d/%d failed: %s", attempt,
                        attempts, error)
        if controller is not None:
            controller.terminate_process()
    return None, 0, 0, False


def _create_probe_process(
    pe_path: Path,
    text_section_ranges: List[MemoryRange],
    startup_wait_seconds: float,
    setup_timeout_ms: int,
    startup_retries: int,
    known_oep_rva: Optional[int] = None,
    known_oep_bytes: Optional[bytes] = None,
    verbose: bool = False,
    target_arguments: Optional[str] = None,
) -> Tuple[Optional[ProcessController], Optional[int]]:
    attempts = max(1, min(5, startup_retries + 1))
    for attempt in range(1, attempts + 1):
        oep_reached = threading.Event()
        controller: Optional[ProcessController] = None
        state: Dict[str, Any] = {
            "image_base": None,
            "dotnet": False,
        }

        def notify_oep(image_base: int,
                       _oep: int,
                       dotnet: bool,
                       event: threading.Event = oep_reached,
                       attempt_state: Dict[str, Any] = state) -> None:
            attempt_state["image_base"] = image_base
            attempt_state["dotnet"] = dotnet
            event.set()

        LOG.warning(
            "Starting sacrificial target attempt %d/%d for active wrapper "
            "probing; the dump target remains blocked", attempt, attempts)
        try:
            controller = frida_exec.spawn_and_instrument(
                pe_path,
                text_section_ranges,
                notify_oep,
                verbose=verbose,
                setup_timeout_ms=setup_timeout_ms,
                # Passive tracing must install Stalker while the clone is
                # blocked at its real OEP. Adopting an already-open process is
                # too late because its startup wrappers have already run.
                post_protect_oep_rearm=False,
                target_arguments=target_arguments)
            reached, verified_base = _wait_for_probe_ready(
                controller, pe_path.name, oep_reached, startup_wait_seconds,
                attempt, attempts, known_oep_rva, known_oep_bytes)
            if verified_base is not None:
                assert known_oep_rva is not None
                controller.adopt_ready_target(verified_base + known_oep_rva)
                LOG.warning(
                    "Sacrificial target missed its OEP notification but its "
                    "known OEP bytes match at BASE=%s; adopting the already "
                    "unpacked live process", hex(verified_base))
                return controller, verified_base
            if not reached:
                LOG.warning(
                    "Sacrificial target attempt %d/%d did not reach its OEP "
                    "before %.0f seconds", attempt, attempts,
                    startup_wait_seconds)
            elif state["dotnet"]:
                LOG.warning("Sacrificial target was detected as .NET; active "
                            "probing is disabled")
                controller.terminate_process()
                return None, None
            else:
                image_base = state["image_base"]
                LOG.info("Sacrificial target reached OEP: PID=%d BASE=%s",
                         controller.pid, hex(image_base or 0))
                return controller, image_base
        except Exception as error:
            LOG.warning("Sacrificial target attempt %d/%d failed: %s", attempt,
                        attempts, error)
        if controller is not None:
            controller.terminate_process()
    return None, None


def _wait_for_probe_ready(
    controller: ProcessController,
    module_name: str,
    oep_reached: threading.Event,
    timeout_seconds: float,
    attempt: int,
    attempts: int,
    known_oep_rva: Optional[int],
    known_oep_bytes: Optional[bytes],
    progress_interval: float = 5.0,
) -> Tuple[bool, Optional[int]]:
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    started = time.monotonic()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return oep_reached.is_set(), None
        if oep_reached.wait(min(max(0.1, progress_interval), remaining)):
            return True, None

        if known_oep_rva is not None and known_oep_bytes:
            try:
                module = controller.find_module_by_name(module_name)
                if module is not None:
                    raw_base = module.get("base")
                    if isinstance(raw_base, str):
                        image_base = int(raw_base, 16)
                    elif isinstance(raw_base, int):
                        image_base = raw_base
                    else:
                        raise ValueError("sacrificial module base unavailable")
                    candidate = controller.read_process_memory(
                        image_base + known_oep_rva, len(known_oep_bytes))
                    if candidate == known_oep_bytes:
                        return False, image_base
            except Exception as error:
                LOG.debug("Sacrificial readiness check failed: %s", error)

        elapsed = time.monotonic() - started
        LOG.info(
            "Waiting for sacrificial target attempt %d/%d: %.0f/%.0f "
            "seconds", attempt, attempts, elapsed, timeout_seconds)


def _parse_int(value: str) -> int:
    try:
        return int(value, 0)
    except ValueError as error:
        raise click.BadParameter(f"'{value}' is not an integer") from error


def _emit_json(payload: Dict[str, Any]) -> None:
    click.echo(json.dumps(payload, indent=2, default=str))


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(package_name="unlicense",
                      prog_name="unlicense",
                      message="%(prog)s %(version)s")
def cli() -> None:
    """Unpack executables protected with Themida/WinLicense 2.x and 3.x."""


@cli.command("unpack")
@click.argument("pe_to_dump",
                type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--verbose", is_flag=True, help="Enable debug logging.")
@click.option("--pause-on-oep",
              is_flag=True,
              help="Wait for ENTER once the OEP is reached.")
@click.option("--no-imports",
              is_flag=True,
              help="Skip import recovery and dump the image as is.")
@click.option("--force-oep",
              type=_parse_int,
              default=None,
              help="Force the OEP RVA (hex or decimal).")
@click.option("--target-version",
              type=click.Choice(["2", "3"]),
              default=None,
              help="Force the packer major version.")
@click.option("--timeout",
              type=int,
              default=10,
              show_default=True,
              help="Seconds to wait for the OEP.")
@click.option("--oep-startup-retries",
              type=int,
              default=1,
              show_default=True,
              help="Extra spawn attempts when the OEP is not reached.")
@click.option("--diagnostic-output",
              type=click.Path(dir_okay=False, path_type=Path),
              default=None,
              help="Write a Themida 2.x wrapper diagnostic report (JSON).")
@click.option("--native-trace-timeout",
              type=int,
              default=0,
              show_default=True,
              help="Milliseconds to let the target run for native wrapper "
              "tracing (Themida 2.x).")
@click.option("--active-wrapper-probe",
              is_flag=True,
              help="Probe unresolved wrappers in a sacrificial process "
              "(Themida 2.x).")
@click.option("--active-probe-timeout",
              type=int,
              default=5000,
              show_default=True,
              help="Milliseconds to trace wrappers in the sacrificial "
              "process.")
@click.option("--active-probe-startup-retries",
              type=int,
              default=2,
              show_default=True)
@click.option("--output-directory",
              type=click.Path(file_okay=False, path_type=Path),
              default=None,
              help="Write the dump under this directory keeping the input "
              "file name.")
@click.option("--oep-strategy",
              type=click.Choice(["auto", "guard", "poll", "hook"]),
              default="auto",
              show_default=True,
              help="OEP detection strategy (auto: guard for Themida 2.x and "
              "DLLs, hook for Themida 3.x EXEs).")
@click.option("--args",
              "target_arguments",
              default=None,
              help="Command-line arguments passed to the protected program "
              "or DLL entry.")
@click.option("--json",
              "json_output",
              is_flag=True,
              help="Print a structured JSON result on stdout.")
def unpack_command(pe_to_dump: Path, verbose: bool, pause_on_oep: bool,
                   no_imports: bool, force_oep: Optional[int],
                   target_version: Optional[str], timeout: int,
                   oep_startup_retries: int, diagnostic_output: Optional[Path],
                   native_trace_timeout: int, active_wrapper_probe: bool,
                   active_probe_timeout: int,
                   active_probe_startup_retries: int,
                   output_directory: Optional[Path], oep_strategy: str,
                   target_arguments: Optional[str], json_output: bool) -> None:
    """Unpack PE_TO_DUMP and rebuild its imports."""
    try:
        result = run_unlicense(
            str(pe_to_dump),
            verbose=verbose,
            pause_on_oep=pause_on_oep,
            no_imports=no_imports,
            force_oep=force_oep,
            target_version=(int(target_version)
                            if target_version is not None else None),
            timeout=timeout,
            oep_startup_retries=oep_startup_retries,
            diagnostic_output=(str(diagnostic_output)
                               if diagnostic_output is not None else None),
            native_trace_timeout=native_trace_timeout,
            active_wrapper_probe=active_wrapper_probe,
            active_probe_timeout=active_probe_timeout,
            active_probe_startup_retries=active_probe_startup_retries,
            output_directory=(str(output_directory)
                              if output_directory is not None else None),
            oep_strategy=oep_strategy,
            target_arguments=target_arguments)
    except UnlicenseError as error:
        if json_output:
            _emit_json({
                "status": "error",
                "exit_code": error.exit_code,
                "error": error.message,
            })
        raise SystemExit(error.exit_code) from error
    if json_output:
        _emit_json(result)
    elif result.get("output"):
        click.echo(f"Output: {result['output']}")
    else:
        click.echo("Dump did not produce an output file; see the log above.")


@cli.command("detect")
@click.argument("pe_file",
                type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json",
              "json_output",
              is_flag=True,
              help="Print the full result as JSON.")
def detect_command(pe_file: Path, json_output: bool) -> None:
    """Detect the packer version of PE_FILE."""
    info = get_target_info(str(pe_file))
    if json_output:
        _emit_json(info)
        return
    if not info.get("is_pe"):
        click.echo(f"Not a PE file: {info.get('error')}")
        raise SystemExit(2)
    version = info.get("detected_version")
    click.echo(f"Path: {info['path']}")
    click.echo(f"Architecture: {info['architecture']} "
               f"(machine {info['machine']})")
    click.echo(f".NET assembly: {info['is_dotnet']}")
    click.echo(f"Packer version: "
               f"{str(version) + '.x' if version else 'not detected'}")
    if not info.get("interpreter_can_dump"):
        click.echo("This interpreter cannot dump the target (32 vs 64 bit "
                   "mismatch).")


@cli.command("inspect")
@click.argument("pe_file",
                type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json",
              "json_output",
              is_flag=True,
              help="Print the full result as JSON.")
def inspect_command(pe_file: Path, json_output: bool) -> None:
    """Show sections, data directories and dump compatibility of PE_FILE."""
    info = get_target_info(str(pe_file))
    if json_output:
        _emit_json(info)
        return
    if not info.get("is_pe"):
        click.echo(f"Not a PE file: {info.get('error')}")
        raise SystemExit(2)
    click.echo(f"Path: {info['path']} ({info['size']} bytes)")
    click.echo(f"Image base: {info['image_base']}  "
               f"Entry point RVA: {info['entry_point_rva']}")
    click.echo(f"Architecture: {info['architecture']}  "
               f"Interpreter can dump: {info['interpreter_can_dump']}")
    click.echo(f"Packer version: {info['detected_version']}  "
               f".NET: {info['is_dotnet']}  "
               f"Overlay: {info['overlay_size']} bytes")
    click.echo("Sections:")
    for section in info["sections"]:
        flags = "X" if section["executable"] else "-"
        click.echo(f"  {flags} {section['name']:<8} "
                   f"VA={section['virtual_address']:<10} "
                   f"VSize={section['virtual_size']:<10} "
                   f"RawSize={section['raw_size']}")
    click.echo("Data directories:")
    for entry in info["data_directories"]:
        click.echo(f"  {entry}")


@cli.command("doctor")
@click.option("--json",
              "json_output",
              is_flag=True,
              help="Print the full result as JSON.")
def doctor_command(json_output: bool) -> None:
    """Report the Python environment and dependency availability."""
    info = get_environment_info()
    if json_output:
        _emit_json(info)
        return
    click.echo(f"Python {info['python']} at {info['python_executable']}")
    click.echo(f"Platform: {info['platform']} ({info['machine']})")
    for package, version in info["dependencies"].items():
        click.echo(f"  {package:<10} {version or 'missing'}")
    if not info["pyscylla_available"]:
        click.echo("pyscylla is unavailable on this Python version; dumping "
                   "requires Python 3.11-3.14. Detection, inspection and the "
                   "MCP server still work.")


@cli.command("mcp")
@click.option("--transport",
              type=click.Choice(["stdio", "http"]),
              default="stdio",
              show_default=True)
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", type=int, default=8765, show_default=True)
def mcp_command(transport: str, host: str, port: int) -> None:
    """Run the Model Context Protocol server exposing unlicense as tools."""
    from .mcp_server import run_mcp_server  # pylint: disable=C0415
    run_mcp_server(transport=transport, host=host, port=port)
