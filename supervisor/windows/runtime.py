"""Native QEMU lifecycle and persistent, copy-on-write Windows VM storage."""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import platform
import queue
import struct
import subprocess
import tempfile
import threading
import time
import uuid


BOOT_AREA_SIZE = 33_030_144
MIN_IMAGE_SIZE = 2 * BOOT_AREA_SIZE + 25_676_497_920
OTP_SIZE = 65_536
QMP_TIMEOUT = 15
STOP_TIMEOUT = 8
REAP_TIMEOUT = 1
TOOL_TIMEOUT = 120


def _option(value: Path | str) -> str:
    return str(value).replace(",", ",,")


def _image_options(path: Path, format: str, offset: int, count: int) -> str:
    return (f"driver=raw,offset={offset},size={count},file.driver={format},"
            f"file.file.driver=file,file.file.filename={_option(path)}")


def _external_data(info: dict) -> bool:
    return bool(info.get("data-file") or
                info.get("format-specific", {}).get("data", {}).get("data-file"))


def host_cpu_name() -> str:
    if os.name == "nt":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                return str(winreg.QueryValueEx(key, "ProcessorNameString")[0])
        except OSError:
            pass
    return platform.processor()


def host_affinity_mask(cpu_name: str, logical: int | None) -> int | None:
    # 7950X3D CCD0 is logical processors 0-15; TCG pays for cross-CCD L3 misses.
    if "7950X3D" in cpu_name.upper() and (logical or 0) >= 16:
        return 0xFFFF
    return None


def tune_windows_process(process: subprocess.Popen) -> str:
    if os.name != "nt":
        return "host tuning skipped: not Windows"
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.SetPriorityClass.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.SetPriorityClass.restype = wintypes.BOOL
    kernel32.SetProcessAffinityMask.argtypes = [wintypes.HANDLE, ctypes.c_size_t]
    kernel32.SetProcessAffinityMask.restype = wintypes.BOOL
    handle = int(process._handle)
    notes = []
    if kernel32.SetPriorityClass(handle, 0x00000080):
        notes.append("priority high")
    else:
        notes.append("priority unchanged")
    mask = host_affinity_mask(host_cpu_name(), os.cpu_count())
    if mask is None:
        notes.append("affinity unchanged")
    elif kernel32.SetProcessAffinityMask(handle, mask):
        notes.append(f"affinity {mask:#x}")
    else:
        notes.append("affinity unchanged")
    return "host tuning: " + ", ".join(notes)


def gps_coordinate(value, name: str, minimum: float, maximum: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{name} must be a number.") from exc
    if not math.isfinite(number) or not minimum <= number <= maximum:
        raise RuntimeError(f"{name} must be between {minimum} and {maximum}.")
    return number


def vehicle_int(value, name: str, minimum: int, maximum: int, step: int = 1) -> int:
    try:
        number = int(str(value).strip(), 10)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"{name} must be a whole number.") from exc
    if number < minimum or number > maximum or number % step:
        if step == 1:
            raise RuntimeError(f"{name} must be between {minimum} and {maximum}.")
        raise RuntimeError(f"{name} must be {minimum}..{maximum} in steps of {step}.")
    return number


def adb_endpoint_from_filename(filename: str) -> str:
    text = filename.split(",", 1)[0]
    if text.startswith("disconnected:"):
        text = text[len("disconnected:"):]
    if text.startswith("tcp:"):
        text = text[4:]
    host, separator, port = text.rpartition(":")
    if separator != ":" or host not in ("127.0.0.1", "localhost") or not port.isdigit():
        raise RuntimeError(f"QEMU returned an unexpected ADB listener address: {filename}")
    return f"127.0.0.1:{int(port)}"


def _mirrors(table: bytes, size: int) -> list[tuple[int, int, int]]:
    """Match MachineImage.swift: GPT-derived mirrors, or the pinned NEEV layout."""
    user = 2 * BOOT_AREA_SIZE
    fallback = [(0, BOOT_AREA_SIZE, BOOT_AREA_SIZE),
                (user + 104_875_008, user + 25_660_769_280, 15 * 1_048_576),
                (user + 3_509_601_280, user + 25_610_437_632, 32 * 1_048_576),
                (user + 3_543_155_712, user + 25_643_992_064, 16 * 1_048_576)]
    if (len(table) != 17_408 or table[510:512] != b"\x55\xaa" or
            table[512:520] != b"EFI PART" or
            struct.unpack_from("<II", table, 592) != (128, 128)):
        return fallback
    parts = {}
    for entry in range(128):
        offset = 1024 + 128 * entry
        if not any(table[offset:offset + 16]):
            continue
        first, last = struct.unpack_from("<QQ", table, offset + 32)
        if last < first or user + (last + 1) * 512 > size:
            return fallback
        name = table[offset + 56:offset + 128].decode("utf-16-le", errors="replace").split("\0", 1)[0]
        if name:
            parts[name] = (user + first * 512, (last - first + 1) * 512)
    regions = fallback[:1]
    for name in ("boot", "recovery", "splash"):
        source, destination = parts.get(name), parts.get(name + "_mirror")
        if source is None or destination is None or destination[1] < source[1]:
            return fallback
        regions.append((source[0], destination[0], source[1]))
    return regions


class Emulator:
    """start/stop/tap_nav may block; run them on a worker. poll never waits."""

    def __init__(self, runtime_dir: Path, state_dir: Path):
        self.runtime_dir = Path(runtime_dir).resolve()
        self.state_dir = Path(state_dir).resolve()
        self.log_path: Path | None = None
        self._process: subprocess.Popen | None = None
        self._operation = threading.Lock()
        self._starting = False
        self._lock_file = None
        self._log = None
        self._exit_code: int | None = None
        self._qmp_messages: queue.Queue = queue.Queue()
        self._qmp_ready = False
        self._ev6 = False
        self.adb_endpoint: str | None = None

    @property
    def running(self) -> bool:
        return self._starting or (self._process is not None and self._process.poll() is None)

    def _log_line(self, text: str) -> None:
        if self._log is not None:
            self._log.write((text + "\n").encode("utf-8", errors="replace"))

    def _tool(self, name: str, *args: str) -> bytes:
        try:
            result = subprocess.run(
                [str(self.runtime_dir / name), *args], stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=TOOL_TIMEOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RuntimeError(f"Could not run {name}. Check the runtime and its bundled DLLs: {exc}") from exc
        if result.stderr:
            self._log_line(result.stderr.decode("utf-8", errors="replace"))
        if result.returncode:
            detail = (result.stderr or result.stdout).decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"{name} failed (exit {result.returncode}): {detail or 'check bundled DLLs and the runtime installation'}")
        return result.stdout

    def _info(self, path: Path) -> dict:
        try:
            info = json.loads(self._tool("qemu-img.exe", "info", "--output=json", str(path)))
            if not isinstance(info, dict) or not isinstance(info.get("virtual-size"), int):
                raise ValueError("missing image size")
            return info
        except (ValueError, TypeError) as exc:
            raise RuntimeError(f"qemu-img returned invalid image information for {path.name}.") from exc

    def _acquire(self, vm: Path) -> None:
        handle = (vm / "vm.lock").open("a+b")
        try:
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise RuntimeError("This image is already open in another launcher. Stop that VM first.") from exc
        self._lock_file = handle

    def _release(self) -> None:
        if self._lock_file is not None:
            self._lock_file.close()
            self._lock_file = None
        if self._log is not None:
            self._log.close()
            self._log = None

    @staticmethod
    def _identity(image: Path) -> dict:
        stat = image.stat()
        return {"path": os.path.normcase(str(image)), "size": stat.st_size,
                "mtime_ns": stat.st_mtime_ns, "device": stat.st_dev, "inode": stat.st_ino}

    def _prepare(self, image: Path, vm: Path, info: dict, seed: Path | None) -> tuple[Path, Path]:
        overlay, otp, metadata = vm / "emmc.qcow2", vm / "otp.bin", vm / "base.json"
        identity = self._identity(image)
        if metadata.exists():
            try:
                previous = json.loads(metadata.read_text(encoding="utf-8"))
            except (ValueError, OSError) as exc:
                raise RuntimeError("Cannot read this VM's base identity; existing state has been left untouched.") from exc
            if previous != identity:
                raise RuntimeError("The base image has changed since this VM was created. Restore the original base; existing state will not be reset.")
        elif overlay.exists() or otp.exists():
            raise RuntimeError("Existing VM state has no base identity. It has been left untouched.")
        if otp.exists() and otp.stat().st_size != OTP_SIZE:
            raise RuntimeError("Existing OTP state is not 64 KiB. It has been left untouched.")
        if overlay.exists():
            if not otp.exists():
                raise RuntimeError("Existing VM is missing its OTP state. It will not be recreated or reset.")
            current = self._info(overlay)
            backing = current.get("full-backing-filename") or current.get("backing-filename")
            backing_path = (overlay.parent / backing).resolve() if backing else None
            if (current.get("format") != "qcow2" or current["virtual-size"] != info["virtual-size"] or
                    current.get("backing-filename-format") != info["format"] or backing_path != image or
                    _external_data(current)):
                raise RuntimeError("Existing overlay does not match this base image. It has been left untouched.")
            return overlay, otp
        seed_data = None
        if not otp.exists():
            if seed is not None and seed.stat().st_size != OTP_SIZE:
                raise RuntimeError("The OTP seed must be exactly 64 KiB.")
            seed_data = seed.read_bytes() if seed is not None else bytes(OTP_SIZE)
            if len(seed_data) != OTP_SIZE:
                raise RuntimeError("The OTP seed must be exactly 64 KiB.")
        with tempfile.TemporaryDirectory(prefix=".prepare-", dir=vm) as staging:
            stage = Path(staging)
            target, table_file = stage / "emmc.qcow2", stage / "gpt.raw"
            self._tool("qemu-img.exe", "create", "-f", "qcow2", "-F", info["format"],
                       "-b", str(image), str(target))
            table_file.write_bytes(bytes(17_408))
            self._tool("qemu-img.exe", "convert", "-n", "--image-opts",
                       _image_options(image, info["format"], 2 * BOOT_AREA_SIZE, 17_408),
                       "--target-image-opts", _image_options(table_file, "raw", 0, 17_408))
            regions = _mirrors(table_file.read_bytes(), info["virtual-size"])
            entries = []
            if info["format"] == "qcow2":
                try:
                    entries = json.loads(self._tool("qemu-img.exe", "map", "--output=json", str(image)))
                    if not isinstance(entries, list) or any(
                            not isinstance(e, dict) or not isinstance(e.get("start"), int) or
                            not isinstance(e.get("length"), int) for e in entries):
                        raise ValueError("invalid allocation map")
                except (ValueError, TypeError) as exc:
                    raise RuntimeError("qemu-img returned an invalid allocation map.") from exc
            for source, destination, count in regions:
                present = any(e.get("data") and e["start"] < destination + count and
                              e["start"] + e["length"] > destination for e in entries)
                if not present:
                    self._tool("qemu-img.exe", "convert", "-n", "--image-opts",
                               _image_options(image, info["format"], source, count),
                               "--target-image-opts", _image_options(target, "qcow2", destination, count))
            if identity != self._identity(image):
                raise RuntimeError("The base image changed while preparing the VM. Nothing was launched.")
            if not metadata.exists():
                staged_metadata = stage / "base.json"
                staged_metadata.write_text(json.dumps(identity), encoding="utf-8")
                staged_metadata.replace(metadata)
            if not otp.exists():
                staged_otp = stage / "otp.bin"
                staged_otp.write_bytes(seed_data)
                staged_otp.replace(otp)
            target.replace(overlay)
        return overlay, otp

    def _arguments(self, rom: Path, otp: Path, overlay: Path, logs: Path, *,
                   audio: bool = False, ev6: bool = False, gps: bool = False,
                   gps_latitude: float = 37.5665, gps_longitude: float = 126.9780,
                   adb: bool = False) -> list[str]:
        machine = (f"gen5w-tcc803x-v1,r5-rom={_option(rom)},r5-boot-size={BOOT_AREA_SIZE},"
                   "diagnostic-gpc25=high,display-strap=on,diagnostic-micom=on,"
                   f"audio-path={'internal' if audio else 'off'},"
                   f"pause-tzc-violation=off,r5-otp={_option(otp)},r5-otp-persistent=on")
        if audio:
            # Both amp labels share the modeled stereo sink; keep both stock PCM buses.
            machine += ",audio-inputs=3,audio-rate=44100,audio-audiodev=gen5w-audio"
        if gps:
            machine += (f",gps=on,gps-latitude={gps_latitude},gps-longitude={gps_longitude},"
                        "gps-altitude=38,gps-speed-kmh=0,gps-course=0")
        if adb:
            machine += ",usb-adb-chardev=gen5w-adb"
        args = [str(self.runtime_dir / "qemu-system-aarch64.exe"), "-M", machine,
                "-smp", "6", "-m", "4G", "-accel", "tcg,thread=multi,tb-size=512", "-nodefaults",
                "-nic", "none", "-display", "sdl,gl=off,show-cursor=on", "-monitor", "none", "-qmp", "stdio",
                "-global", "emmc.gen5w-partition-writes=on",
                "-drive", "if=none,id=gen5w-enumeration,node-name=gen5w-emmc-state,"
                f"format=qcow2,copy-on-read=on,file={_option(overlay)}",
                "-global", "gen5w-tcc803x-micom-bsp-test.engine-type=1"]
        if audio:
            args.extend(["-audiodev", "sdl,id=gen5w-audio,in.voices=0"])
        if adb:
            args.extend(["-chardev",
                         "socket,id=gen5w-adb,host=127.0.0.1,port=0,server=on,wait=off,nodelay=on"])
        if ev6:
            args.extend(["-global", "gen5w-tcc803x-micom-bsp-test.vehicle-code=204",
                         "-global", "gen5w-tcc803x-micom-bsp-test.country-code=1"])
        for uart in range(6):
            if uart in (0, 5):
                args.extend(["-chardev", f"file,id=uart{uart},path={_option(logs / f'uart{uart}.log')}",
                             "-serial", f"chardev:uart{uart}"])
            else:
                args.extend(["-serial", "null"])
        return args

    @staticmethod
    def _read_qmp(stream, messages: queue.Queue, log_path: Path) -> None:
        try:
            with log_path.open("ab", buffering=0) as log:
                for line in stream:
                    try:
                        message = json.loads(line)
                    except (ValueError, UnicodeError):
                        log.write(line)
                        continue
                    if isinstance(message, dict) and "event" not in message and (
                            "QMP" in message or
                            ("id" in message and ("return" in message or "error" in message))):
                        messages.put(message)
        finally:
            stream.close()
            messages.put(None)

    def _qmp_command(self, command: str, identifier: str, *,
                     arguments: dict | None = None, operation: str = "startup"):
        self._send(command, identifier, arguments=arguments)
        return self._qmp_wait("return", identifier, operation=operation)

    def _qmp_wait(self, key: str, identifier: str | None = None, *,
                  operation: str = "startup"):
        deadline = time.monotonic() + QMP_TIMEOUT
        while True:
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise queue.Empty
                message = self._qmp_messages.get(timeout=remaining)
            except queue.Empty as exc:
                detail = ("QEMU did not become ready. Check the host log and bundled DLLs."
                          if operation == "startup" else
                          f"QEMU timed out waiting for {operation}. Delivery is unknown; do not retry automatically.")
                raise RuntimeError(detail) from exc
            if message is None:
                self._qmp_ready = False
                raise RuntimeError(f"QEMU closed its control channel during {operation}. Check the host log and bundled DLLs.")
            if identifier is None:
                if key in message:
                    return message[key]
                continue
            if message.get("id") != identifier:
                continue
            if "error" in message:
                raise RuntimeError(f"QEMU {operation} failed: {message['error']}")
            if key in message:
                return message[key]

    def _send(self, command: str, identifier: str | None = None, *,
              arguments: dict | None = None) -> None:
        payload = {"execute": command}
        if identifier:
            payload["id"] = identifier
        if arguments is not None:
            payload["arguments"] = arguments
        self._process.stdin.write((json.dumps(payload, allow_nan=False) + "\n").encode("utf-8"))
        self._process.stdin.flush()

    def tap_nav(self) -> None:
        with self._operation:
            process = self._process
            if process is None:
                raise RuntimeError("Start the emulator before pressing NAV.")
            if process.poll() is not None:
                self._reap()
                raise RuntimeError("QEMU has exited. Restart the emulator before pressing NAV.")
            if not self._qmp_ready or self._starting:
                raise RuntimeError("The emulator control channel is not ready for NAV.")
            if not self._ev6:
                raise RuntimeError("NAV requires the Kia EV6 hardware profile. Stop the emulator and enable it in Settings.")
            identifier = "nav-" + uuid.uuid4().hex
            try:
                self._send("qom-set", identifier, arguments={
                    "path": "/machine", "property": "tap-nav", "value": True})
            except (OSError, ValueError) as exc:
                self._qmp_ready = False
                raise RuntimeError(f"Could not send NAV through the emulator control channel: {exc}") from exc
            self._qmp_wait("return", identifier, operation="NAV tap")
            self._log_line("NAV tap queued by the diagnostic MICOM peer; guest handling is not confirmed.")

    def _set_vehicle_locked(self, values: dict[str, int]) -> None:
        for name, value in values.items():
            identifier = "vehicle-" + uuid.uuid4().hex
            try:
                self._send("qom-set", identifier, arguments={
                    "path": "/machine", "property": name, "value": value})
            except (OSError, ValueError) as exc:
                self._qmp_ready = False
                raise RuntimeError(
                    f"Could not send {name} through the emulator control channel: {exc}") from exc
            self._qmp_wait("return", identifier, operation=name)
        self._log_line(
            "Vehicle peer set to "
            f"SOC {values['battery-soc']}%, range {values['ev-range-km']} km, "
            f"ambient {values['ambient-c']} C, driver {values['driver-temp-c']} C, "
            f"passenger {values['passenger-temp-c']} C.")

    def set_vehicle(self, *, battery_soc: int = 80, ev_range_km: int = 320,
                    ambient_c: int = 22, driver_temp_c: int = 22,
                    passenger_temp_c: int = 22) -> None:
        values = {
            "battery-soc": vehicle_int(battery_soc, "Battery SOC", 5, 100, 5),
            "ev-range-km": vehicle_int(ev_range_km, "EV range", 0, 999),
            "ambient-c": vehicle_int(ambient_c, "Ambient temperature", 14, 32),
            "driver-temp-c": vehicle_int(driver_temp_c, "Driver temperature", 14, 32),
            "passenger-temp-c": vehicle_int(passenger_temp_c, "Passenger temperature", 14, 32),
        }
        with self._operation:
            process = self._process
            if process is None:
                raise RuntimeError("Start the emulator before changing battery or climate.")
            if process.poll() is not None:
                self._reap()
                raise RuntimeError("QEMU has exited. Restart the emulator before changing battery or climate.")
            if not self._qmp_ready or self._starting:
                raise RuntimeError("The emulator control channel is not ready for battery or climate.")
            self._set_vehicle_locked(values)

    def _adb_endpoint(self) -> str:
        devices = self._qmp_command("query-chardev", "adb-chardev", operation="ADB listener")
        if not isinstance(devices, list):
            raise RuntimeError("QEMU did not report the ADB character device.")
        for device in devices:
            if isinstance(device, dict) and device.get("label") == "gen5w-adb":
                filename = device.get("filename")
                if not isinstance(filename, str):
                    break
                return adb_endpoint_from_filename(filename)
        raise RuntimeError("QEMU started without the USB ADB listener.")

    def start(self, image: Path, rom: Path | None = None, otp_seed: Path | None = None, *,
              audio: bool = False, ev6: bool = False, gps: bool = False,
              gps_latitude: float = 37.5665, gps_longitude: float = 126.9780,
              adb: bool = False, battery_soc: int = 80, ev_range_km: int = 320,
              ambient_c: int = 22, driver_temp_c: int = 22,
              passenger_temp_c: int = 22) -> None:
        with self._operation:
            if self.running:
                raise RuntimeError("The emulator is already running.")
            self._reap()
            self._starting = True
            self._exit_code = None
            self.log_path = None
            try:
                for name in ("qemu-system-aarch64.exe", "qemu-img.exe", "qemu-io.exe"):
                    if not (self.runtime_dir / name).is_file():
                        raise RuntimeError(f"Missing {name} in {self.runtime_dir}. Install the custom Windows runtime, not stock QEMU.")
                image = Path(image).resolve(strict=True)
                rom = Path(rom).resolve(strict=True) if rom is not None else self.runtime_dir / "bootrom_r5.bin"
                if not rom.is_file() or rom.stat().st_size == 0:
                    raise RuntimeError(f"Boot ROM is missing or empty: {rom}")
                if not image.is_file():
                    raise RuntimeError("Select a self-contained combined eMMC image file.")
                if gps:
                    gps_latitude = gps_coordinate(gps_latitude, "GPS latitude", -90, 90)
                    gps_longitude = gps_coordinate(gps_longitude, "GPS longitude", -180, 180)
                battery_soc = vehicle_int(battery_soc, "Battery SOC", 5, 100, 5)
                ev_range_km = vehicle_int(ev_range_km, "EV range", 0, 999)
                ambient_c = vehicle_int(ambient_c, "Ambient temperature", 14, 32)
                driver_temp_c = vehicle_int(driver_temp_c, "Driver temperature", 14, 32)
                passenger_temp_c = vehicle_int(passenger_temp_c, "Passenger temperature", 14, 32)
                with image.open("rb") as source:
                    if source.read(4) in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
                        raise RuntimeError("An update ZIP is not a combined eMMC image. Select a self-contained raw or qcow2 image.")
                key = hashlib.sha256(os.path.normcase(str(image)).encode("utf-8")).hexdigest()
                vm = self.state_dir / key
                vm.mkdir(parents=True, exist_ok=True)
                self._acquire(vm)
                logs = vm / "logs" / (time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8])
                logs.mkdir(parents=True)
                self.log_path = logs / "host.log"
                self._log = self.log_path.open("ab", buffering=0)
                audio_state = ("on (SDL output only; internal stereo sink; I2S + SPDIF; 44100 Hz)"
                               if audio else "off")
                self._log_line(f"Native Windows QEMU: Vulkan compute with CPU fallback and SDL present; audio {audio_state}; diagnostic MICOM peer (not external MICOM firmware).")
                self._log_line("Hardware profile: " + (
                    "Kia EV6 (vehicle code 204 / 0xcc); US country code 1; firmware model selection is not confirmed."
                    if ev6 else "default (vehicle code unchanged)."))
                self._log_line("RTC uses host UTC. " + (
                    f"HIPPO GPS on UART3 at {gps_latitude}, {gps_longitude}; Android clock needs this GPS UTC."
                    if gps else "HIPPO GPS off; the Android clock can stay at --:-- without GPS UTC."))
                self._log_line("Host network: this board has no Wi-Fi or Ethernet device; QEMU stays at -nic none.")
                info = self._info(image)
                if (info.get("format") not in ("raw", "qcow2") or info.get("backing-filename") or
                        info.get("full-backing-filename") or _external_data(info)):
                    raise RuntimeError("Expected a self-contained raw or qcow2 combined eMMC image, without backing or external data files.")
                if info["virtual-size"] < MIN_IMAGE_SIZE:
                    raise RuntimeError("Image is too small for combined eMMC (boot0 + boot1 + user area). Update ZIPs and split images are not supported.")
                overlay, otp = self._prepare(image, vm, info, Path(otp_seed) if otp_seed is not None else None)
                self._qmp_messages = queue.Queue()
                self._qmp_ready = False
                self._process = subprocess.Popen(
                    self._arguments(rom, otp, overlay, logs, audio=audio, ev6=ev6, gps=gps,
                                    gps_latitude=gps_latitude, gps_longitude=gps_longitude, adb=adb),
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=self._log, bufsize=0, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                self._log_line(tune_windows_process(self._process))
                threading.Thread(target=self._read_qmp,
                                 args=(self._process.stdout, self._qmp_messages, self.log_path), daemon=True).start()
                self._qmp_wait("QMP")
                self._send("qmp_capabilities", "capabilities")
                self._qmp_wait("return", "capabilities")
                self._qmp_ready = True
                if self._process.poll() is not None:
                    raise RuntimeError(f"QEMU exited during startup (exit {self._process.returncode}).")
                self._ev6 = ev6
                self.adb_endpoint = self._adb_endpoint() if adb else None
                self._set_vehicle_locked({
                    "battery-soc": battery_soc, "ev-range-km": ev_range_km,
                    "ambient-c": ambient_c, "driver-temp-c": driver_temp_c,
                    "passenger-temp-c": passenger_temp_c})
                if self.adb_endpoint:
                    self._log_line(f"USB ADB listener: {self.adb_endpoint}. Guest adbd is not started by the launcher.")
            except (OSError, RuntimeError) as exc:
                message = str(exc)
                if isinstance(exc, OSError):
                    message = f"Could not start the emulator. Check file access and the runtime's bundled DLLs: {exc}"
                self._log_line(message)
                try:
                    self._stop_process()
                except RuntimeError as cleanup_error:
                    self._log_line(str(cleanup_error))
                    message += f"\n{cleanup_error}"
                if self._process is None:
                    self._release()
                if self.log_path is not None:
                    message += f"\nHost log: {self.log_path}"
                raise RuntimeError(message) from exc
            finally:
                self._starting = False

    def _reap(self) -> int | None:
        process = self._process
        if process is not None:
            code = process.poll()
            if code is None:
                return None
            self._exit_code = code
            self._log_line(f"QEMU exited with code {code}.")
            process.stdin.close()
            self._process = None
            self._qmp_ready = False
            self._ev6 = False
            self.adb_endpoint = None
            self._release()
        return self._exit_code

    def poll(self) -> int | None:
        if not self._operation.acquire(blocking=False):
            return None
        try:
            return self._reap()
        finally:
            self._operation.release()

    def _stop_process(self) -> bool:
        process = self._process
        if process is None:
            return False
        forced = False
        if process.poll() is None:
            if self._qmp_ready:
                try:
                    self._send("quit")
                except (OSError, ValueError):
                    pass
            try:
                # QMP EOF can arrive before the OS reports the child's exit.
                process.wait(timeout=STOP_TIMEOUT if self._qmp_ready else REAP_TIMEOUT)
            except subprocess.TimeoutExpired:
                forced = True
                self._log_line("QEMU did not stop gracefully; terminating the owned process.")
                try:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    if process.poll() is None:
                        raise RuntimeError(f"Could not stop QEMU; it is still running: {exc}") from exc
        self._reap()
        return forced

    def stop(self) -> None:
        with self._operation:
            try:
                if self._stop_process():
                    raise RuntimeError("QEMU was forcibly stopped. Disk changes may not have been saved.")
            finally:
                if self._process is None:
                    self._release()
