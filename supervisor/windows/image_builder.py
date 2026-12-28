"""Build a standalone combined eMMC image, preserving the update's boot chain.

Only explicitly supplied update AES credentials are used. MICOM firmware sidecars
are not produced: the Windows launcher uses its diagnostic MICOM peer.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import tarfile
import tempfile
import threading
import time
from typing import Callable
import uuid
import zlib

from supervisor.windows.ext4 import make_ext4, validate_tools
from supervisor.windows.runtime import BOOT_AREA_SIZE, _external_data, _image_options


CHUNK_SIZE = 16_777_088  # Update digest boundaries, not the I/O buffer size.
IO_SIZE = 1024 * 1024
METADATA_LIMIT = 1024 * 1024
MAX_MEMBERS = 500_000
TOOL_TIMEOUT = 3600
GIB = 1024 ** 3


class BuildCancelled(RuntimeError):
    pass


@dataclass(frozen=True)
class Update:
    version: str
    model: str
    system: Path
    extra: Path
    navigation: tuple[Path, ...]
    file_count: int


@dataclass(frozen=True)
class GPT:
    size: int
    parts: dict[str, tuple[int, int]]
    primary: bytes
    backup: bytes


def _check_cancel(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise BuildCancelled("Image build cancelled.")


def _regular(path: Path) -> int:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or
            getattr(info, "st_file_attributes", 0) & 0x400):
        raise ValueError(f"Expected a regular, non-linked file: {path.name}")
    return info.st_size


def credentials_from_files(folder: Path) -> str:
    """Read an existing user-supplied pair; never discover or derive keys."""
    values = []
    for name in ("image.dat", "iv.dat"):
        path = Path(folder) / name
        if _regular(path) > 128:
            raise ValueError(f"{name} must contain 16 raw bytes or 32 hexadecimal digits.")
        data = path.read_bytes()
        if len(data) != 16:
            try:
                data = bytes.fromhex(data.decode("ascii").strip())
            except (UnicodeError, ValueError):
                raise ValueError(f"{name} must contain 16 raw bytes or 32 hexadecimal digits.") from None
        if len(data) != 16:
            raise ValueError(f"{name} must contain 16 raw bytes or 32 hexadecimal digits.")
        values.append(data.hex())
    return ":".join(values)


def inspect_update(folder: Path, include_maps: bool = False) -> Update:
    folder = Path(folder)
    if not folder.is_dir():
        raise ValueError("Choose an existing Gen5W update folder, not an image file.")
    direct = list(folder.iterdir())

    def systems(files):
        return [p for p in files if p.name.startswith("new_system_package_") and p.suffix == ".tar"]

    candidates = systems(direct)
    if not candidates:
        for child in direct:
            if child.is_dir() and not child.is_symlink() and not getattr(child.lstat(), "st_file_attributes", 0) & 0x400:
                candidates.extend(systems(child.iterdir()))
    if len(candidates) != 1:
        raise ValueError("Choose a folder containing exactly one new_system_package_*.tar update (at most one folder level below).")
    system = candidates[0]
    parent = system.parent
    files = list(parent.iterdir())
    extra = parent / ("new_extra_" + system.name.removeprefix("new_system_"))
    software = parent / "sw_backup.tar"
    for archive in (system, extra, software):
        try:
            if _regular(archive) <= 0:
                raise ValueError(f"Archive {archive.name} is empty.")
        except FileNotFoundError as exc:
            raise ValueError(f"Required matching archive is missing: {archive.name}") from exc
    maps = sorted((p for p in files if re.fullmatch(r"navi_backup\.tar[1-9][0-9]*", p.name)),
                  key=lambda p: int(p.name.split(".tar")[1]))
    version = system.stem.removeprefix("new_system_package_")
    model = parent.name
    manifests = []
    for path in files:
        if path.suffix.lower() == ".ver":
            if _regular(path) > METADATA_LIMIT:
                raise ValueError("Update .ver metadata is too large.")
            text = path.read_text(encoding="utf-8-sig")
            if system.name in text:
                manifests.append(text)
    if len(manifests) > 1:
        raise ValueError("Ambiguous .ver metadata for the selected system package.")
    expected_maps = set()
    if manifests:
        lines = manifests[0].splitlines()
        fields = lines[0].split("|") if lines else []
        if len(fields) >= 5 and fields[0] == "+":
            version, model = fields[2], fields[4]
        for line in lines[1:]:
            fields = line.split("|")
            if len(fields) > 1 and re.fullmatch(r"navi_backup\.tar[1-9][0-9]*", fields[1]):
                expected_maps.add(fields[1])
    if include_maps:
        names = {p.name for p in maps}
        if not maps or expected_maps - names or [int(p.name.split(".tar")[1]) for p in maps] != list(range(1, len(maps) + 1)):
            raise ValueError("Navigation maps are missing or incomplete; supply every navi_backup.tarN file or disable maps.")
        for archive in maps:
            if _regular(archive) <= 0:
                raise ValueError(f"Navigation archive {archive.name} is empty.")
    return Update(version, model, system.resolve(), extra.resolve(),
                  tuple(p.resolve() for p in [software] + (maps if include_maps else [])),
                  sum(p.is_file() for p in files))


def _new_gpt(secure: bool, disk_size: int) -> GPT:
    if disk_size not in (64, 128):
        raise ValueError("Disk size must be 64 or 128 GB.")
    sectors = {64: 124_321_793, 128: 248_643_584}[disk_size]
    mib = 2048
    sizes = dict(secure=100, boot=15, system=2248 if secure else 2048,
                 data=1024, cache=160, recovery=32, splash=16, kpanic=4,
                 misc=4, settings=4, dtb=5, telesecurity=16,
                 telesecurity_backup=16, snapshot=192, qb_data=100,
                 upgrade=7680 if secure else 15360, vr1=1536 if secure else 3280,
                 vr2=512 if secure else 2048, recovery_mirror=32,
                 splash_mirror=16, boot_mirror=16, oem_data=1024 if secure else 3072,
                 log=512, navi=0, navi2=0, tcc=1)
    if secure:
        sizes.update(securedata=1024, sest=64, sest_backup=64, metadata=64)
    sizes = {name: count * mib for name, count in sizes.items()}
    sizes["reseved"] = 800_701 if secure else 6_600_637
    sizes["navi"] = sizes["navi2"] = (sectors - 67 - sum(sizes.values())) // 2
    entries = bytearray(128 * 128)
    first = 34
    parts = {}
    linux = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
    for index, (name, count) in enumerate(sizes.items()):
        offset = index * 128
        struct.pack_into("<16s16sQQQ", entries, offset, linux, uuid.uuid4().bytes_le, first, first + count - 1, 0)
        encoded = name.encode("utf-16-le")
        entries[offset + 56:offset + 56 + len(encoded)] = encoded
        parts[name] = (first * 512, count * 512)
        first += count
    if first not in (sectors - 33, sectors - 34):
        raise ValueError("Generated GPT does not fit the eMMC user area.")
    guid = uuid.uuid4().bytes_le

    def header(current, alternate, table):
        data = bytearray(512)
        struct.pack_into("<8sIIIIQQQQ16sQIII", data, 0, b"EFI PART", 0x10000, 92, 0, 0,
                         current, alternate, 34, sectors - 34, guid, table, 128, 128, zlib.crc32(entries))
        struct.pack_into("<I", data, 16, zlib.crc32(data[:92]))
        return data

    mbr = bytearray(512)
    mbr[450] = 0xEE
    struct.pack_into("<II", mbr, 454, 1, sectors - 1)
    mbr[510:512] = b"\x55\xaa"
    end = sectors - 1
    return GPT(sectors * 512, parts, bytes(mbr + header(1, end, 2) + entries),
               bytes(entries + header(end, 1, end - 32)))


class _BoundedTarInfo(tarfile.TarInfo):
    def _metadata(self, archive, process):
        active = getattr(archive, "_metadata_bytes", 0)
        if self.size < 0 or active + self.size > METADATA_LIMIT:
            raise ValueError("Tar metadata exceeds the 1 MiB memory budget.")
        archive._metadata_bytes = active + self.size
        try:
            result = process(archive)
            if sum(len(key) + len(value) for key, value in archive.pax_headers.items()) > METADATA_LIMIT:
                raise ValueError("Global tar metadata exceeds the 1 MiB memory budget.")
            return result
        finally:
            archive._metadata_bytes = active

    def _proc_pax(self, archive):
        return self._metadata(archive, super()._proc_pax)

    def _proc_gnulong(self, archive):
        return self._metadata(archive, super()._proc_gnulong)

    def _proc_sparse(self, *args):
        raise ValueError("Sparse tar entries are not supported.")

    _proc_gnusparse_00 = _proc_sparse
    _proc_gnusparse_01 = _proc_sparse
    _proc_gnusparse_10 = _proc_sparse


def _safe_name(name: str) -> str:
    if not name or len(name) > 1024 or name.startswith("/") or "\\" in name:
        raise ValueError("Unsafe path in firmware archive.")
    parts = [part for part in name.split("/") if part not in ("", ".")]
    for part in parts:
        if (part == ".." or part[-1] in " ." or len(part) > 255 or
                any(ord(c) < 32 or c in ':<>"|?*' for c in part) or
                re.fullmatch(r"(?i)(CON|CONIN\$|CONOUT\$|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?", part)):
            raise ValueError("Unsafe Windows path in firmware archive.")
    return "/".join(parts)


@contextmanager
def _archive(path: Path):
    try:
        with tarfile.open(path, mode="r:", tarinfo=_BoundedTarInfo) as archive:
            yield archive
    except (tarfile.TarError, EOFError) as exc:
        raise ValueError(f"Invalid tar archive: {path.name}") from exc


def _entries(archive, cancel):
    for count, member in enumerate(archive, 1):
        _check_cancel(cancel)
        if count > MAX_MEMBERS:
            raise ValueError("Archive exceeds the 500,000-entry budget.")
        name = _safe_name(member.name)
        if (not (member.isfile() or member.isdir()) or member.issparse() or
                member.size < 0 or member.size > 128 * GIB):
            raise ValueError("Unsupported link, special file, or oversized entry in firmware archive.")
        yield name, member
        archive.members.clear()


def _with_member(path, name, limit, consume, cancel):
    found = False
    result = None
    with _archive(path) as archive:
        for candidate, member in _entries(archive, cancel):
            if candidate != name:
                continue
            if found or not member.isfile() or not 0 < member.size <= limit:
                raise ValueError(f"Ambiguous, invalid or oversized tar member {name}.")
            found = True
            with archive.extractfile(member) as source:
                result = consume(source, member.size)
    if not found:
        raise ValueError(f"Missing tar member {name}.")
    return result


def _copy(source, target, count, cancel):
    while count:
        _check_cancel(cancel)
        data = source.read(min(count, IO_SIZE))
        if not data:
            raise ValueError("Truncated firmware payload.")
        target.write(data)
        count -= len(data)


def _cipher(key, iv):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise RuntimeError("Building an update requires Python's cryptography package. Install it with: python -m pip install cryptography") from exc
    return Cipher(algorithms.AES(key), modes.CBC(iv))


def _decrypt(source, count, target, key, iv, cancel):
    if count <= 0 or count % 16:
        raise ValueError("Invalid AES-CBC payload length.")
    decryptor = _cipher(key, iv).decryptor()
    digests = hashlib.sha224()
    while count:
        length = min(count, CHUNK_SIZE)
        digest = hashlib.sha224()
        remaining = length
        while remaining:
            _check_cancel(cancel)
            amount = min(remaining, IO_SIZE)
            encrypted = source.read(amount)
            if len(encrypted) != amount:
                raise ValueError("Truncated encrypted payload.")
            plain = decryptor.update(encrypted)
            remaining -= amount
            count -= amount
            if not count:
                decryptor.finalize()
                padding = plain[-1]
                if not 1 <= padding <= 16 or plain[-padding:] != bytes([padding]) * padding:
                    raise ValueError("Decryption failed. Check the supplied key and IV.")
                plain = plain[:-padding]
            if plain:
                digest.update(plain)
                target.write(plain)
        # A final block containing only padding contributes no digest.
        if length > 16 or count or plain:
            digests.update(digest.digest())
    return digests.hexdigest()


def _payload(update, manifest, name, target, limit, key, iv, cancel):
    prefix = f": {name}:"
    hashes = [line[len(prefix):].strip() for line in manifest.splitlines() if line.startswith(prefix)]
    if len(hashes) != 1 or not re.fullmatch(r"[0-9a-f]{56}", hashes[0]):
        raise ValueError(f"Missing or ambiguous digest for {name} in update.info.")
    with target.open("wb") as output:
        digest = _with_member(update.system, "enc_system/enc_" + name, limit + 16,
                              lambda source, size: _decrypt(source, size, output, key, iv, cancel), cancel)
    if digest != hashes[0]:
        raise ValueError(f"Package verification failed for {name}. Check the update files, key and IV.")
    if not 0 < target.stat().st_size <= limit:
        raise ValueError(f"Payload {name} exceeds its partition.")


def _boot_regions(container: Path, boot: Path, secure: Path, cancel) -> bool:
    size = container.stat().st_size
    slots = ((0x20000, 0x200), (0x20200, 0x1de00), (None, 100 * 1024 ** 2),
             (0x3e000, 0x1000), (0x3f000, 0x400), (0x3f400, 0x400),
             (0x3f800, BOOT_AREA_SIZE - 0x3f800), (0, 0x200), (0x200, 0x1fe00))
    with container.open("rb") as source, boot.open("w+b") as output:
        header = source.read(512)
        if len(header) != 512 or not header.startswith(b"ANDROID@TCSBLBS_"):
            raise ValueError("Unsupported update bootloader container.")
        output.truncate(BOOT_AREA_SIZE)
        for index, (location, capacity) in enumerate(slots):
            start, count = struct.unpack_from("<QQ", header, 0x20 + 16 * index)
            if start < 512 or start % 512 or not 0 < count <= capacity or start + count > size:
                raise ValueError("Invalid update bootloader segment.")
            source.seek(start)
            if location is None:
                with secure.open("wb") as security:
                    _copy(source, security, count, cancel)
            else:
                output.seek(location)
                _copy(source, output, count, cancel)
        output.seek(0x3f000)
        descriptor = output.read(512)
    # Verify the existing stock seal only; never rewrite or unwrap descriptors.
    verifier = _cipher(bytes(16), bytes(16)).encryptor()
    encrypted = verifier.update(descriptor[:-16]) + verifier.finalize()
    seal = b"".join(encrypted[-16:][i:i + 4][::-1] for i in range(0, 16, 4))
    if seal != descriptor[-16:]:
        raise ValueError("Unsupported boot descriptor: the stock seal is invalid. Wrapped boot chains are not modified or unwrapped.")
    return bool(struct.unpack_from("<I", descriptor, 0x1c)[0] & 0x10000)


class _TreePaths(dict):
    """Bound case-collision bookkeeping, including implicitly created directories."""
    used = 0

    def __setitem__(self, key, value):
        if key not in self:
            self.used += 512 + 8 * len(key)
            if self.used > 64 * 1024 ** 2:
                raise ValueError("Archive paths exceed the 64 MiB metadata budget.")
        super().__setitem__(key, value)


def _extract(path, root, prefix, budget, seen, cancel):
    with _archive(path) as archive:
        for name, member in _entries(archive, cancel):
            parts = name.split("/")
            if parts[0] != prefix or parts[-1].startswith("._"):
                continue
            relative = parts[1:]
            if not relative:
                if not member.isdir():
                    raise ValueError("Archive root must be a directory.")
                root.mkdir(parents=True, exist_ok=True)
                continue
            target = root.joinpath(*relative)
            canonical = str(target).casefold()
            previous = seen.get(canonical)
            if previous is not None and (previous != (str(target), True) or not member.isdir()):
                raise ValueError("Duplicate or case-colliding path in firmware archives.")
            # Charge implicit parent directories too, including Windows case aliases.
            for parent in reversed(target.parents):
                if parent == root or root in parent.parents:
                    key = str(parent).casefold()
                    if key in seen and seen[key] != (str(parent), True):
                        raise ValueError("Case-colliding or conflicting archive directory.")
                    if key not in seen:
                        seen[key] = (str(parent), True)
                        budget -= 4096
            if canonical not in seen:
                budget -= 4096 if member.isdir() else max(4096, (member.size + 4095) // 4096 * 4096)
            if budget < 0:
                raise ValueError("Extracted firmware exceeds the partition's disk budget.")
            seen[canonical] = (str(target), member.isdir())
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, target.open("xb") as output:
                    _copy(source, output, member.size, cancel)
    return budget


def _runner(cancel):
    def run(argv: list[str], *, env: dict[str, str] | None = None) -> bytes:
        _check_cancel(cancel)
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                       env=env, creationflags=flags, start_new_session=os.name != "nt")
            started = time.monotonic()
            try:
                while True:
                    _check_cancel(cancel)
                    if time.monotonic() - started > TOOL_TIMEOUT:
                        raise RuntimeError(f"{Path(argv[0]).name} exceeded the {TOOL_TIMEOUT}-second time limit.")
                    if max(os.fstat(stdout.fileno()).st_size, os.fstat(stderr.fileno()).st_size) > METADATA_LIMIT:
                        raise RuntimeError(f"{Path(argv[0]).name} exceeded the 1 MiB diagnostic budget.")
                    try:
                        process.wait(timeout=0.1)
                        break
                    except subprocess.TimeoutExpired:
                        continue
            except BaseException:
                if os.name == "nt":
                    try:
                        subprocess.run(["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       timeout=10, creationflags=flags, check=False)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                else:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                if process.poll() is None:
                    process.kill()
                process.wait()
                raise
            stdout.seek(0)
            stderr.seek(0)
            result, error = stdout.read(METADATA_LIMIT + 1), stderr.read(METADATA_LIMIT + 1)
            if max(len(result), len(error)) > METADATA_LIMIT:
                raise RuntimeError("Tool output exceeds the 1 MiB diagnostic budget.")
            if process.returncode:
                detail = (error or result).decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"{Path(argv[0]).name} failed ({process.returncode}): {detail}")
            _check_cancel(cancel)
            return result
    return run


def build_image(folder: Path, output: Path, credentials: str, runtime_dir: Path, *,
                include_maps: bool = False, disk_size: int = 128,
                sest_backup: Path | None = None,
                progress: Callable[[str], None] = lambda message: None,
                cancel: threading.Event | None = None) -> Path:
    _check_cancel(cancel)
    output = Path(output).absolute()
    runtime_dir = Path(runtime_dir).absolute()
    if os.path.lexists(output):
        raise FileExistsError("The output already exists. Choose a new .qcow2 filename.")
    if output.suffix.lower() != ".qcow2" or not output.parent.is_dir():
        raise ValueError("Choose a new .qcow2 filename in an existing destination folder.")
    if disk_size not in (64, 128):
        raise ValueError("Disk size must be 64 or 128 GB.")
    if not re.fullmatch(r"[a-fA-F0-9]{32}:[a-fA-F0-9]{32}", credentials.strip()):
        raise ValueError("Enter the key and IV as 32 hexadecimal characters each, separated by a colon.")
    key, iv = (bytes.fromhex(field) for field in credentials.strip().split(":"))
    _cipher(key, iv)  # Dependency preflight without touching firmware.
    update = inspect_update(folder, include_maps)
    qemu = runtime_dir / "qemu-img.exe"
    if not qemu.is_file():
        raise FileNotFoundError(f"Required executable is missing: {qemu}")
    run = _runner(cancel)
    # Resolve the formatter before decrypting or creating large files.
    validate_tools(runtime_dir)
    manifest = _with_member(update.system, "update.info", METADATA_LIMIT,
                            lambda source, size: source.read(size).decode("utf-8"), cancel)
    navigation_bytes = sum(_regular(path) for path in update.navigation)
    # This conservative upper bound includes trees, a full navigation filesystem,
    # and QCOW2 allocation. I/O and crypto buffers remain below 8 MiB per build.
    budget_disk = _new_gpt(False, disk_size)
    required = budget_disk.parts["navi"][1] + 2 * navigation_bytes + 10 * GIB
    if shutil.disk_usage(output.parent).free < required:
        raise ValueError(f"Choose a destination with at least {(required + GIB - 1) // GIB} GiB free.")
    with tempfile.TemporaryDirectory(prefix=".gen5w-build-", dir=output.parent) as directory:
        work = Path(directory)
        payload, boot, secure = (work / name for name in ("payload", "boot", "secure"))
        progress("Verifying the update bootloader…")
        _payload(update, manifest, "lk.rom", payload, 100 * 1024 ** 2, key, iv, cancel)
        optee = _boot_regions(payload, boot, secure, cancel)
        disk = _new_gpt(optee, disk_size)
        required = disk.parts["navi"][1] + 2 * navigation_bytes + 10 * GIB
        if shutil.disk_usage(output.parent).free < required:
            raise ValueError(f"Choose a destination with at least {(required + GIB - 1) // GIB} GiB free.")
        if optee:
            if sest_backup is None:
                raise ValueError("This update enables OP-TEE and requires a raw 64 MiB sest_backup.img containing its factory TA certificates.")
            sest_backup = Path(sest_backup)
            if _regular(sest_backup) != 64 * 1024 ** 2:
                raise ValueError("sest_backup.img must be exactly 64 MiB.")
            with sest_backup.open("rb") as source:
                source.seek(0x438)
                if source.read(2) != b"\x53\xef":
                    raise ValueError("sest_backup.img must be a raw ext4 partition image.")
        elif sest_backup is not None:
            raise ValueError("sest_backup.img is only used by an OP-TEE update.")
        card = work / "image.qcow2"
        user = 2 * BOOT_AREA_SIZE

        def install(offset, capacity, source=payload):
            size = _regular(source)
            if not 0 < size <= capacity:
                raise ValueError("Payload exceeds its partition.")
            run([str(qemu), "convert", "-n", "-f", "raw", "--target-image-opts", str(source),
                 _image_options(card, "qcow2", offset, capacity)])

        def partition(name, source=payload):
            offset, capacity = disk.parts[name]
            install(user + offset, capacity, source)

        def filesystem(name, tree=None):
            progress(f"Creating {name} filesystem…")
            payload.unlink(missing_ok=True)
            # Empty partitions must fill the GPT slot. A 64 MiB stub left /data
            # at 58 MiB; EV then crashed with SQLiteFullException.
            blocks = disk.parts[name][1] // 4096
            make_ext4(runtime_dir, payload, name, blocks, tree, run=run)
            partition(name)
            payload.unlink()

        run([str(qemu), "create", "-f", "qcow2", str(card), str(user + disk.size)])
        for offset, data in ((0, disk.primary), (disk.size - len(disk.backup), disk.backup)):
            payload.write_bytes(data)
            install(user + offset, len(data))
        install(0, BOOT_AREA_SIZE, boot)
        partition("secure", secure)
        boot.unlink()
        secure.unlink()
        for name, target in (("boot.img", "boot"), ("recovery.img", "recovery"),
                             ("splash.img", "splash"), ("device_tree.dtb", "dtb"), ("system.ext4", "system")):
            progress(f"Verifying and installing {name}…")
            _payload(update, manifest, name, payload, disk.parts[target][1], key, iv, cancel)
            partition(target)
        payload.unlink()
        if sest_backup is not None:
            progress("Installing the supplied factory TA certificates…")
            partition("sest_backup", sest_backup)
        for name in ("vr1", "vr2", "navi"):
            _check_cancel(cancel)
            tree = work / "tree"
            tree.mkdir()
            budget = disk.parts[name][1] * 95 // 100
            seen = _TreePaths()
            if name == "vr1":
                _extract(update.extra, tree / "vr1", "vr1", budget, seen, cancel)
            elif name == "vr2":
                voice = work / "vr2.tar"
                with voice.open("xb") as target:
                    _with_member(update.system, "vr/VR2_PACKAGE.tar", disk.parts[name][1],
                                 lambda source, size: _copy(source, target, size, cancel), cancel)
                _extract(voice, tree / "vr2", "vr2_backup", budget, seen, cancel)
                voice.unlink()
            else:
                for archive in update.navigation:
                    progress(f"Importing {archive.name}…")
                    budget = _extract(archive, tree / "navi", "navi_backup", budget, seen, cancel)
            filesystem(name, tree)
            shutil.rmtree(tree)
        for name in ("data", "cache", "upgrade", "navi2", "oem_data", "log", "securedata", "sest"):
            if name in disk.parts:
                filesystem(name)
        progress("Checking the completed disk…")
        run([str(qemu), "check", "-f", "qcow2", str(card)])
        info = json.loads(run([str(qemu), "info", "--output=json", str(card)]))
        if (info.get("format") != "qcow2" or info.get("virtual-size") != user + disk.size or
                info.get("backing-filename") or info.get("full-backing-filename") or _external_data(info)):
            raise ValueError("The completed image is not a standalone combined eMMC QCOW2 image.")
        _check_cancel(cancel)
        with card.open("r+b") as source:
            os.fsync(source.fileno())
        _check_cancel(cancel)
        # Windows rename fails if the destination exists; POSIX link does too.
        if os.name == "nt":
            os.rename(card, output)
        else:
            os.link(card, output)
            card.unlink()
    progress("Image build complete.")
    return output
