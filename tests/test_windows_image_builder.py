"""Small synthetic update fixtures; no production firmware or credentials."""

from contextlib import ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from unittest import mock
import zlib

from supervisor.windows import image_builder as builder


KEY, IV = bytes(range(16)), bytes(range(16, 32))
CREDENTIALS = KEY.hex() + ":" + IV.hex()


def tar_bytes(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, data in entries:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return output.getvalue()


def encrypted(data):
    padding = 16 - len(data) % 16
    cipher = builder._cipher(KEY, IV).encryptor()
    return cipher.update(data + bytes([padding]) * padding) + cipher.finalize()


def digest(data):
    return hashlib.sha224(b"".join(hashlib.sha224(data[start:start + builder.CHUNK_SIZE]).digest()
                                 for start in range(0, len(data), builder.CHUNK_SIZE))).hexdigest()


def boot_container(optee=False):
    descriptor = bytearray(512)
    struct.pack_into("<I", descriptor, 0x1c, 0x10000 if optee else 0)
    cipher = builder._cipher(bytes(16), bytes(16)).encryptor()
    last = (cipher.update(descriptor[:-16]) + cipher.finalize())[-16:]
    descriptor[-16:] = b"".join(last[i:i + 4][::-1] for i in range(0, 16, 4))
    segments = [b"boot-segment-zero", b"boot-segment-one", b"security-original",
                b"key-package-untouched", bytes(descriptor), b"other-descriptor",
                b"boot-program", b"boot-header", b"boot-first-stage"]
    header = bytearray(512)
    header[:15] = b"ANDROID@TCSBLBS_"
    content = bytearray(header)
    for index, data in enumerate(segments):
        offset = (len(content) + 511) // 512 * 512
        content.extend(bytes(offset - len(content)))
        struct.pack_into("<QQ", content, 0x20 + 16 * index, offset, len(data))
        content.extend(data)
    return bytes(content), segments


def package(folder, *, optee=False, bad_hash=False, extra=None):
    folder.mkdir(parents=True, exist_ok=True)
    boot, segments = boot_container(optee)
    payloads = {"lk.rom": boot, "boot.img": b"original-boot-image", "recovery.img": b"recovery-original",
                "splash.img": b"splash-original", "device_tree.dtb": b"dtb-original",
                "system.ext4": b"system-original"}
    manifest = "\n".join(f": {name}:" + ("0" * 56 if bad_hash and name == "boot.img" else digest(data))
                         for name, data in payloads.items())
    system = folder / "new_system_package_SYNTHETIC.1.tar"
    entries = [("update.info", manifest.encode())]
    entries.extend(("enc_system/enc_" + name, encrypted(data)) for name, data in payloads.items())
    entries.append(("vr/VR2_PACKAGE.tar", tar_bytes([("vr2_backup/voice2", b"voice-two")])))
    system.write_bytes(tar_bytes(entries))
    (folder / "new_extra_package_SYNTHETIC.1.tar").write_bytes(
        extra if extra is not None else tar_bytes([("vr1/voice1", b"voice-one")]))
    (folder / "sw_backup.tar").write_bytes(tar_bytes([("navi_backup/software", b"navigation-software")]))
    (folder / "test.ver").write_text(
        "+|1|CV_E.USA.SYNTHETIC|KM|TEST_EV6|1|1\nTEST_EV6|" + system.name + "|1\n"
        "TEST_EV6|navi_backup.tar1|1\nTEST_EV6|navi_backup.tar2|1\n", encoding="utf-8")
    return payloads, segments


def small_gpt(secure=False, disk_size=128):
    original = builder._new_gpt(secure, disk_size)
    parts = {name: (32768 + index * 131072, 131072) for index, name in enumerate(original.parts)}
    return builder.GPT(32768 + len(parts) * 131072 + 32768, parts, original.primary, original.backup)


def options(text):
    # Independent decoding of QEMU's comma escaping.
    fields = text.replace(",,", "\0").split(",")
    return dict(field.replace("\0", ",").split("=", 1) for field in fields)


class BuildTools:
    """Emulate QEMU byte copies, leaving actual builder/decryption/extraction intact."""
    def __init__(self):
        self.calls = []
        self.size = 0
        self.trees = {}
        self.blocks = {}
        self.bad_info = False
        self.check_failure = False

    def run(self, argv, *, env=None):
        self.calls.append(argv)
        command = argv[1]
        if command == "create":
            self.size = int(argv[-1])
            with Path(argv[-2]).open("wb") as output:
                output.truncate(self.size)
        elif command == "convert":
            target = options(argv[-1])
            with Path(argv[-2]).open("rb") as source, Path(target["file.file.filename"]).open("r+b") as output:
                output.seek(int(target["offset"]))
                while data := source.read(1024 * 1024):
                    output.write(data)
        elif command == "info":
            return json.dumps({"format": "raw" if self.bad_info else "qcow2", "virtual-size": self.size}).encode()
        elif command == "check":
            if self.check_failure:
                raise RuntimeError("synthetic QCOW2 corruption")
        else:
            raise AssertionError(argv)
        return b""

    def ext4(self, runtime_dir, image, label, blocks, tree=None, *, run):
        self.blocks[label] = blocks
        if tree is not None:
            self.trees[label] = {p.relative_to(tree).as_posix(): p.read_bytes()
                                 for p in tree.rglob("*") if p.is_file()}
        image.write_bytes(b"ext4-fixture:" + label.encode())


class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="builder , ")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.folder = self.root / "update"
        self.payloads, self.segments = package(self.folder)
        self.output = self.root / "output.qcow2"
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        (self.runtime / "qemu-img.exe").touch()
        self.tools = BuildTools()
        self.layout = small_gpt()

    def patches(self):
        stack = ExitStack()
        stack.enter_context(mock.patch.object(builder, "_new_gpt", return_value=self.layout))
        stack.enter_context(mock.patch.object(builder, "_runner", return_value=self.tools.run))
        stack.enter_context(mock.patch.object(builder, "validate_tools"))
        stack.enter_context(mock.patch.object(builder, "make_ext4", side_effect=self.tools.ext4))
        stack.enter_context(mock.patch.object(builder.shutil, "disk_usage", return_value=mock.Mock(free=1000 * builder.GIB)))
        return stack

    def build(self, **kwargs):
        with self.patches():
            return builder.build_image(self.folder, self.output, CREDENTIALS, self.runtime, **kwargs)

    def assert_no_output(self):
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.glob(".gen5w-build-*")), [])

    def test_inspection_identity_pair_and_nested_folder(self):
        update = builder.inspect_update(self.folder)
        self.assertEqual((update.model, update.version), ("TEST_EV6", "CV_E.USA.SYNTHETIC"))
        self.assertEqual(update.navigation, (self.folder / "sw_backup.tar",))
        self.assertEqual(update.file_count, 4)
        self.assertEqual(builder.inspect_update(self.root).system, update.system)
        package(self.root / "second")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            builder.inspect_update(self.root)

    def test_missing_matching_extra_and_software(self):
        extra = self.folder / "new_extra_package_SYNTHETIC.1.tar"
        extra.rename(extra.with_name("new_extra_package_OTHER.tar"))
        with self.assertRaisesRegex(ValueError, "matching archive.*new_extra"):
            builder.inspect_update(self.folder)
        extra.with_name("new_extra_package_OTHER.tar").rename(extra)
        (self.folder / "sw_backup.tar").unlink()
        with self.assertRaisesRegex(ValueError, "sw_backup"):
            builder.inspect_update(self.folder)

    def test_missing_maps_and_gap_and_manifest_final_map(self):
        for names in ([], ["navi_backup.tar1"], ["navi_backup.tar1", "navi_backup.tar3"]):
            for old in self.folder.glob("navi_backup.tar*"):
                old.unlink()
            for name in names:
                (self.folder / name).write_bytes(tar_bytes([]))
            with self.assertRaisesRegex(ValueError, "maps are missing"):
                builder.inspect_update(self.folder, True)
        (self.folder / "navi_backup.tar3").unlink()
        (self.folder / "navi_backup.tar2").write_bytes(tar_bytes([]))
        self.assertEqual(len(builder.inspect_update(self.folder, True).navigation), 3)

    def test_build_places_original_payloads_and_filesystems(self):
        source_hashes = {p.name: hashlib.sha256(p.read_bytes()).digest() for p in self.folder.iterdir()}
        self.assertEqual(self.build(), self.output)
        with self.output.open("rb") as image:
            image.seek(0x20000)
            self.assertEqual(image.read(len(self.segments[0])), self.segments[0])
            image.seek(0x3f000)
            self.assertEqual(image.read(512), self.segments[4])
            user = 2 * builder.BOOT_AREA_SIZE
            image.seek(user)
            self.assertEqual(image.read(len(self.layout.primary)), self.layout.primary)
            image.seek(user + self.layout.size - len(self.layout.backup))
            self.assertEqual(image.read(len(self.layout.backup)), self.layout.backup)
            for source, part in (("boot.img", "boot"), ("recovery.img", "recovery"),
                                 ("splash.img", "splash"), ("device_tree.dtb", "dtb"), ("system.ext4", "system")):
                image.seek(user + self.layout.parts[part][0])
                self.assertEqual(image.read(len(self.payloads[source])), self.payloads[source])
            image.seek(user + self.layout.parts["secure"][0])
            self.assertEqual(image.read(len(self.segments[2])), self.segments[2])
            image.seek(user + self.layout.parts["data"][0])
            self.assertEqual(image.read(len(b"ext4-fixture:data")), b"ext4-fixture:data")
        self.assertEqual(self.tools.trees, {"vr1": {"vr1/voice1": b"voice-one"},
                                           "vr2": {"vr2/voice2": b"voice-two"},
                                           "navi": {"navi/software": b"navigation-software"}})
        for name in ("vr1", "vr2", "navi", "data", "cache", "upgrade", "navi2", "oem_data", "log"):
            self.assertEqual(self.tools.blocks[name], self.layout.parts[name][1] // 4096)
        self.assertEqual(source_hashes, {p.name: hashlib.sha256(p.read_bytes()).digest() for p in self.folder.iterdir()})
        self.assertEqual(list(self.root.glob(".gen5w-build-*")), [])

    def test_bad_key_and_digest_never_publish(self):
        with self.patches(), self.assertRaisesRegex(ValueError, "Decryption failed|verification failed"):
            builder.build_image(self.folder, self.output, "00" * 16 + ":" + IV.hex(), self.runtime)
        self.assert_no_output()
        package(self.folder, bad_hash=True)
        with self.assertRaisesRegex(ValueError, "verification failed for boot.img"):
            self.build()
        self.assert_no_output()

    def test_output_existing_and_racing_publication(self):
        self.output.write_bytes(b"keep me")
        with self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual(self.output.read_bytes(), b"keep me")
        self.output.unlink()

        def progress(message):
            if message == "Checking the completed disk…":
                self.output.write_bytes(b"concurrent writer")

        with self.assertRaises(FileExistsError):
            self.build(progress=progress)
        self.assertEqual(self.output.read_bytes(), b"concurrent writer")
        self.assertEqual(list(self.root.glob(".gen5w-build-*")), [])

    def test_cancellation_cleans_up(self):
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(builder.BuildCancelled):
            self.build(cancel=cancel)
        self.assert_no_output()
        cancel.clear()

        def progress(message):
            if "system.ext4" in message:
                cancel.set()

        with self.assertRaises(builder.BuildCancelled):
            self.build(cancel=cancel, progress=progress)
        self.assert_no_output()

    def test_qcow2_check_and_info_failures_never_publish(self):
        self.tools.check_failure = True
        with self.assertRaisesRegex(RuntimeError, "corruption"):
            self.build()
        self.assert_no_output()
        self.tools.check_failure = False
        self.tools.bad_info = True
        with self.assertRaisesRegex(ValueError, "standalone"):
            self.build()
        self.assert_no_output()

    def test_optee_requires_factory_backup_and_preserves_descriptor(self):
        package(self.folder, optee=True)
        with self.assertRaisesRegex(ValueError, "OP-TEE.*64 MiB"):
            self.build()
        self.assert_no_output()
        backup = self.root / "sest_backup.img"
        backup.write_bytes(b"invalid")
        with self.assertRaisesRegex(ValueError, "exactly 64 MiB"):
            self.build(sest_backup=backup)
        self.assert_no_output()

    def test_optee_installs_supplied_backup_without_changing_boot(self):
        _, segments = package(self.folder, optee=True)
        backup = self.root / "sest_backup.img"
        with backup.open("wb") as image:
            image.truncate(64 * 1024 ** 2)
            image.seek(0x438)
            image.write(b"\x53\xef")
            image.seek(1024 * 1024)
            image.write(b"factory-certificates-fixture")
        secure_layout = small_gpt(True)
        parts = secure_layout.parts.copy()
        offset = secure_layout.size
        parts["sest_backup"] = (offset, 64 * 1024 ** 2)
        self.layout = builder.GPT(offset + 64 * 1024 ** 2 + 32768, parts,
                                  secure_layout.primary, secure_layout.backup)
        self.build(sest_backup=backup)
        with self.output.open("rb") as image:
            image.seek(0x3f000)
            self.assertEqual(image.read(512), segments[4])
            image.seek(2 * builder.BOOT_AREA_SIZE + offset + 1024 * 1024)
            self.assertEqual(image.read(len(b"factory-certificates-fixture")), b"factory-certificates-fixture")

    def test_extraction_rejects_unsafe_paths_and_links(self):
        for name in ("../outside", "/absolute", "vr1/../outside", "vr1/C:escape", "vr1/CON.txt",
                     "vr1/nul", "vr1/back\\slash", "vr1/trailing.", "vr1/trailing "):
            with self.subTest(name=name):
                package(self.folder, extra=tar_bytes([(name, b"bad")]))
                with self.assertRaisesRegex(ValueError, "Unsafe"):
                    self.build()
                self.assert_no_output()
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
            output = io.BytesIO()
            with tarfile.open(fileobj=output, mode="w") as archive:
                member = tarfile.TarInfo("vr1/link")
                member.type, member.linkname = kind, "outside"
                archive.addfile(member)
            package(self.folder, extra=output.getvalue())
            with self.assertRaisesRegex(ValueError, "Unsupported link"):
                self.build()
            self.assert_no_output()

    def test_duplicate_case_alias_and_extraction_budget(self):
        for entries in ([('vr1/voice', b'a'), ('vr1/voice', b'b')],
                        [('vr1/Voice', b'a'), ('vr1/voice', b'b')],
                        [('vr1/Dir/file', b'a'), ('vr1/dir/other', b'b')],
                        [('vr1/large', bytes(128 * 1024))]):
            with self.subTest(entries=[name for name, _ in entries]):
                package(self.folder, extra=tar_bytes(entries))
                with self.assertRaisesRegex(ValueError, "colliding|Duplicate|budget"):
                    self.build()
                self.assert_no_output()


@unittest.skipUnless(sys.platform == "win32" and
                     (Path(__file__).resolve().parents[1] / ".build/windows-runtime/ext4/bin/mke2fs.exe").is_file(),
                     "private Windows image tools are not installed")
class NativeBuilderTests(unittest.TestCase):
    def test_native_qcow2_contains_original_boot_and_populated_navigation(self):
        from supervisor.windows.ext4 import cygwin_path, make_ext4

        runtime = Path(__file__).resolve().parents[1] / ".build/windows-runtime"

        def small_filesystem(runtime_dir, image, label, blocks, tree=None, *, run):
            # Scale allocation only; keep real encryption, GPT, tools and QCOW2 I/O.
            make_ext4(runtime_dir, image, label, min(blocks, 4096), tree, run=run)

        with tempfile.TemporaryDirectory(prefix="Kia 한글, ") as temporary:
            root = Path(temporary)
            update = root / "EV6"
            payloads, segments = package(update)
            for index in (1, 2):
                (update / f"navi_backup.tar{index}").write_bytes(
                    tar_bytes([(f"navi_backup/maps/{index}", f"map-{index}".encode())]))
            originals = {p.name: p.read_bytes() for p in update.iterdir()}
            output = root / "completed image.qcow2"
            with mock.patch.object(builder, "make_ext4", side_effect=small_filesystem), \
                 mock.patch.object(builder.shutil, "disk_usage", return_value=mock.Mock(free=1000 * builder.GIB)):
                builder.build_image(update, output, CREDENTIALS, runtime, include_maps=True)
            self.assertEqual(originals, {p.name: p.read_bytes() for p in update.iterdir()})
            self.assertEqual(list(root.glob(".gen5w-build-*")), [])
            run = builder._runner(None)

            def read_region(offset, blocks):
                target = root / "partition.img"
                target.unlink(missing_ok=True)
                # qemu-img dd's count is the input end block, before subtracting skip.
                run([str(runtime / "qemu-img.exe"), "dd", "-f", "qcow2", "bs=512",
                     f"skip={offset // 512}", f"count={offset // 512 + blocks}", f"if={output}", f"of={target}"])
                return target

            boot = read_region(0, 512).read_bytes()
            self.assertEqual(boot[0x20000:0x20000 + len(segments[0])], segments[0])
            self.assertEqual(boot[0x3f000:0x3f000 + 512], segments[4])
            disk = builder._new_gpt(False, 128)
            offset = 2 * builder.BOOT_AREA_SIZE + disk.parts["boot"][0]
            self.assertTrue(read_region(offset, 1).read_bytes().startswith(payloads["boot.img"]))
            offset = 2 * builder.BOOT_AREA_SIZE + disk.parts["navi"][0]
            navigation = read_region(offset, 32768)
            debugfs = str(runtime / "ext4/bin/debugfs.exe")
            self.assertEqual(run([debugfs, "-R", "cat /navi/software", cygwin_path(navigation)]),
                             b"navigation-software")
            self.assertEqual(run([debugfs, "-R", "cat /navi/maps/2", cygwin_path(navigation)]), b"map-2")


class PrimitiveTests(unittest.TestCase):
    def test_read_existing_key_pair_raw_hex_and_invalid_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            for hex_files in (False, True):
                for name, value in (("image.dat", KEY), ("iv.dat", IV)):
                    (folder / name).write_bytes((value.hex() + "\n").encode() if hex_files else value)
                self.assertEqual(builder.credentials_from_files(folder), CREDENTIALS)
            for invalid in (b"", b"bad", b"\xff" * 32, b"x" * 129):
                (folder / "iv.dat").write_bytes(invalid)
                with self.assertRaisesRegex(ValueError, "iv.dat must contain"):
                    builder.credentials_from_files(folder)
            (folder / "iv.dat").unlink()
            with self.assertRaises(FileNotFoundError):
                builder.credentials_from_files(folder)

    def test_chunked_hash_matches_swift_boundaries(self):
        for size in (0, 1, 15, 16, 31, 32, 33, 64, 65):
            with self.subTest(size=size), mock.patch.object(builder, "CHUNK_SIZE", 32):
                plain = bytes(range(size))
                output = io.BytesIO()
                ciphertext = encrypted(plain)
                result = builder._decrypt(io.BytesIO(ciphertext), len(ciphertext), output, KEY, IV, None)
                self.assertEqual(output.getvalue(), plain)
                self.assertEqual(result, digest(plain))

    def test_gpt_geometry_and_both_crc_headers(self):
        for secure in (False, True):
            for capacity, sectors in ((64, 124_321_793), (128, 248_643_584)):
                with self.subTest(secure=secure, capacity=capacity):
                    disk = builder._new_gpt(secure, capacity)
                    self.assertEqual(disk.size, sectors * 512)
                    self.assertEqual(disk.primary[510:512], b"\x55\xaa")
                    table = disk.primary[1024:]
                    self.assertEqual(table, disk.backup[:-512])
                    for data, current, alternate, location in ((disk.primary[512:1024], 1, sectors - 1, 2),
                                                               (disk.backup[-512:], sectors - 1, 1, sectors - 33)):
                        header = bytearray(data[:92])
                        expected = struct.unpack_from("<I", header, 16)[0]
                        struct.pack_into("<I", header, 16, 0)
                        self.assertEqual(zlib.crc32(header), expected)
                        self.assertEqual(struct.unpack_from("<QQQQ", header, 24), (current, alternate, 34, sectors - 34))
                        self.assertEqual(struct.unpack_from("<QIII", header, 72), (location, 128, 128, zlib.crc32(table)))
                    previous = 34 * 512
                    for name, (offset, count) in disk.parts.items():
                        self.assertEqual(offset, previous)
                        self.assertGreater(count, 0)
                        previous = offset + count
                    self.assertIn(previous // 512, (sectors - 33, sectors - 34))
                    self.assertEqual(disk.parts["boot"], (104_875_008, 15 * 1024 ** 2))
                    self.assertEqual(disk.parts["system"][1], (2248 if secure else 2048) * 1024 ** 2)
                    self.assertEqual("sest_backup" in disk.parts, secure)
                    self.assertEqual(disk.parts["navi"][1], disk.parts["navi2"][1])

    def test_subprocess_cancel_terminates_child_and_diagnostics_survive(self):
        cancel = threading.Event()
        timer = threading.Timer(0.2, cancel.set)
        timer.start()
        try:
            started = time.monotonic()
            with self.assertRaises(builder.BuildCancelled):
                builder._runner(cancel)([sys.executable, "-c", "import time; time.sleep(30)"])
            self.assertLess(time.monotonic() - started, 5)
        finally:
            timer.cancel()
            timer.join()
        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
            builder._runner(None)([sys.executable, "-c", "import sys; print('fixture failure', file=sys.stderr); sys.exit(3)"])

    def test_missing_crypto_does_not_prevent_existing_image_import(self):
        script = """
import builtins
original = builtins.__import__
def without_crypto(name, *args, **kwargs):
    if name.startswith('cryptography'):
        raise ImportError('not installed')
    return original(name, *args, **kwargs)
builtins.__import__ = without_crypto
from supervisor.windows import image_builder
try:
    image_builder._cipher(bytes(16), bytes(16))
except RuntimeError as error:
    assert 'pip install cryptography' in str(error)
else:
    raise AssertionError('missing crypto was not reported')
"""
        subprocess.run([sys.executable, "-c", script], check=True, timeout=5,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def test_metadata_budget_rejects_large_pax_before_allocation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "pax.tar"
            member = tarfile.TarInfo("metadata")
            member.type = tarfile.XHDTYPE
            member.size = builder.METADATA_LIMIT + 1
            path.write_bytes(member.tobuf())
            with self.assertRaisesRegex(ValueError, "metadata exceeds"):
                builder._with_member(path, "payload", 1024, lambda source, size: source.read(size), None)


if __name__ == "__main__":
    unittest.main()
