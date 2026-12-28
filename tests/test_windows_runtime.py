"""Controller fixtures exercise real child ownership, not a QEMU/firmware boot."""

import json
import os
from pathlib import Path
import queue
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from supervisor.windows import runtime


CHILD = r'''
import json, sys
mode = sys.argv[1]
nav_count = 0
late_id = None
if mode in ("fail", "audio-fail"):
    detail = ("synthetic SDL audio initialization failure" if mode == "audio-fail"
              else "synthetic DLL initialization failure")
    print(detail, file=sys.stderr, flush=True)
    sys.exit(7)
if mode != "silent":
    print(json.dumps({"QMP": {"version": {}}}), flush=True)
for line in sys.stdin:
    command = json.loads(line)
    print("QMP command: " + json.dumps(command), file=sys.stderr, flush=True)
    if command["execute"] == "qmp_capabilities":
        print(json.dumps({"event": "RESUME"}), flush=True)
        print(json.dumps({"error": {"desc": "unrelated"}, "id": "old"}), flush=True)
        print(json.dumps({"return": {}, "id": "old"}), flush=True)
        reply = ({"error": {"desc": "capabilities rejected"}} if mode == "capabilities-error"
                 else {"return": {}})
        print(json.dumps({**reply, "id": command["id"]}), flush=True)
    elif command["execute"] == "qom-set":
        if command.get("arguments", {}).get("property") != "tap-nav":
            print(json.dumps({"return": {}, "id": command["id"]}), flush=True)
            continue
        nav_count += 1
        if mode == "nav-exit":
            sys.exit(9)
        if mode == "nav-silent":
            continue
        if mode == "nav-stale" and nav_count == 1:
            late_id = command["id"]
            continue
        if mode == "nav-stale" and nav_count == 2:
            print(json.dumps({"return": {}, "id": late_id}), flush=True)
            print(json.dumps({"error": {"desc": "unrelated"}, "id": "old"}), flush=True)
            print(json.dumps({"event": "RESUME", "id": command["id"], "return": {}}), flush=True)
            reply = {"error": {"desc": "current request rejected"}}
        elif mode in ("nav-error", "nav-paused"):
            detail = "VM is not running (paused)" if mode == "nav-paused" else "MICOM transmit queue is busy"
            reply = {"error": {"class": "GenericError", "desc": detail}}
        else:
            reply = {"return": {}}
        print(json.dumps({**reply, "id": command["id"]}), flush=True)
    elif command["execute"] == "crash":
        print("synthetic runtime failure", file=sys.stderr, flush=True)
        sys.exit(9)
    elif command["execute"] == "query-chardev":
        reply = {"return": [{"label": "gen5w-adb", "filename": "disconnected:tcp:127.0.0.1:5555,server=on"}]}
        print(json.dumps({**reply, "id": command["id"]}), flush=True)
    elif command["execute"] == "quit" and mode != "stubborn":
        print("graceful QMP quit", file=sys.stderr, flush=True)
        sys.exit(0)
'''


def options(text):
    """Decode QEMU's doubled-comma escaping independently of production code."""
    fields, value, index = [], "", 0
    while index < len(text):
        if text[index:index + 2] == ",,":
            value += ","
            index += 2
        elif text[index] == ",":
            fields.append(value)
            value = ""
            index += 1
        else:
            value += text[index]
            index += 1
    return dict(field.split("=", 1) for field in fields + [value])


def gpt_table():
    table = bytearray(17_408)
    table[510:512] = b"\x55\xaa"
    table[512:520] = b"EFI PART"
    struct.pack_into("<II", table, 592, 128, 128)
    for index, name in enumerate(("boot", "boot_mirror", "recovery", "recovery_mirror", "splash", "splash_mirror")):
        offset = 1024 + 128 * index
        table[offset] = 1
        struct.pack_into("<QQ", table, offset + 32, 100 + index * 100, 119 + index * 100)
        encoded = name.encode("utf-16-le")
        table[offset + 56:offset + 56 + len(encoded)] = encoded
    return table


class FakeTools:
    def __init__(self, image):
        self.image = image
        self.info = {"format": "raw", "virtual-size": runtime.MIN_IMAGE_SIZE}
        self.overlay_info = {}
        self.table = bytes(17_408)
        self.entries = []
        self.calls = []
        self.fail_copy = False

    def __call__(self, name, *args):
        assert name == "qemu-img.exe"
        self.calls.append(args)
        if args[0] == "info":
            if Path(args[-1]) == self.image:
                return json.dumps(self.info).encode()
            return json.dumps({"format": "qcow2", "virtual-size": self.info["virtual-size"],
                               "backing-filename-format": self.info["format"],
                               "full-backing-filename": str(self.image), **self.overlay_info}).encode()
        if args[0] == "create":
            Path(args[-1]).write_bytes(b"synthetic overlay")
        elif args[0] == "convert":
            source, destination = options(args[3]), options(args[5])
            assert Path(source["file.file.filename"]) == self.image
            assert Path(destination["file.file.filename"]) != self.image
            assert int(source["size"]) <= 32 * 1_048_576
            if destination["file.driver"] == "raw":
                Path(destination["file.file.filename"]).write_bytes(self.table)
            elif self.fail_copy:
                raise RuntimeError("synthetic mirror write failure")
        elif args[0] == "map":
            return json.dumps(self.entries).encode()
        else:
            raise AssertionError(args)
        return b""


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="gen5w spaces, unicode-é-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bundle = self.root / "runtime with spaces, é"
        self.bundle.mkdir()
        for name in ("qemu-system-aarch64.exe", "qemu-img.exe", "qemu-io.exe", "bootrom_r5.bin"):
            (self.bundle / name).write_bytes(b"fixture")
        self.image = self.root / "combined eMMC, 한글.raw"
        self.image.write_bytes(b"base must never change")
        self.emulator = runtime.Emulator(self.bundle, self.root / "state, é")
        self.tools = FakeTools(self.image)
        self.mode = "ready"
        self.children = []
        self.commands = []
        self.real_popen = subprocess.Popen
        self.tool_patch = mock.patch.object(self.emulator, "_tool", side_effect=self.tools)
        self.tool_patch.start()
        self.addCleanup(self.tool_patch.stop)
        self.popen_patch = mock.patch.object(runtime.subprocess, "Popen", side_effect=self.launch)
        self.popen_patch.start()
        self.addCleanup(self.popen_patch.stop)
        self.addCleanup(self.cleanup_children)

    def launch(self, args, **kwargs):
        self.commands.append(args)
        child = self.real_popen([sys.executable, "-u", "-c", CHILD, self.mode], **kwargs)
        self.children.append(child)
        return child

    def cleanup_children(self):
        with mock.patch.object(runtime, "STOP_TIMEOUT", .1):
            self.emulator.stop()
        for child in self.children:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=2)

    def vm(self):
        return self.emulator.log_path.parent.parent.parent

    def test_start_stop_persist_state_and_never_modify_input(self):
        original = self.image.read_bytes()
        seed = self.root / "otp seed, é.bin"
        seed.write_bytes(b"a" * runtime.OTP_SIZE)
        self.emulator.start(self.image, otp_seed=seed)
        self.assertTrue(self.emulator.running)
        self.assertIsNone(self.emulator.poll())
        first = self.children[-1]
        vm = self.vm()
        self.emulator.stop()
        self.assertEqual(first.returncode, 0)
        self.assertEqual(self.emulator.poll(), 0)
        self.assertFalse(self.emulator.running)
        self.assertIn("graceful QMP quit", self.emulator.log_path.read_text())
        (vm / "otp.bin").write_bytes(b"b" * runtime.OTP_SIZE)
        (vm / "emmc.qcow2").write_bytes(b"saved guest writes")
        self.emulator.start(self.image, otp_seed=seed, audio=True)
        self.emulator.stop()
        self.assertEqual((vm / "otp.bin").read_bytes(), b"b" * runtime.OTP_SIZE)
        self.assertEqual((vm / "emmc.qcow2").read_bytes(), b"saved guest writes")
        self.assertEqual(self.image.read_bytes(), original)
        self.assertEqual(seed.read_bytes(), b"a" * runtime.OTP_SIZE)
        self.assertEqual(sum(call[0] == "create" for call in self.tools.calls), 1)

    def test_arguments_preserve_spaces_commas_unicode_and_native_limits(self):
        self.emulator.start(self.image)
        args = self.commands[0]
        machine = options(args[args.index("-M") + 1].split(",", 1)[1])
        self.assertEqual(machine["r5-rom"], str(self.bundle / "bootrom_r5.bin"))
        self.assertEqual(machine["diagnostic-micom"], "on")
        self.assertEqual(machine["audio-path"], "off")
        self.assertEqual(machine["r5-boot-size"], str(runtime.BOOT_AREA_SIZE))
        self.assertEqual(args[args.index("-display") + 1], "sdl,gl=off,show-cursor=on")
        self.assertEqual(args[args.index("-qmp") + 1], "stdio")
        self.assertEqual(args[args.index("-accel") + 1], "tcg,thread=multi,tb-size=512")
        drive = options(args[args.index("-drive") + 1])
        self.assertEqual(drive["file"], str(self.vm() / "emmc.qcow2"))
        self.assertEqual(drive["copy-on-read"], "on")
        self.assertNotIn("unix:", " ".join(args))
        self.assertEqual(args.count("-serial"), 6)
        self.assertNotIn("-audiodev", args)
        self.assertNotIn("audio-audiodev", machine)
        self.assertNotIn("microphone-audiodev", machine)
        self.assertNotIn("gps", machine)
        self.assertNotIn("usb-adb-chardev", machine)
        self.assertNotIn("gen5w-adb", " ".join(args))
        self.assertIn("audio off", self.emulator.log_path.read_text())
        self.assertIn("diagnostic MICOM peer", self.emulator.log_path.read_text())
        self.assertIn("host tuning:", self.emulator.log_path.read_text())
        self.assertEqual(runtime.host_affinity_mask("AMD Ryzen 9 7950X3D 16-Core Processor", 32), 0xFFFF)
        self.assertIsNone(runtime.host_affinity_mask("AMD Ryzen 9 5950X 16-Core Processor", 32))

    def test_audio_routes_both_pcm_buses_to_output_only_sdl(self):
        self.emulator.start(self.image, audio=True)
        args = self.commands[0]
        machine = options(args[args.index("-M") + 1].split(",", 1)[1])
        self.assertEqual(machine["audio-path"], "internal")
        self.assertEqual(machine["audio-inputs"], "3")
        self.assertEqual(machine["audio-rate"], "44100")
        self.assertNotIn("microphone-audiodev", machine)
        self.assertEqual(args.count("-audiodev"), 1)
        backend, fields = args[args.index("-audiodev") + 1].split(",", 1)
        self.assertEqual(backend, "sdl")
        self.assertEqual(options(fields), {"id": machine["audio-audiodev"], "in.voices": "0"})
        self.assertIn("audio on (SDL output only;", self.emulator.log_path.read_text())
        paths = (self.bundle / "bootrom_r5.bin", self.vm() / "otp.bin",
                 self.vm() / "emmc.qcow2", self.emulator.log_path.parent)
        self.assertEqual(self.emulator._arguments(*paths),
                         self.emulator._arguments(*paths, audio=False))

    def test_audio_start_failure_releases_child_and_preserves_saved_state(self):
        self.emulator.start(self.image)
        self.emulator.stop()
        vm = self.vm()
        saved = {path: path.read_bytes() for path in
                 (self.image, vm / "otp.bin", vm / "emmc.qcow2", vm / "base.json")}
        self.mode = "audio-fail"
        with self.assertRaisesRegex(RuntimeError, "control channel"):
            self.emulator.start(self.image, audio=True)
        self.assertEqual(self.children[-1].returncode, 7)
        self.assertIn("synthetic SDL audio initialization failure",
                      self.emulator.log_path.read_text())
        self.assertFalse(self.emulator.running)
        self.assertIsNone(self.emulator._process)
        self.assertIsNone(self.emulator._lock_file)
        self.assertIsNone(self.emulator._log)
        for path, data in saved.items():
            self.assertEqual(path.read_bytes(), data)
        self.mode = "ready"
        self.emulator.start(self.image, audio=False)
        self.assertNotIn("-audiodev", self.commands[-1])
        self.assertTrue(self.emulator.running)

    def test_ev6_profile_is_opt_in_and_preserves_audio_and_saved_state(self):
        self.emulator.start(self.image, audio=True)
        self.emulator.stop()
        vm = self.vm()
        saved = {path: path.read_bytes() for path in
                 (self.image, vm / "otp.bin", vm / "emmc.qcow2", vm / "base.json")}
        profiles = ("gen5w-tcc803x-micom-bsp-test.vehicle-code=204",
                    "gen5w-tcc803x-micom-bsp-test.country-code=1")
        for profile in profiles:
            self.assertNotIn(profile, self.commands[0])
        self.assertIn("default (vehicle code unchanged)", self.emulator.log_path.read_text())
        self.emulator.start(self.image, audio=True, ev6=True)
        args = self.commands[-1]
        for profile in profiles:
            self.assertEqual(args.count(profile), 1)
            self.assertEqual(args[args.index(profile) - 1], "-global")
        profile_indices = {index for profile in profiles
                           for index in (args.index(profile) - 1, args.index(profile))}
        self.assertEqual([arg for index, arg in enumerate(args)
                          if index not in profile_indices and not arg.startswith("file,id=uart")],
                         [arg for arg in self.commands[0] if not arg.startswith("file,id=uart")])
        self.assertIn("Kia EV6 (vehicle code 204 / 0xcc)", self.emulator.log_path.read_text())
        self.assertIn("firmware model selection is not confirmed", self.emulator.log_path.read_text())
        self.emulator.stop()
        for path, data in saved.items():
            self.assertEqual(path.read_bytes(), data)

    def test_gps_and_adb_are_opt_in_and_keep_host_network_disabled(self):
        self.emulator.start(self.image, gps=True, gps_latitude=51.5074,
                            gps_longitude=-0.1278, adb=True)
        args = self.commands[-1]
        machine = options(args[args.index("-M") + 1].split(",", 1)[1])
        self.assertEqual(machine["gps"], "on")
        self.assertEqual(machine["gps-latitude"], "51.5074")
        self.assertEqual(machine["gps-longitude"], "-0.1278")
        self.assertEqual(machine["usb-adb-chardev"], "gen5w-adb")
        self.assertEqual(args[args.index("-nic") + 1], "none")
        self.assertIn("socket,id=gen5w-adb,host=127.0.0.1,port=0,server=on,wait=off,nodelay=on", args)
        self.assertEqual(self.emulator.adb_endpoint, "127.0.0.1:5555")
        log = self.emulator.log_path.read_text()
        self.assertIn("HIPPO GPS on UART3 at 51.5074, -0.1278", log)
        self.assertIn("USB ADB listener: 127.0.0.1:5555", log)
        self.assertIn("no Wi-Fi or Ethernet device", log)
        self.assertIn("Vehicle peer set to SOC 80%", log)
        self.emulator.stop()
        self.assertIsNone(self.emulator.adb_endpoint)
        with self.assertRaisesRegex(RuntimeError, "GPS latitude"):
            self.emulator.start(self.image, gps=True, gps_latitude=91)
        self.assertEqual(runtime.adb_endpoint_from_filename(
            "disconnected:tcp:127.0.0.1:5555,server=on"), "127.0.0.1:5555")
        self.assertEqual(runtime.adb_endpoint_from_filename(
            "tcp:127.0.0.1:5555,server=on <-> 127.0.0.1:1234"), "127.0.0.1:5555")

    def test_vehicle_values_are_validated_and_sent_after_start(self):
        with self.assertRaisesRegex(RuntimeError, "Battery SOC"):
            self.emulator.start(self.image, battery_soc=42)
        self.emulator.start(self.image, battery_soc=55, ev_range_km=180,
                            ambient_c=19, driver_temp_c=21, passenger_temp_c=23)
        self.emulator.set_vehicle(battery_soc=70, ev_range_km=250,
                                  ambient_c=20, driver_temp_c=22, passenger_temp_c=24)
        self.emulator.stop()
        log = self.emulator.log_path.read_text()
        commands = [json.loads(line.removeprefix("QMP command: "))
                    for line in log.splitlines() if line.startswith("QMP command: ")]
        vehicle = [command["arguments"] for command in commands if command["execute"] == "qom-set"]
        self.assertEqual(vehicle[0], {"path": "/machine", "property": "battery-soc", "value": 55})
        self.assertEqual(vehicle[5], {"path": "/machine", "property": "battery-soc", "value": 70})
        self.assertIn("SOC 70%", log)

    def test_nav_sends_one_hardware_tap_per_click_and_no_activity_command(self):
        self.emulator.start(self.image, ev6=True)
        saved = {path: path.read_bytes() for path in
                 (self.image, self.vm() / "otp.bin", self.vm() / "emmc.qcow2")}
        for _ in range(3):
            self.emulator.tap_nav()
        self.emulator.stop()
        log = self.emulator.log_path.read_text()
        commands = [json.loads(line.removeprefix("QMP command: "))
                    for line in log.splitlines() if line.startswith("QMP command: ")]
        self.assertEqual([command["execute"] for command in commands],
                         ["qmp_capabilities", "qom-set", "qom-set", "qom-set", "qom-set",
                          "qom-set", "qom-set", "qom-set", "qom-set", "quit"])
        self.assertEqual([command["arguments"]["property"] for command in commands[1:6]],
                         ["battery-soc", "ev-range-km", "ambient-c", "driver-temp-c",
                          "passenger-temp-c"])
        identifiers = set()
        for command in commands[6:-1]:
            self.assertEqual(set(command), {"execute", "id", "arguments"})
            self.assertEqual(command["arguments"],
                             {"path": "/machine", "property": "tap-nav", "value": True})
            self.assertIs(command["arguments"]["value"], True)
            identifiers.add(command["id"])
        self.assertEqual(len(identifiers), 3)
        self.assertEqual(log.count("NAV tap queued by"), 3)
        self.assertIn("guest handling is not confirmed", log)
        for path, data in saved.items():
            self.assertEqual(path.read_bytes(), data)

    def test_nav_requires_running_ready_ev6_process(self):
        with self.assertRaisesRegex(RuntimeError, "Start the emulator"):
            self.emulator.tap_nav()
        self.emulator.start(self.image)
        with self.assertRaisesRegex(RuntimeError, "Kia EV6 hardware profile"):
            self.emulator.tap_nav()
        self.emulator.stop()
        self.emulator.start(self.image, ev6=True)
        self.emulator._qmp_ready = False
        with self.assertRaisesRegex(RuntimeError, "not ready"):
            self.emulator.tap_nav()
        self.emulator._qmp_ready = True
        self.emulator._send("crash")
        self.children[-1].wait(timeout=3)
        with self.assertRaisesRegex(RuntimeError, "QEMU has exited"):
            self.emulator.tap_nav()
        self.assertIsNone(self.emulator._lock_file)
        self.emulator.start(self.image)
        with self.assertRaisesRegex(RuntimeError, "Kia EV6 hardware profile"):
            self.emulator.tap_nav()
        self.emulator.stop()
        self.assertNotIn('"property": "tap-nav"', self.emulator.log_path.read_text())

    def test_nav_device_errors_and_paused_vm_are_not_reported_as_success(self):
        for mode, message in (("nav-error", "MICOM transmit queue is busy"),
                              ("nav-paused", "VM is not running")):
            with self.subTest(mode=mode):
                self.mode = mode
                self.emulator.start(self.image, ev6=True)
                with self.assertRaisesRegex(RuntimeError, message):
                    self.emulator.tap_nav()
                self.assertTrue(self.emulator.running)
                self.assertIsNone(self.emulator.poll())
                self.emulator.stop()
                self.assertNotIn("NAV tap queued by", self.emulator.log_path.read_text())

    def test_nav_timeout_late_response_does_not_acknowledge_retry(self):
        self.mode = "nav-stale"
        self.emulator.start(self.image, ev6=True)
        with mock.patch.object(runtime, "QMP_TIMEOUT", .05):
            with self.assertRaisesRegex(RuntimeError, "timed out.*Delivery is unknown"):
                self.emulator.tap_nav()
        with self.assertRaisesRegex(RuntimeError, "current request rejected"):
            self.emulator.tap_nav()
        self.emulator.tap_nav()
        self.emulator.stop()
        log = self.emulator.log_path.read_text()
        self.assertEqual(log.count('"property": "tap-nav"'), 3)
        self.assertEqual(log.count("NAV tap queued by"), 1)

    def test_capabilities_error_is_not_hidden_by_unrelated_reply(self):
        self.mode = "capabilities-error"
        with self.assertRaisesRegex(RuntimeError, "capabilities rejected"):
            self.emulator.start(self.image, ev6=True)
        self.assertFalse(self.emulator.running)
        self.assertIsNone(self.emulator._lock_file)

    def test_nav_child_exit_is_reported_and_stop_releases_state(self):
        self.mode = "nav-exit"
        self.emulator.start(self.image, ev6=True)
        with self.assertRaisesRegex(RuntimeError, "control channel during NAV"):
            self.emulator.tap_nav()
        self.emulator.stop()
        self.assertEqual(self.children[-1].returncode, 9)
        self.assertIsNone(self.emulator._lock_file)
        self.assertNotIn("NAV tap queued by", self.emulator.log_path.read_text())

    def test_stop_during_nav_serializes_reply_and_timeout_without_deadlock(self):
        for mode in ("ready", "nav-silent"):
            with self.subTest(mode=mode):
                self.mode = mode
                self.emulator.start(self.image, ev6=True)
                entered, release = threading.Event(), threading.Event()
                errors = queue.Queue()
                send = self.emulator._send

                def delayed(command, *args, **kwargs):
                    send(command, *args, **kwargs)
                    if command == "qom-set":
                        entered.set()
                        if not release.wait(timeout=3):
                            raise RuntimeError("test did not release NAV")

                def tap():
                    try:
                        self.emulator.tap_nav()
                    except Exception as exc:
                        errors.put(exc)

                with mock.patch.object(self.emulator, "_send", side_effect=delayed), \
                        mock.patch.object(runtime, "QMP_TIMEOUT", .1):
                    tapper = threading.Thread(target=tap)
                    stopper = threading.Thread(target=self.emulator.stop)
                    tapper.start()
                    try:
                        self.assertTrue(entered.wait(timeout=3))
                        self.assertIsNone(self.emulator.poll())
                        stopper.start()
                    finally:
                        release.set()
                        tapper.join(timeout=3)
                        if stopper.ident is not None:
                            stopper.join(timeout=3)
                    self.assertFalse(tapper.is_alive())
                    self.assertFalse(stopper.is_alive())
                if mode == "ready":
                    if not errors.empty():
                        raise errors.get()
                else:
                    self.assertRegex(str(errors.get_nowait()), "timed out")
                    self.assertTrue(errors.empty())
                self.assertFalse(self.emulator.running)
                self.assertEqual(self.children[-1].returncode, 0)
                self.assertIsNone(self.emulator._lock_file)

    def test_raw_materializes_all_bounded_mirrors(self):
        self.emulator.start(self.image)
        copies = [c for c in self.tools.calls if c[0] == "convert" and options(c[5])["file.driver"] == "qcow2"]
        self.assertEqual([(int(options(c[3])["offset"]), int(options(c[5])["offset"]), int(options(c[3])["size"]))
                          for c in copies], runtime._mirrors(bytes(17_408), runtime.MIN_IMAGE_SIZE))

    def test_qcow_gpt_mirrors_skip_only_present_destination(self):
        self.tools.info["format"] = "qcow2"
        self.tools.table = gpt_table()
        regions = runtime._mirrors(self.tools.table, runtime.MIN_IMAGE_SIZE)
        self.tools.entries = [{"start": regions[2][1], "length": 512, "data": True}]
        self.emulator.start(self.image)
        copies = [c for c in self.tools.calls if c[0] == "convert" and options(c[5])["file.driver"] == "qcow2"]
        self.assertEqual([int(options(c[5])["offset"]) for c in copies], [r[1] for i, r in enumerate(regions) if i != 2])
        self.assertEqual(sum(c[0] == "map" for c in self.tools.calls), 1)

    def test_invalid_or_incomplete_gpt_uses_swift_fallback(self):
        fallback = runtime._mirrors(b"", runtime.MIN_IMAGE_SIZE)
        table = gpt_table()
        self.assertEqual(runtime._mirrors(table, runtime.MIN_IMAGE_SIZE)[1],
                         (2 * runtime.BOOT_AREA_SIZE + 100 * 512,
                          2 * runtime.BOOT_AREA_SIZE + 200 * 512, 20 * 512))
        struct.pack_into("<Q", table, 1024 + 40, 99)
        self.assertEqual(runtime._mirrors(table, runtime.MIN_IMAGE_SIZE), fallback)
        table = gpt_table()
        table[1024:1040] = bytes(16)
        self.assertEqual(runtime._mirrors(table, runtime.MIN_IMAGE_SIZE), fallback)

    def test_duplicate_start_leaves_owned_child_alive(self):
        self.emulator.start(self.image)
        with self.assertRaisesRegex(RuntimeError, "already running"):
            self.emulator.start(self.image)
        self.assertEqual(len(self.children), 1)
        self.assertTrue(self.emulator.running)

    def test_cross_process_lock_excludes_other_launcher_and_releases(self):
        self.emulator.start(self.image)
        script = ("from pathlib import Path; from supervisor.windows.runtime import Emulator; "
                  "import sys; e=Emulator(Path(sys.argv[1]),Path(sys.argv[2])); "
                  "e._acquire(Path(sys.argv[3])); e._release()")
        def probe():
            child = self.real_popen([sys.executable, "-c", script, str(self.bundle),
                                     str(self.root / "state, é"), str(self.vm())],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            output = child.communicate(timeout=5)
            return child.returncode, output
        code, output = probe()
        self.assertNotEqual(code, 0)
        self.assertIn(b"already open", output[1])
        self.emulator.stop()
        self.assertEqual(probe()[0], 0)

    def test_failure_preserves_details_and_cleans_partial_overlay(self):
        self.tools.fail_copy = True
        with self.assertRaisesRegex(RuntimeError, "synthetic mirror write failure") as error:
            self.emulator.start(self.image)
        self.assertIn(str(self.emulator.log_path), str(error.exception))
        self.assertFalse((self.vm() / "emmc.qcow2").exists())
        self.assertEqual(list(self.vm().glob(".prepare-*")), [])
        self.assertIsNone(self.emulator._lock_file)
        self.assertEqual(self.children, [])
        self.tools.fail_copy = False
        self.emulator.start(self.image)
        self.assertTrue(self.emulator.running)

    def test_changed_base_or_incompatible_overlay_not_reset(self):
        self.emulator.start(self.image)
        self.emulator.stop()
        vm = self.vm()
        overlay = (vm / "emmc.qcow2").read_bytes()
        self.tools.overlay_info["full-backing-filename"] = str(self.root / "wrong.raw")
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            self.emulator.start(self.image)
        self.assertEqual((vm / "emmc.qcow2").read_bytes(), overlay)
        self.tools.overlay_info.clear()
        self.image.write_bytes(b"different base content")
        with self.assertRaisesRegex(RuntimeError, "base image has changed"):
            self.emulator.start(self.image)
        self.assertEqual((vm / "emmc.qcow2").read_bytes(), overlay)

    def test_missing_otp_is_not_silently_reset(self):
        self.emulator.start(self.image)
        self.emulator.stop()
        (self.vm() / "otp.bin").unlink()
        with self.assertRaisesRegex(RuntimeError, "missing its OTP"):
            self.emulator.start(self.image)
        self.assertFalse((self.vm() / "otp.bin").exists())

    def test_bad_seed_has_no_overlay_side_effect(self):
        seed = self.root / "short.bin"
        seed.write_bytes(b"invalid")
        with self.assertRaisesRegex(RuntimeError, "64 KiB"):
            self.emulator.start(self.image, otp_seed=seed)
        self.assertFalse((self.vm() / "emmc.qcow2").exists())
        self.assertFalse((self.vm() / "otp.bin").exists())

    def test_rejects_split_backed_external_and_other_formats(self):
        for change in ({"virtual-size": runtime.MIN_IMAGE_SIZE - 1}, {"format": "vmdk"},
                       {"backing-filename": "other.raw"}, {"full-backing-filename": "other.raw"},
                       {"data-file": True}, {"format-specific": {"data": {"data-file": "other.raw"}}}):
            with self.subTest(change=change):
                self.tools.info = {"format": "raw", "virtual-size": runtime.MIN_IMAGE_SIZE, **change}
                with self.assertRaises(RuntimeError):
                    self.emulator.start(self.image)
                self.assertIsNone(self.emulator._lock_file)
        self.assertEqual(self.children, [])
        self.assertFalse(any(c[0] == "create" for c in self.tools.calls))

    def test_zip_missing_rom_and_missing_binaries_are_friendly(self):
        self.image.write_bytes(b"PK\x03\x04zip")
        with self.assertRaisesRegex(RuntimeError, "update ZIP"):
            self.emulator.start(self.image)
        (self.bundle / "bootrom_r5.bin").unlink()
        with self.assertRaisesRegex(RuntimeError, "Boot ROM"):
            self.emulator.start(self.image)
        (self.bundle / "qemu-io.exe").unlink()
        with self.assertRaisesRegex(RuntimeError, "Missing qemu-io.exe"):
            self.emulator.start(self.image)

    def test_qemu_launch_oserror_and_startup_exit_release_state(self):
        with mock.patch.object(runtime.subprocess, "Popen", side_effect=OSError("DLL not found")):
            with self.assertRaisesRegex(RuntimeError, "DLL not found"):
                self.emulator.start(self.image)
        self.assertIsNone(self.emulator._lock_file)
        self.mode = "fail"
        with self.assertRaisesRegex(RuntimeError, "control channel"):
            self.emulator.start(self.image)
        self.assertEqual(self.children[-1].returncode, 7)
        self.assertIn("synthetic DLL initialization failure", self.emulator.log_path.read_text())
        self.assertFalse(self.emulator.running)
        self.assertIsNone(self.emulator._lock_file)

    def test_nonzero_exit_poll_keeps_log_and_releases_lock(self):
        self.emulator.start(self.image)
        self.emulator._send("crash")
        self.children[-1].wait(timeout=3)
        self.assertEqual(self.emulator.poll(), 9)
        self.assertEqual(self.emulator.poll(), 9)
        self.assertIn("synthetic runtime failure", self.emulator.log_path.read_text())
        self.assertIsNone(self.emulator._lock_file)

    def test_unresponsive_qmp_and_stop_terminate_only_owned_child(self):
        unrelated = self.real_popen([sys.executable, "-c", "import sys; sys.stdin.read()"], stdin=subprocess.PIPE)
        try:
            self.mode = "silent"
            with mock.patch.object(runtime, "QMP_TIMEOUT", .1):
                with self.assertRaisesRegex(RuntimeError, "did not become ready"):
                    self.emulator.start(self.image)
            self.assertIsNotNone(self.children[-1].returncode)
            self.assertFalse(self.emulator.running)
            self.mode = "stubborn"
            self.emulator.start(self.image)
            child = self.children[-1]
            with mock.patch.object(runtime, "STOP_TIMEOUT", 0):
                with self.assertRaisesRegex(RuntimeError, "forcibly stopped.*Disk changes may not have been saved"):
                    self.emulator.stop()
            self.assertIsNotNone(child.returncode)
            self.assertEqual(self.emulator.poll(), child.returncode)
            self.assertFalse(self.emulator.running)
            self.assertIsNone(unrelated.poll())
            self.assertIn("terminating the owned process", self.emulator.log_path.read_text())
            self.mode = "ready"
            self.emulator.start(self.image)
            self.emulator.stop()
        finally:
            unrelated.stdin.close()
            unrelated.wait(timeout=3)

    def test_failed_forced_stop_keeps_live_child_and_lock_for_retry(self):
        self.mode = "stubborn"
        self.emulator.start(self.image)
        child = self.children[-1]
        with mock.patch.object(child, "terminate", side_effect=OSError("synthetic access denied")), \
                mock.patch.object(runtime, "STOP_TIMEOUT", 0):
            with self.assertRaisesRegex(RuntimeError, "it is still running.*access denied"):
                self.emulator.stop()
        self.assertTrue(self.emulator.running)
        self.assertIsNone(child.poll())
        other = runtime.Emulator(self.bundle, self.root / "state, é")
        with self.assertRaisesRegex(RuntimeError, "already open"):
            other._acquire(self.vm())
        with mock.patch.object(runtime, "STOP_TIMEOUT", 0):
            with self.assertRaisesRegex(RuntimeError, "forcibly stopped"):
                self.emulator.stop()
        other._acquire(self.vm())
        other._release()

    def test_stop_during_start_serializes_and_poll_does_not_wait(self):
        entered, release = threading.Event(), threading.Event()
        errors = queue.Queue()
        prepare = self.emulator._prepare
        def delayed(*args):
            entered.set()
            if not release.wait(timeout=3):
                raise RuntimeError("test did not release preparation")
            return prepare(*args)
        def start():
            try:
                self.emulator.start(self.image)
            except Exception as exc:
                errors.put(exc)
        with mock.patch.object(self.emulator, "_prepare", side_effect=delayed):
            starter = threading.Thread(target=start)
            stopper = threading.Thread(target=self.emulator.stop)
            starter.start()
            try:
                self.assertTrue(entered.wait(timeout=3))
                self.assertTrue(self.emulator.running)
                self.assertIsNone(self.emulator.poll())
                stopper.start()
            finally:
                release.set()
                starter.join(timeout=3)
                if stopper.ident is not None:
                    stopper.join(timeout=3)
            self.assertFalse(starter.is_alive())
            self.assertFalse(stopper.is_alive())
            if not errors.empty():
                raise errors.get()
        self.assertFalse(self.emulator.running)
        self.assertEqual(self.children[-1].returncode, 0)
        self.assertIsNone(self.emulator._lock_file)

    def test_tool_errors_preserve_stderr_and_missing_dll_context(self):
        with mock.patch.object(runtime.subprocess, "run", return_value=subprocess.CompletedProcess([], 2, b"", b"bad image details")):
            with self.assertRaisesRegex(RuntimeError, "bad image details"):
                runtime.Emulator._tool(self.emulator, "qemu-img.exe", "info", str(self.image))
        with mock.patch.object(runtime.subprocess, "run", side_effect=OSError("missing DLL")):
            with self.assertRaisesRegex(RuntimeError, "bundled DLLs"):
                runtime.Emulator._tool(self.emulator, "qemu-img.exe", "info", str(self.image))


if __name__ == "__main__":
    unittest.main()
