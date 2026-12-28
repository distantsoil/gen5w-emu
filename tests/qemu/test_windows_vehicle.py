"""Check diagnostic MICOM EV battery and climate frames through UART2.

Run with ``python -m tests.qemu.test_windows_vehicle PATH/TO/qemu-system-aarch64.exe``.
Only disposable TCG instances and a four-byte spin loader are used.
"""

import argparse
from pathlib import Path
import struct
import tempfile
import time

from tests.qemu.test_windows_nav import (
    UART, configure_uart, expect_error, instance, qom_arguments, read, receive,
)


STARTUP = bytes.fromhex("ff8a01010101000174")
STARTUP_REPLY_SIZE = 158


def frame(func_h, func_l, payload=b"", snd=0x40, rcv=0x8A):
    body = bytes([0xff, snd, rcv, 0x01, func_h, func_l, 0, len(payload) + 1]) + payload
    checksum = 0
    for byte in body:
        checksum ^= byte
    return body + bytes([checksum])


def expected_snapshot(soc=80, range_km=320, ambient=22, driver=22, passenger=22):
    datc = lambda temp: (temp - 14) * 2
    return b"".join((
        frame(0x81, 0x0f),
        frame(0x81, 0x0a, b"\x01"),
        frame(0x81, 0x36, b"\x01"),
        frame(0x81, 0x35, b"\x01"),
        frame(0x81, 0x36, b"\x01", 0x0c, 0x88),
        frame(0x81, 0x35, b"\x01", 0x0c, 0x88),
        frame(0x81, 0x08, b"\x01\x01"),
        frame(0x81, 0x26, b"\x00"),
        frame(0x81, 0x31, b"\x00\x00"),
        frame(0x81, 0x29, b"\x01"),
        frame(0x81, 0x03, b"\x00"),
        frame(0x81, 0x2f, b"\x00"),
        frame(0x81, 0x0d, b"\x00"),
        frame(0x81, 0x9b, bytes([1, soc, 0, 0, 0, 0, 0, 0])),
        frame(0xc4, 0x14, bytes([soc])),
        frame(0xc4, 0x3a, bytes([soc])),
        frame(0x8c, 0x02, bytes([0x18, 0, soc]), 0x0c, 0x88),
        frame(0x8c, 0x02, bytes([0x00, range_km >> 8, range_km & 0xff]), 0x0c, 0x88),
        frame(0x8c, 0x02, bytes([0x02, range_km >> 8, range_km & 0xff]), 0x0c, 0x88),
        frame(0x8c, 0x02, bytes([0x2a, range_km >> 8, range_km & 0xff, 0]), 0x0c, 0x88),
        frame(0x8c, 0x02, bytes([0x2b, 0, 1]), 0x0c, 0x88),
        frame(0x8c, 0x02, bytes([0x2c, 0, 1]), 0x0c, 0x88),
        frame(0x8c, 0x02, bytes([0x3a, 0, 1]), 0x0c, 0x88),
        frame(0x81, 0x2b, bytes([ambient])),
        frame(0x81, 0x3a, b"\x02"),
        frame(0xc3, 0x03, bytes([datc(ambient)]), 0x40, 0xC2),
        frame(0xc3, 0x05, bytes([datc(driver)]), 0x40, 0xC2),
        frame(0xc3, 0x09, bytes([datc(passenger)]), 0x40, 0xC2),
        frame(0xc3, 0x0e, b"\x01", 0x40, 0xC2),
    ))


def drain(vm, count, timeout=5):
    received = bytearray()
    deadline = time.monotonic() + timeout
    while len(received) < count:
        assert time.monotonic() < deadline, f"UART2 timed out after {len(received)}/{count} bytes"
        if read(vm, 0x18) & 0x10:
            time.sleep(0.001)
        else:
            received.append(read(vm) & 0xff)
    return bytes(received)


def collect_until_idle(vm, idle=0.2, timeout=5):
    received = bytearray()
    deadline = time.monotonic() + timeout
    last = time.monotonic()
    while time.monotonic() < deadline:
        if read(vm, 0x18) & 0x10:
            if received and time.monotonic() - last >= idle:
                return bytes(received)
            time.sleep(0.001)
        else:
            received.append(read(vm) & 0xff)
            last = time.monotonic()
    raise TimeoutError("UART2 vehicle snapshot timed out")


def send_startup(vm):
    for byte in STARTUP:
        vm.call(f"writel {UART:#x} {byte:#x}")
    drain(vm, STARTUP_REPLY_SIZE)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", type=Path)
    args = parser.parse_args()
    qemu = args.qemu.resolve()
    with tempfile.TemporaryDirectory(prefix="gen5w vehicle, ") as temporary:
        root = Path(temporary)
        (root / "spin.bin").write_bytes(struct.pack("<I", 0x14000000))
        with instance(qemu, root, "vehicle") as vm:
            configure_uart(vm)
            assert vm.command("qom-get", {"path": "/machine", "property": "battery-soc"}) == 80
            expect_error(vm, "qom-set", qom_arguments("battery-soc", 42), "steps of 5")
            vm.command("cont")
            send_startup(vm)
            snapshot = collect_until_idle(vm)
            assert snapshot.startswith(expected_snapshot()), snapshot[:32].hex()
            vm.command("qom-set", {"path": "/machine", "property": "battery-soc", "value": 50})
            vm.command("qom-set", {"path": "/machine", "property": "ev-range-km", "value": 180})
            vm.command("qom-set", {"path": "/machine", "property": "driver-temp-c", "value": 24})
            updated = collect_until_idle(vm)
            assert expected_snapshot(soc=50, range_km=180, driver=24) in updated
            vm.command("qom-set", qom_arguments())
            receive(vm, bytes.fromhex("ff408401870100030015aa ff408401870100030005ba"))
    print("EV battery, range, climate frames, SOC validation and NAV after snapshot passed.")


if __name__ == "__main__":
    main()
