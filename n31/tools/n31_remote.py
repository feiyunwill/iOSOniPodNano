#!/usr/bin/env python3
"""Remote USB EP0 control & diagnostics for iOS on real iPod nano 7G (05ac:1337)."""
from __future__ import annotations
import sys
import time
from pathlib import Path
import usb.core

sys.path.insert(0, str(Path(__file__).resolve().parent))
import n31_usb_blk_server as srv

VID, PID = 0x05AC, 0x1337
VREQ_BTN = 0xE0
VREQ_TCH = 0xE1
VREQ_RECONNECT = 0xE2
VREQ_CTL_BYTES = 0xE3
VREQ_REBOOT = 0xFE

BTN_MAP = {
    "home": 0x40,
    "power": 0x30,
    "play": 0xCD,
    "volup": 0xE9,
    "voldown": 0xEA,
}


def find_dev():
    for pid in (0x1293, PID):
        d = usb.core.find(idVendor=VID, idProduct=pid)
        if d is not None:
            return d
    raise SystemExit("No 05ac:1293 or 05ac:1337 device found")


def btn_press(d, name, hold=0.12):
    usage = BTN_MAP[name]
    d.ctrl_transfer(0x40, VREQ_BTN, usage, 1, None, timeout=1000)
    time.sleep(hold)
    d.ctrl_transfer(0x40, VREQ_BTN, usage, 0, None, timeout=1000)
    print(f"Pressed {name} (0x{usage:02x})")


def touch_pt(d, x, y, down):
    wval = (int(x) & 0x7FFF) | ((1 if down else 0) << 15)
    d.ctrl_transfer(0x40, VREQ_TCH, wval, int(y) & 0xFFFF, None, timeout=1000)


def swipe(d, x0, y0, x1, y1, steps=20, dt=0.02):
    for i in range(steps):
        t = i / float(max(steps - 1, 1))
        x = int(round(x0 + (x1 - x0) * t))
        y = int(round(y0 + (y1 - y0) * t))
        touch_pt(d, x, y, 1)
        time.sleep(dt)
    touch_pt(d, x1, y1, 0)
    print(f"Swiped ({x0},{y0}) -> ({x1},{y1}) in {steps} steps")


def tap(d, x, y, hold=0.06):
    touch_pt(d, x, y, 1)
    time.sleep(hold)
    touch_pt(d, x, y, 0)
    print(f"Tapped ({x},{y})")


def dump_log(d, since=0):
    srv.dump_kernel_log(d, max_bytes=131072, start_off=since)


def main():
    if len(sys.argv) < 2:
        print("Usage: n31_remote.py [btn <home|power|play|volup|voldown> | unlock | tap X Y | swipe X0 Y0 X1 Y1 | fb <out.png> | log [since] | reboot]")
        return 1
    cmd = sys.argv[1]
    d = find_dev()
    if cmd == "btn":
        btn_press(d, sys.argv[2])
    elif cmd == "screenshot":
        d.ctrl_transfer(0x40, VREQ_BTN, BTN_MAP["home"], 1, None, timeout=1000)
        time.sleep(0.08)
        d.ctrl_transfer(0x40, VREQ_BTN, BTN_MAP["power"], 1, None, timeout=1000)
        time.sleep(0.10)
        d.ctrl_transfer(0x40, VREQ_BTN, BTN_MAP["power"], 0, None, timeout=1000)
        time.sleep(0.06)
        d.ctrl_transfer(0x40, VREQ_BTN, BTN_MAP["home"], 0, None, timeout=1000)
        print("Sent Home+Power screenshot chord")
    elif cmd == "unlock":
        swipe(d, 30, 396, 220, 396, steps=24, dt=0.025)
    elif cmd == "tap":
        tap(d, int(sys.argv[2]), int(sys.argv[3]))
    elif cmd == "swipe":
        swipe(d, int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]))
    elif cmd == "fb":
        srv.dump_framebuffer(d, Path(sys.argv[2]))
    elif cmd == "log":
        since = int(sys.argv[2]) if len(sys.argv) > 2 else 0
        dump_log(d, since)
    elif cmd == "ctl":
        line = (" ".join(sys.argv[2:]) + "\n").encode("utf-8")
        for i in range(0, len(line), 4):
            chunk = line[i:i + 4].ljust(4, b"\x00")
            wval = chunk[0] | (chunk[1] << 8)
            widx = chunk[2] | (chunk[3] << 8)
            d.ctrl_transfer(0x40, VREQ_CTL_BYTES, wval, widx, None, timeout=1000)
        print(f"Sent ctl: {line.decode('utf-8').strip()}")
    elif cmd == "reconnect":
        d.ctrl_transfer(0x40, VREQ_RECONNECT, 0, 0, None, timeout=1000)
        print("Sent 0xE2 USB soft-reconnect")
    elif cmd == "reboot":
        try:
            d.ctrl_transfer(0x40, VREQ_REBOOT, 0, 0, None, timeout=1000)
        except Exception:
            pass
        print("Sent 0xFE reboot")
    else:
        print("Unknown cmd:", cmd)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
