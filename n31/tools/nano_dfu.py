#!/usr/bin/env python3
"""USB DFU client for N31 U-Boot (VID 0x05ac, PID 0xff00)."""
from __future__ import annotations
import argparse
from pathlib import Path
import struct
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import usb_host  # noqa: E402  (vendored pyusb + bundled libusb)
import usb.core  # noqa: E402
import usb.util  # noqa: E402

VID = 0x05ac
PID = 0xff00

DFU_DETACH    = 0
DFU_DNLOAD    = 1
DFU_UPLOAD    = 2
DFU_GETSTATUS = 3
DFU_CLRSTATUS = 4
DFU_GETSTATE  = 5
DFU_ABORT     = 6

XFER_SIZE = 4096


def find_device(timeout=15.0):
    deadline = time.monotonic() + timeout
    while True:
        dev = usb.core.find(idVendor=VID, idProduct=PID, backend=usb_host.backend())
        if dev is not None:
            return dev
        if time.monotonic() >= deadline:
            raise RuntimeError(f'U-Boot DFU device {VID:04x}:{PID:04x} not found within {timeout}s')
        time.sleep(0.2)


def list_alts(dev):
    cfg = dev.get_active_configuration()
    alts = []
    for intf in cfg:
        name = ''
        if intf.iInterface:
            try:
                name = usb.util.get_string(dev, intf.iInterface)
            except Exception:
                name = f'str#{intf.iInterface}'
        alts.append((intf.bInterfaceNumber, intf.bAlternateSetting, name))
    return alts


def get_status(dev, intf=0):
    raw = dev.ctrl_transfer(0xA1, DFU_GETSTATUS, 0, intf, 6, timeout=5000)
    status = raw[0]
    poll_ms = raw[1] | (raw[2] << 8) | (raw[3] << 16)
    state = raw[4]
    return status, poll_ms, state


def ensure_idle(dev, intf=0):
    status, _, state = get_status(dev, intf)
    if state == 10:  # dfuERROR
        dev.ctrl_transfer(0x21, DFU_CLRSTATUS, 0, intf, None, timeout=5000)
        status, _, state = get_status(dev, intf)
    if state != 2:   # dfuIDLE
        dev.ctrl_transfer(0x21, DFU_ABORT, 0, intf, None, timeout=5000)
        status, _, state = get_status(dev, intf)
    return status, state


def dfu_download(dev, alt, data, intf=0):
    dev.set_interface_altsetting(interface=intf, alternate_setting=alt)
    ensure_idle(dev, intf)
    blk = 0
    for off in range(0, len(data), XFER_SIZE):
        chunk = data[off:off + XFER_SIZE]
        dev.ctrl_transfer(0x21, DFU_DNLOAD, blk & 0xffff, intf, chunk, timeout=10000)
        while True:
            status, poll_ms, state = get_status(dev, intf)
            if status != 0:
                raise RuntimeError(f'DFU download error at blk {blk}: status={status} state={state}')
            if state == 5:  # dfuDNLOAD_IDLE
                break
            time.sleep(max(poll_ms, 1) / 1000.0)
        blk += 1
    # Final ZLP to finish transfer
    dev.ctrl_transfer(0x21, DFU_DNLOAD, blk & 0xffff, intf, b'', timeout=10000)
    while True:
        status, poll_ms, state = get_status(dev, intf)
        if status != 0:
            raise RuntimeError(f'DFU manifest error: status={status} state={state}')
        if state in (2, 8):  # dfuIDLE or dfuMANIFEST_WAIT_RST
            break
        time.sleep(max(poll_ms, 1) / 1000.0)


def dfu_upload(dev, alt, max_bytes=None, intf=0):
    dev.set_interface_altsetting(interface=intf, alternate_setting=alt)
    ensure_idle(dev, intf)
    out = bytearray()
    blk = 0
    while True:
        if max_bytes is not None and len(out) >= max_bytes:
            dev.ctrl_transfer(0x21, DFU_ABORT, 0, intf, None, timeout=5000)
            break
        ask = XFER_SIZE if max_bytes is None else min(XFER_SIZE, max_bytes - len(out))
        chunk = bytes(dev.ctrl_transfer(0xA1, DFU_UPLOAD, blk & 0xffff, intf, ask, timeout=10000))
        out.extend(chunk)
        if len(chunk) < ask:
            break
        blk += 1
    return bytes(out)


def dfu_detach(dev, intf=0):
    ensure_idle(dev, intf)
    try:
        dev.ctrl_transfer(0x21, DFU_DETACH, 0, intf, None, timeout=2000)
    except usb.core.USBError:
        pass


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('info')
    dl = sub.add_parser('download')
    dl.add_argument('--alt', type=int, default=0)
    dl.add_argument('--detach', action='store_true')
    dl.add_argument('file', type=Path)
    ul = sub.add_parser('upload')
    ul.add_argument('--alt', type=int, default=1)
    ul.add_argument('--max', type=int, default=None)
    ul.add_argument('file', type=Path)
    sub.add_parser('detach')
    sub.add_parser('log')
    args = p.parse_args()

    dev = find_device()
    try:
        dev.set_configuration()
    except usb.core.USBError:
        pass

    if args.cmd == 'info':
        print(f'Found U-Boot DFU: {VID:04x}:{PID:04x} product={usb.util.get_string(dev, dev.iProduct)!r}')
        for intf, alt, name in list_alts(dev):
            print(f'  intf={intf} alt={alt} name={name!r}')
        print(f'  status={get_status(dev)}')
    elif args.cmd == 'download':
        data = args.file.read_bytes()
        t0 = time.monotonic()
        dfu_download(dev, args.alt, data)
        dt = time.monotonic() - t0
        print(f'Downloaded {len(data)} bytes to alt {args.alt} in {dt:.2f}s ({len(data)/max(dt,1e-4)/1024:.1f} KiB/s)')
        if args.detach:
            dfu_detach(dev)
            print('Detached (U-Boot executing payload).')
    elif args.cmd == 'upload':
        t0 = time.monotonic()
        data = dfu_upload(dev, args.alt, args.max)
        dt = time.monotonic() - t0
        args.file.write_bytes(data)
        print(f'Uploaded {len(data)} bytes from alt {args.alt} in {dt:.2f}s -> {args.file}')
    elif args.cmd == 'detach':
        dfu_detach(dev)
        print('Detached.')
    elif args.cmd == 'log':
        data = dfu_upload(dev, 1, 65536)
        magic, wpos = struct.unpack_from('<II', data, 0)
        if magic == 0x474f4c4e and wpos <= len(data) - 8:  # "NLOG"
            print(data[8:8 + wpos].decode('utf-8', 'replace'))
        else:
            print(f'Log buffer magic=0x{magic:08x} wpos={wpos}; raw head={data[:64]!r}')


if __name__ == '__main__':
    main()
