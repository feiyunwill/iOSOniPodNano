#!/usr/bin/env python3
"""Host-side USB 2.0 High-Speed block server for N31 (iPod nano 7G) iOS 7.1.2.

Serves an Apple_HFS rootfs image to XNU's N31UsbBlock driver (VID 0x05AC,
PID 0x1337) using an in-memory volatile copy-on-write (COW) overlay:
  - Source HFS image is opened strictly read-only.
  - ZERO writes ever touch the iPod nano's internal NAND flash.
  - Supports EP0 diagnostics (--telemetry, --log, --reboot) and dynamic
    endpoint discovery from the device's USB configuration descriptor.
"""
from __future__ import annotations
import argparse
from pathlib import Path
import struct
import sys
import time

REQ_MAGIC  = 0x4231334E  # "N31B"
RESP_MAGIC = 0x5231334E  # "N31R"

OP_INFO  = 1
OP_READ  = 2
OP_WRITE = 3

VREQ_ATTACH    = 0xB0
VREQ_FB_CHUNK  = 0xED
VREQ_TELEMETRY = 0xEE
VREQ_LOG_CHUNK = 0xEF
VREQ_DISARM_WDT = 0xFD
VREQ_REBOOT    = 0xFE

VID = 0x05AC
PID = 0x1337

SECTOR_SIZE = 512
REQ_FMT  = "<IIQII"  # 24 bytes: magic, op, lba, count, seq
RESP_FMT = "<IIQII"  # 24 bytes: magic, status, value, seq, pad


class VolatileCowImage:
    """Read-only base image with an in-memory volatile 512B sector COW overlay."""

    def __init__(self, path: Path):
        self.path = path
        self.fh = open(path, "rb")
        self.fh.seek(0, 2)
        self.size = self.fh.tell()
        self.sectors = self.size // SECTOR_SIZE
        self.cow: dict[int, bytes] = {}
        self.reads = 0
        self.writes = 0
        self.bytes_read = 0
        self.bytes_written = 0

    def close(self):
        self.fh.close()

    def read_sectors(self, lba: int, count: int) -> bytes:
        if lba + count > self.sectors:
            raise ValueError(f"Read out of bounds: lba={lba} count={count} max={self.sectors}")
        self.fh.seek(lba * SECTOR_SIZE)
        raw = bytearray(self.fh.read(count * SECTOR_SIZE))
        if len(raw) < count * SECTOR_SIZE:
            raw.extend(b"\x00" * (count * SECTOR_SIZE - len(raw)))
        if self.cow:
            for i in range(count):
                ov = self.cow.get(lba + i)
                if ov is not None:
                    off = i * SECTOR_SIZE
                    raw[off:off + SECTOR_SIZE] = ov
        self.reads += 1
        self.bytes_read += count * SECTOR_SIZE
        return bytes(raw)

    def write_sectors(self, lba: int, count: int, data: bytes) -> None:
        if lba + count > self.sectors or len(data) != count * SECTOR_SIZE:
            raise ValueError(f"Write invalid: lba={lba} count={count} len={len(data)}")
        for i in range(count):
            off = i * SECTOR_SIZE
            self.cow[lba + i] = data[off:off + SECTOR_SIZE]
        self.writes += 1
        self.bytes_written += count * SECTOR_SIZE


def handle_request(img: VolatileCowImage, req_bytes: bytes, read_payload_fn):
    """Process one 24-byte N31B request -> (resp_24b, optional_data_bytes)."""
    if len(req_bytes) != 24:
        raise ValueError(f"Short request header: {len(req_bytes)} bytes")
    magic, op, lba, count, seq = struct.unpack(REQ_FMT, req_bytes)
    if magic != REQ_MAGIC:
        raise ValueError(f"Bad request magic: 0x{magic:08x}")

    if op == OP_INFO:
        return struct.pack(RESP_FMT, RESP_MAGIC, 0, img.sectors, seq, 0), b""
    elif op == OP_READ:
        try:
            data = img.read_sectors(lba, count)
            return struct.pack(RESP_FMT, RESP_MAGIC, 0, len(data), seq, 0), data
        except Exception as e:
            print(f"[N31-USB] READ error lba={lba} cnt={count}: {e}", file=sys.stderr)
            return struct.pack(RESP_FMT, RESP_MAGIC, 5, 0, seq, 0), b""
    elif op == OP_WRITE:
        need = count * SECTOR_SIZE
        payload = read_payload_fn(need)
        try:
            img.write_sectors(lba, count, payload)
            return struct.pack(RESP_FMT, RESP_MAGIC, 0, need, seq, 0), b""
        except Exception as e:
            print(f"[N31-USB] WRITE error lba={lba} cnt={count}: {e}", file=sys.stderr)
            return struct.pack(RESP_FMT, RESP_MAGIC, 5, 0, seq, 0), b""
    else:
        return struct.pack(RESP_FMT, RESP_MAGIC, 22, 0, seq, 0), b""


def run_selftest():
    import tempfile
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(b"A" * 512 + b"B" * 512 + b"C" * 512 + b"D" * 512)
        p = Path(tf.name)
    try:
        img = VolatileCowImage(p)
        r, d = handle_request(img, struct.pack(REQ_FMT, REQ_MAGIC, OP_INFO, 0, 0, 1), lambda n: b"")
        m, st, val, seq, _ = struct.unpack(RESP_FMT, r)
        assert (m, st, val, seq, d) == (RESP_MAGIC, 0, 4, 1, b""), (m, st, val, seq)
        r, d = handle_request(img, struct.pack(REQ_FMT, REQ_MAGIC, OP_READ, 1, 2, 2), lambda n: b"")
        assert d == b"B" * 512 + b"C" * 512
        r, _ = handle_request(img, struct.pack(REQ_FMT, REQ_MAGIC, OP_WRITE, 1, 1, 3), lambda n: b"Z" * 512)
        assert struct.unpack(RESP_FMT, r)[1] == 0
        r, d = handle_request(img, struct.pack(REQ_FMT, REQ_MAGIC, OP_READ, 1, 2, 4), lambda n: b"")
        assert d == b"Z" * 512 + b"C" * 512
        assert p.read_bytes()[512:1024] == b"B" * 512
        img.close()
        print("n31_usb_blk_server selftest PASSED (wire protocol + volatile COW verified)")
    finally:
        p.unlink(missing_ok=True)


def discover_endpoints(dev):
    cfg = dev.get_active_configuration()
    intf = cfg[(0, 0)]
    ep_in = None
    ep_out = None
    mps = 512
    for ep in intf:
        if ep.bEndpointAddress & 0x80:
            ep_in = ep.bEndpointAddress
            mps = max(mps, ep.wMaxPacketSize)
        else:
            ep_out = ep.bEndpointAddress
    if ep_in is None or ep_out is None:
        raise RuntimeError(f"Could not find bulk endpoints (in={ep_in}, out={ep_out})")
    return ep_in, ep_out, mps


def read_telemetry(dev):
    raw = bytes(dev.ctrl_transfer(0xC0, VREQ_TELEMETRY, 0, 0, 64, timeout=2000))
    if len(raw) == 64:
        t = struct.unpack("<16I", raw)
        print(
            f"[N31-USB] TELEMETRY: id=0x{t[0]:08x} cfg1=0x{t[1]:08x} vic_raw=0x{t[2]:08x} "
            f"vic_en=0x{t[3]:08x} tb_con=0x{t[4]:08x} dsi_pushes={t[5]}\n"
            f"          epIn=0x{0x80|t[6]:02x} epOut=0x{t[7]:02x} diepctl=0x{t[8]:08x} doepctl=0x{t[9]:08x}\n"
            f"          cpsr=0x{t[10]:08x} usec_lo=0x{t[11]:08x} ticks={t[12]} log_wpos={t[13]} ded/cfg=0x{t[14]:08x} txfsts={t[15]}",
            flush=True,
        )
        return t
    return None


def dump_framebuffer(dev, out_png: Path, fast565: bool = True):
    import zlib
    w, h = 240, 432
    raw_rows = bytearray()
    nonzero = 0
    if fast565:
        total = w * h * 2
        buf = bytearray(total)
        off = 0
        while off < total:
            want = min(4096, total - off)
            chunk = bytes(dev.ctrl_transfer(0xC0, VREQ_FB_CHUNK, off // 64, 1, want, timeout=2000))
            if not chunk:
                raise IOError(f"Short FB565 chunk at {off}: 0B")
            buf[off:off + len(chunk)] = chunk
            off += len(chunk)
        for y in range(h):
            raw_rows.append(0)
            row_off = y * w * 2
            for x in range(w):
                p = row_off + x * 2
                v = buf[p] | (buf[p + 1] << 8)
                r = (v >> 11) & 0x1F; r = (r << 3) | (r >> 2)
                g = (v >> 5) & 0x3F;  g = (g << 2) | (g >> 4)
                b = v & 0x1F;         b = (b << 3) | (b >> 2)
                if r or g or b:
                    nonzero += 1
                raw_rows.extend((r, g, b))
    else:
        total = w * h * 4
        buf = bytearray(total)
        off = 0
        while off < total:
            want = min(4096, total - off)
            chunk = bytes(dev.ctrl_transfer(0xC0, VREQ_FB_CHUNK, off // 64, 0, want, timeout=2000))
            if not chunk:
                raise IOError(f"Short FB chunk at {off}: 0B")
            buf[off:off + len(chunk)] = chunk
            off += len(chunk)
        for y in range(h):
            raw_rows.append(0)
            row_off = y * w * 4
            for x in range(w):
                p = row_off + x * 4
                b, g, r = buf[p], buf[p + 1], buf[p + 2]
                if r or g or b:
                    nonzero += 1
                raw_rows.extend((r, g, b))

    def png_chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + png_chunk(b"IHDR", ihdr)
        + png_chunk(b"IDAT", zlib.compress(bytes(raw_rows), 6))
        + png_chunk(b"IEND", b"")
    )
    out_png.parent.mkdir(parents=True, exist_ok=True)
    out_png.write_bytes(png)
    print(f"[N31-USB] Saved live physical FB ({w}x{h}, {nonzero}/{w*h} lit px) -> {out_png}", flush=True)


def dump_kernel_log(dev, max_bytes=65536, start_off=0) -> int:
    off = (start_off // 64) * 64
    skip = start_off - off
    limit = start_off + max_bytes
    out = bytearray()
    while off < limit:
        want = min(4096, ((limit - off + 63) // 64) * 64)
        try:
            chunk = bytes(dev.ctrl_transfer(0xC0, VREQ_LOG_CHUNK, off // 64, 0, want, timeout=1500))
        except Exception:
            break
        if not chunk:
            break
        if skip:
            out.extend(chunk[skip:])
            skip = 0
        else:
            out.extend(chunk)
        # Advance by actual bytes received (works with both 4096B and legacy 64B kernels!)
        if len(chunk) < 64:
            break
        off += len(chunk)
        if (off & 63) != 0:
            break
    if out:
        print("--- N31 LIVE KERNEL LOG (via USB EP0) ---")
        print(out.decode("utf-8", "replace").rstrip())
        print("-----------------------------------------", flush=True)
    return start_off + len(out)


def read_exact(dev, ep, nbytes, mps=512, timeout=10000) -> bytes:
    buf = bytearray()
    while len(buf) < nbytes:
        want = min(4096, nbytes - len(buf))
        # Always request a multiple of wMaxPacketSize to avoid babble/short-buf errors
        ask = ((want + mps - 1) // mps) * mps
        chunk = bytes(dev.read(ep, ask, timeout=timeout))
        if not chunk:
            raise IOError("Short USB bulk read")
        buf.extend(chunk)
    return bytes(buf[:nbytes])


def write_exact(dev, ep, data: bytes, timeout=10000) -> None:
    off = 0
    while off < len(data):
        n = dev.write(ep, data[off:off + 4108], timeout=timeout)
        if n <= 0:
            raise IOError("Short USB bulk write")
        off += n


def find_dev(wait_timeout: float):
    import usb.core
    deadline = time.monotonic() + wait_timeout if wait_timeout > 0 else None
    while True:
        dev = usb.core.find(idVendor=VID, idProduct=PID)
        if dev is not None:
            return dev
        if deadline is not None and time.monotonic() >= deadline:
            raise RuntimeError(f"Timed out waiting for {VID:04x}:{PID:04x}")
        time.sleep(0.2)


def serve(image_path: Path, wait_timeout: float, auto_fb: Path | None = None):
    import signal
    import usb.core
    import usb.util

    img = VolatileCowImage(image_path)
    print(f"[N31-USB] Serving {image_path} ({img.sectors} sectors / {img.size // (1024 * 1024)} MiB, volatile COW)")
    print(f"[N31-USB] Waiting for N31 XNU block device {VID:04x}:{PID:04x}...", flush=True)

    # Retry initial connect/attach briefly in case macOS XHCI is still finishing enumeration
    dev = None
    ep_in = ep_out = mps = None
    for attempt in range(1, 7):
        dev = find_dev(wait_timeout)
        time.sleep(0.35)
        try:
            try:
                dev.set_configuration()
            except usb.core.USBError:
                pass
            usb.util.claim_interface(dev, 0)
            ep_in, ep_out, mps = discover_endpoints(dev)
            print(f"[N31-USB] Connected to {VID:04x}:{PID:04x}! epIn=0x{ep_in:02x} epOut=0x{ep_out:02x} mps={mps}", flush=True)
            try:
                read_telemetry(dev)
                log_cursor = dump_kernel_log(dev)
            except Exception as e:
                log_cursor = 0
                print(f"[N31-USB] Pre-attach telemetry note: {e}", flush=True)
            sec_lo = img.sectors & 0xFFFF
            sec_hi = (img.sectors >> 16) & 0xFFFF
            dev.ctrl_transfer(0x40, VREQ_ATTACH, sec_lo, sec_hi, None, timeout=3000)
            print(f"[N31-USB] Sent VREQ_ATTACH (sectors={img.sectors}); serving bulk block I/O...", flush=True)
            break
        except Exception as e:
            print(f"[N31-USB] Attach attempt {attempt}/6 transient error: {e}; retrying...", flush=True)
            try:
                usb.util.release_interface(dev, 0)
            except Exception:
                pass
            if attempt == 6:
                raise
            time.sleep(0.5)

    want_snap = False
    def _on_usr1(_sig, _frm):
        nonlocal want_snap
        want_snap = True
    signal.signal(signal.SIGUSR1, _on_usr1)

    t0 = time.monotonic()
    last_stat = t0
    last_io = t0
    last_auto = 0.0
    last_stall_log = 0.0
    first_io = False
    wdt_disarmed = False
    cur_req = None
    try:
        while True:
            try:
                raw = bytes(dev.read(ep_in, mps, timeout=500))
            except usb.core.USBTimeoutError:
                now = time.monotonic()
                if img.reads >= 1 and (now - last_io) >= 4.0 and (now - last_stall_log) >= 6.0:
                    last_stall_log = now
                    try:
                        t = read_telemetry(dev)
                        if t is None or t[13] > log_cursor:
                            log_cursor = dump_kernel_log(dev, max_bytes=65536, start_off=log_cursor)
                    except Exception as e:
                        print(f"[N31-USB] Idle diag note: {e}", flush=True)
                if want_snap:
                    want_snap = False
                    last_auto = now
                    try:
                        read_telemetry(dev)
                        log_cursor = dump_kernel_log(dev, max_bytes=65536, start_off=log_cursor)
                        if auto_fb is not None:
                            dump_framebuffer(dev, auto_fb)
                    except Exception as e:
                        print(f"[N31-USB] Snap note: {e}", flush=True)
                continue
            if not raw:
                continue
            last_io = time.monotonic()
            m, op, lba, cnt, seq = struct.unpack(REQ_FMT, raw[:24])
            cur_req = (seq, op, lba, cnt)
            if img.reads + img.writes < 30 or op == OP_WRITE:
                print(f"[N31-USB] req #{seq}: op={op} lba={lba} cnt={cnt} ({len(raw)}B)", flush=True)
            resp, data = handle_request(img, raw[:24], lambda n: read_exact(dev, ep_in, n, mps))
            write_exact(dev, ep_out, (resp + data) if data else resp)
            if not first_io:
                first_io = True
                print(f"[N31-USB t={time.monotonic() - t0:5.2f}s] FIRST BLOCK I/O SERVED!", flush=True)

            now = time.monotonic()
            if now - last_stat >= 1.5:
                print(
                    f"[N31-USB t={now - t0:5.1f}s] reads={img.reads} ({img.bytes_read / 1048576:.2f} MiB) "
                    f"writes={img.writes} ({img.bytes_written / 1024:.0f} KiB) cow_secs={len(img.cow)}",
                    flush=True,
                )
                last_stat = now
    except KeyboardInterrupt:
        print("\n[N31-USB] Stopped by user.")
    except Exception as e:
        print(f"\n[N31-USB] ERROR during req={cur_req}: {e}", flush=True)
        for retry in range(15):
            try:
                read_telemetry(dev)
                dump_kernel_log(dev, max_bytes=65536)
                break
            except Exception as e2:
                if retry == 14:
                    print(f"[N31-USB] Post-error telemetry failed: {e2}", flush=True)
                time.sleep(1.0)
        raise
    finally:
        usb.util.release_interface(dev, 0)
        img.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "image",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parent.parent.parent / "build/ios7.img",
        help="Path to HFS+ rootfs image (opened strictly read-only with volatile COW)",
    )
    ap.add_argument("--timeout", type=float, default=0.0, help="Wait timeout in seconds (0 = wait forever)")
    ap.add_argument("--selftest", action="store_true", help="Run offline protocol & volatile COW self-test")
    ap.add_argument("--telemetry", action="store_true", help="Read EP0 telemetry from live 05ac:1337")
    ap.add_argument("--log", action="store_true", help="Read live NLOG kernel console over USB EP0")
    ap.add_argument("--fb", type=Path, default=None, help="Dump live 240x432 physical framebuffer to PNG over USB EP0")
    ap.add_argument("--auto-fb", type=Path, default=None, help="Auto-dump live physical FB PNG during serve() idle pauses")
    ap.add_argument("--reboot", action="store_true", help="Trigger clean S5L8740 WDT reset back to RetailOS")
    args = ap.parse_args()

    if args.selftest:
        run_selftest()
        return
    if args.telemetry or args.log or args.fb or args.reboot:
        dev = find_dev(5.0)
        if args.telemetry:
            read_telemetry(dev)
        if args.log:
            dump_kernel_log(dev, max_bytes=32768)
        if args.fb:
            dump_framebuffer(dev, args.fb)
        if args.reboot:
            try:
                dev.ctrl_transfer(0x40, VREQ_REBOOT, 0, 0, None, timeout=1000)
            except Exception:
                pass
            print("Reboot command sent (returning to RetailOS).")
        return
    serve(args.image, args.timeout, auto_fb=args.auto_fb)


if __name__ == "__main__":
    main()
