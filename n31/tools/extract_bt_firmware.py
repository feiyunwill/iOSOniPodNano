#!/usr/bin/env python3
"""
Extract the Broadcom BCM2076B1 Bluetooth PatchRAM (.hcd) directly from a
connected iPod nano 7G's live RetailOS RAM (read-only via nano_scsi).

This lets users enable real-hardware Bluetooth (audio, HID, Personal Hotspot)
by extracting the firmware directly from their connected iPod's RetailOS image
at build time.
"""
from __future__ import annotations
import argparse
import sys
from pathlib import Path

N31 = Path(__file__).resolve().parent.parent
REPO = N31.parent
BUILD = REPO / "build"

# Broadcom BCM2076B1 PatchRAM starts with HCI_VSC_Write_RAM (0xFC4C) at 0x00226000
# and terminates with HCI_VSC_Launch_RAM (0xFC4E, len=4, 0xFFFFFFFF).
HCD_HEADER_SIG = b"\x4c\xfc\x8b\x00\x60\x22\x00"
HCI_OP_WRITE_RAM = 0xFC4C
HCI_OP_LAUNCH_RAM = 0xFC4E


def parse_hcd_stream(buf: bytes, start: int) -> bytes | None:
    """Validate and slice a complete Broadcom HCD record stream starting at `start`."""
    pos = start
    recs = 0
    while pos + 3 <= len(buf):
        op = int.from_bytes(buf[pos : pos + 2], "little")
        plen = buf[pos + 2]
        nxt = pos + 3 + plen
        if nxt > len(buf):
            return None
        recs += 1
        pos = nxt
        if op == HCI_OP_LAUNCH_RAM:
            if 100 <= recs <= 500:
                return buf[start:pos]
            return None
        if op != HCI_OP_WRITE_RAM:
            return None
    return None


def extract_from_connected_ipod(out_path: Path, quiet: bool = False) -> bool:
    """Scan live RetailOS RAM on a connected iPod nano 7G and write bcm2076b1_patchram.hcd."""
    sys.path.insert(0, str(N31 / "chainloader"))
    sys.path.insert(0, str(N31 / "tools"))
    try:
        from host_chainload import FastNano
    except Exception as e:
        if not quiet:
            print(f"[bt-fw] FastNano unavailable ({e}); skipping automatic BT firmware dump.")
        return False

    try:
        n = FastNano()
    except Exception:
        if not quiet:
            print("[bt-fw] No iPod nano 7G in RetailOS detected; skipping automatic BT firmware dump.")
        return False

    # Scan RetailOS 1.1.2 known resident region first (~0.2s), then full RetailOS image/data range.
    import subprocess
    ranges = [
        (0x08900000, 0x08940000),
        (0x08000000, 0x08D00000),
    ]
    chunk_sz = 256 * 1024
    overlap = 64 * 1024

    if not quiet:
        print("[bt-fw] Scanning connected iPod RetailOS RAM for BCM2076B1 Bluetooth PatchRAM...")

    found = False
    try:
        for base, end in ranges:
            prev = b""
            addr = base
            while addr < end:
                read_sz = min(chunk_sz, end - addr)
                try:
                    cur = n.read(addr, read_sz)
                except Exception as e:
                    if not quiet:
                        print(f"[bt-fw] RAM read stopped at 0x{addr:08x}: {e}")
                    break
                window = prev + cur
                off = window.find(HCD_HEADER_SIG)
                while off >= 0:
                    blob = parse_hcd_stream(window, off)
                    if blob is not None:
                        out_path.parent.mkdir(parents=True, exist_ok=True)
                        out_path.write_bytes(blob)
                        src_addr = (addr - len(prev)) + off
                        if not quiet:
                            print(
                                f"[bt-fw] Extracted BCM2076B1 PatchRAM ({len(blob)} bytes) "
                                f"from RetailOS RAM @ 0x{src_addr:08x} -> {out_path}"
                            )
                        found = True
                        break
                    off = window.find(HCD_HEADER_SIG, off + 1)
                if found:
                    break
                prev = cur[-overlap:] if len(cur) >= overlap else cur
                addr += read_sz
            if found:
                break
    finally:
        # Remount the iPod volume cleanly so subsequent steps see /Volumes/iPod
        subprocess.run(
            ["diskutil", "mountDisk", n.disk],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )

    if found:
        return True
    if not quiet:
        print("[bt-fw] BCM2076B1 PatchRAM signature not found in live RetailOS RAM.")
    return False


def main():
    ap = argparse.ArgumentParser(description="Dump BCM2076B1 Bluetooth PatchRAM from live RetailOS RAM")
    ap.add_argument(
        "--out",
        type=Path,
        default=BUILD / "firmware/bcm2076b1_patchram.hcd",
        help="Destination path for extracted bcm2076b1_patchram.hcd",
    )
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    ok = extract_from_connected_ipod(args.out, quiet=args.quiet)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
