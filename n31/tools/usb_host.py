"""Host USB setup shared by the DFU tools.

Imports the vendored pyusb (n31/tools/_vendor) and binds it to a libusb that
works on this machine, so recovery needs nothing beyond python3:
  * macOS : the universal libusb shipped in n31/prebuilt/unbrick/macos/
            (falls back to a Homebrew/MacPorts libusb if that is missing)
  * Linux : the distro's libusb-1.0.so.0, else the prebuilt glibc copy
"""
from __future__ import annotations

import ctypes.util
import os
import platform
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
PREBUILT_DIR = TOOLS_DIR.parent / "prebuilt" / "unbrick"
VENDOR_DIR = TOOLS_DIR / "_vendor"

if str(VENDOR_DIR) not in sys.path:
    sys.path.insert(0, str(VENDOR_DIR))


def host_tag() -> str | None:
    """Prebuilt directory name for this host, or None if unsupported."""
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Darwin":
        return "macos"
    if system == "Linux":
        if machine in ("x86_64", "amd64"):
            return "linux-amd64"
        if machine in ("aarch64", "arm64"):
            return "linux-arm64"
    return None


def prebuilt(name: str) -> Path | None:
    """Path of a host-specific prebuilt binary, if shipped for this host."""
    tag = host_tag()
    if tag is None:
        return None
    p = PREBUILT_DIR / tag / name
    return p if p.is_file() else None


def _libusb_candidates() -> list[str]:
    bundled = prebuilt("libusb-1.0.dylib" if platform.system() == "Darwin" else "libusb-1.0.so.0")
    system_lib = ctypes.util.find_library("usb-1.0")
    extra = []
    if platform.system() == "Darwin":
        extra = [
            "/opt/homebrew/lib/libusb-1.0.dylib",
            "/usr/local/lib/libusb-1.0.dylib",
            "/opt/local/lib/libusb-1.0.dylib",
        ]
        order = [str(bundled) if bundled else None, system_lib, *extra]
    else:
        order = [system_lib, "libusb-1.0.so.0", str(bundled) if bundled else None]
    seen: list[str] = []
    for c in order:
        if c and c not in seen:
            seen.append(c)
    return seen


_backend = None


def backend():
    """Load (once) and return a pyusb libusb1 backend, or raise RuntimeError."""
    global _backend
    if _backend is not None:
        return _backend
    import usb.backend.libusb1 as libusb1

    tried = []
    for cand in _libusb_candidates():
        if os.sep in cand and not os.path.exists(cand):
            continue
        tried.append(cand)
        be = libusb1.get_backend(find_library=lambda _name, c=cand: c)
        if be is not None:
            _backend = be
            return be
        # get_backend caches failures in module globals; reset before retrying.
        libusb1._lib = None
        libusb1._lib_object = None
    hint = ("install it with your package manager, e.g. 'sudo apt install libusb-1.0-0', "
            "'sudo pacman -S libusb' or 'sudo dnf install libusb1'"
            if platform.system() == "Linux" else "re-clone the repository (n31/prebuilt is missing)")
    raise RuntimeError(f"Could not load libusb-1.0 (tried: {', '.join(tried) or 'nothing'}); {hint}.")


def setup() -> None:
    """Make plain usb.core.find() calls use our backend."""
    backend()
