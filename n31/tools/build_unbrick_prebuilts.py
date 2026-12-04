#!/usr/bin/env python3
"""Rebuild the prebuilt binaries that './start unbrick' ships in n31/prebuilt/unbrick/.

Maintainer tool (macOS host). End users never run this: the outputs are
committed so recovery needs only python3 -- no Homebrew, Go or ARM GCC.

Requires: clang + lipo (Command Line Tools), go, zig, llvm (llvm-strip), arm-none-eabi-gcc, gmake.

Outputs (n31/prebuilt/unbrick/):
  macos/wInd3x                   universal (arm64 + x86_64), libusb linked statically
  macos/libusb-1.0.dylib         universal, loaded by the vendored pyusb
  linux-amd64/wInd3x             static (musl), runs on any distro
  linux-arm64/wInd3x             static (musl)
  linux-amd64/libusb-1.0.so.0    glibc fallback when the distro has no libusb
  linux-arm64/libusb-1.0.so.0
  u-boot.bin                     FreeMyiPod U-Boot, N31 DFU config
  n31_recovery_scan.bin          read-only NAND scan payload
  n31_recovery_erase.bin         erase template (targets patched in by the host)
  n7g-wtf-decrypted-cache.bin    resumable Nano 7G WTF decrypt cache (2012 + Mid-2015)
  SHA256SUMS
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
N31 = TOOLS.parent
REPO = N31.parent
OUT = N31 / "prebuilt" / "unbrick"
WORK = REPO / "build" / "unbrick-prebuilts"

LIBUSB_VER = "1.0.29"
LIBUSB_URL = f"https://github.com/libusb/libusb/releases/download/v{LIBUSB_VER}/libusb-{LIBUSB_VER}.tar.bz2"
LIBUSB_SHA256 = "5977fc950f8d1395ccea9bd48c06b3f808fd3c2c961b44b0c2e6e29fc3a70a85"

WIND3X_REPO = "https://github.com/freemyipod/wInd3x.git"
WIND3X_PIN = "3c0f2a6f36424cfa9d6ba5826e9461c45bd551f9"
WIND3X_PATCH = OUT / "src" / "wInd3x-n31.patch"

MACOS_MIN = "11.0"
JOBS = str(os.cpu_count() or 4)


def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def libusb_source() -> Path:
    tarball = WORK / f"libusb-{LIBUSB_VER}.tar.bz2"
    if not tarball.is_file():
        WORK.mkdir(parents=True, exist_ok=True)
        print(f"[libusb] downloading {LIBUSB_URL}")
        urllib.request.urlretrieve(LIBUSB_URL, tarball)
    digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
    if digest != LIBUSB_SHA256:
        raise SystemExit(f"libusb tarball sha256 mismatch: {digest}")
    return tarball


def build_libusb(tag: str, cc: str, host: str | None, shared: bool, extra_cflags: str = "") -> Path:
    """Configure + build libusb into WORK/libusb-<tag>/prefix."""
    root = WORK / f"libusb-{tag}"
    prefix = root / "prefix"
    if (prefix / "lib" / "libusb-1.0.a").is_file() or (shared and any((prefix / "lib").glob("libusb-1.0.*"))):
        return prefix
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True)
    with tarfile.open(libusb_source()) as tf:
        tf.extractall(root)
    src = root / f"libusb-{LIBUSB_VER}"
    env = dict(os.environ, CC=cc, CFLAGS=f"-O2 {extra_cflags}".strip())
    if cc.startswith("zig "):
        env.update(AR="zig ar", RANLIB="zig ranlib")
    args = [f"--prefix={prefix}", "--disable-examples-build", "--disable-tests-build"]
    if host:
        args.append(f"--host={host}")
    if "linux" in tag:
        args.append("--disable-udev")
    args += ["--enable-shared", "--disable-static"] if shared else ["--enable-static", "--disable-shared"]
    run(["./configure", *args], cwd=src, env=env)
    run(["make", f"-j{JOBS}"], cwd=src, env=env)
    run(["make", "install"], cwd=src, env=env)
    return prefix


def wind3x_source() -> Path:
    src = WORK / "wInd3x"
    if not (src / "go.mod").is_file():
        if src.exists():
            shutil.rmtree(src)
        run(["git", "init", "-q", src])
        run(["git", "-C", src, "remote", "add", "origin", WIND3X_REPO])
        run(["git", "-C", src, "fetch", "--depth", "1", "origin", WIND3X_PIN])
    run(["git", "-C", src, "checkout", "-q", "-f", WIND3X_PIN])
    run(["git", "-C", src, "clean", "-qfdx"])
    run(["git", "-C", src, "apply", WIND3X_PATCH])
    return src


def go_build(src: Path, out: Path, goos: str, goarch: str, cc: str, libusb_prefix: Path,
             extra_ldflags: str = "", static: bool = False) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.update(
        CGO_ENABLED="1", GOOS=goos, GOARCH=goarch, CC=cc,
        PKG_CONFIG_PATH=str(libusb_prefix / "lib" / "pkgconfig"),
        PKG_CONFIG_LIBDIR=str(libusb_prefix / "lib" / "pkgconfig"),
        CGO_LDFLAGS=extra_ldflags,
        GOFLAGS="-trimpath",
    )
    ldflags = "-s -w"
    if static:
        ldflags += " -linkmode external -extldflags -static"
    run(["go", "build", "-ldflags", ldflags, "-o", out, "./cmd/wInd3x"], cwd=src, env=env)


def build_macos(src: Path) -> None:
    sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
    outs, dylibs = [], []
    for goarch, arch in (("arm64", "arm64"), ("amd64", "x86_64")):
        cc = f"clang -arch {arch} -mmacosx-version-min={MACOS_MIN} -isysroot {sdk}"
        host = f"{'aarch64' if arch == 'arm64' else 'x86_64'}-apple-darwin"
        static_prefix = build_libusb(f"macos-{arch}", cc, host, shared=False)
        shared_prefix = build_libusb(f"macos-{arch}-shared", cc, host, shared=True)
        dylibs.append(shared_prefix / "lib" / "libusb-1.0.0.dylib")
        o = WORK / f"wInd3x-darwin-{goarch}"
        go_build(src, o, "darwin", goarch, cc, static_prefix,
                 extra_ldflags="-framework IOKit -framework CoreFoundation -framework Security -lobjc")
        outs.append(o)
    dst = OUT / "macos"
    dst.mkdir(parents=True, exist_ok=True)
    run(["lipo", "-create", *outs, "-output", dst / "wInd3x"])
    run(["lipo", "-create", *dylibs, "-output", dst / "libusb-1.0.dylib"])
    run(["install_name_tool", "-id", "@rpath/libusb-1.0.dylib", dst / "libusb-1.0.dylib"])
    run(["codesign", "-f", "-s", "-", dst / "wInd3x", dst / "libusb-1.0.dylib"])


def build_linux(src: Path) -> None:
    if not shutil.which("zig"):
        raise SystemExit("zig is required for the Linux cross builds (brew install zig)")
    for goarch, zarch, tag in (("amd64", "x86_64", "linux-amd64"), ("arm64", "aarch64", "linux-arm64")):
        musl_cc = f"zig cc -target {zarch}-linux-musl"
        static_prefix = build_libusb(f"{tag}-musl", musl_cc, f"{zarch}-linux-musl", shared=False)
        go_build(src, OUT / tag / "wInd3x", "linux", goarch, musl_cc, static_prefix, static=True)
        strip = shutil.which("llvm-strip") or "/opt/homebrew/opt/llvm/bin/llvm-strip"
        if os.path.exists(strip):
            run([strip, "--strip-all", OUT / tag / "wInd3x"])
        gnu_cc = f"zig cc -target {zarch}-linux-gnu"
        # libtool mis-names zig's shared output, so build a PIC archive and
        # link the .so ourselves.
        pic_prefix = build_libusb(f"{tag}-gnu", gnu_cc, f"{zarch}-linux-gnu", shared=False,
                                  extra_cflags="-fPIC")
        run([*gnu_cc.split(), "-shared", "-s", "-Wl,-soname,libusb-1.0.so.0",
             "-Wl,--whole-archive", pic_prefix / "lib" / "libusb-1.0.a", "-Wl,--no-whole-archive",
             "-lpthread", "-o", OUT / tag / "libusb-1.0.so.0"])


def build_uboot() -> None:
    run([sys.executable, N31 / "uboot" / "build_uboot.py"])
    shutil.copyfile(REPO / "build" / "uboot" / "u-boot.bin", OUT / "u-boot.bin")


def build_payloads() -> None:
    rec = N31 / "recovery"
    for tag, erase in (("scan", 0), ("erase", 1)):
        elf = WORK / f"n31_recovery_{tag}.elf"
        run([
            "arm-none-eabi-gcc", "-mcpu=cortex-a5", "-marm", "-Os", "-ffreestanding", "-nostdlib",
            "-fno-builtin", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror",
            f"-DENABLE_ERASE={erase}", "-T", rec / "recovery.ld",
            "-Wl,--gc-sections", "-Wl,--no-warn-rwx-segments",
            rec / "start.S", rec / "n31_recovery.c", "-lgcc", "-o", elf,
        ])
        run(["arm-none-eabi-objcopy", "-O", "binary", elf, OUT / f"n31_recovery_{tag}.bin"])


def write_sums() -> None:
    lines = []
    for p in sorted(OUT.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS" and "src" not in p.relative_to(OUT).parts and p.suffix != ".md":
            lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(OUT).as_posix()}")
    (OUT / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


def main() -> None:
    which = set(sys.argv[1:]) or {"macos", "linux", "uboot", "payloads"}
    WORK.mkdir(parents=True, exist_ok=True)
    OUT.mkdir(parents=True, exist_ok=True)
    if which & {"macos", "linux"}:
        src = wind3x_source()
        if "macos" in which:
            build_macos(src)
        if "linux" in which:
            build_linux(src)
    if "uboot" in which:
        build_uboot()
    if "payloads" in which:
        build_payloads()
    write_sums()


if __name__ == "__main__":
    main()
