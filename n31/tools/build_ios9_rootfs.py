#!/usr/bin/env python3
"""
Reproducible iOS 9.3.5 (iPod5,1 13G36, ARMv7) RootFS Image Builder for iPod nano 7G (N31).

Hardware GPU-accelerated via PowerVR MBX Lite:
  - Patches iOS 9.3.5 OpenGLES "/GLEngine.bundle/GLEngine" -> "/MBXGLEngine.bundle/MBXGL"
  - Patches TCC.framework in dyld_shared_cache_armv7 to avoid tccd XPC deadlock
  - Prunes unused LaunchDaemons both on disk AND inside xpcd_cache.dylib in dyld_shared_cache_armv7
  - Patches mobileactivationd should_hactivate -> Activated + backboardd DMPerformMigrationIfNeeded & dim-swallow skips
  - Installs standalone MBXGLEngine_hw + libn31gles2.dylib + libn31ui.dylib + execve env wrappers
  - Configures iOS 9 FinishedSetup / PurpleBuddy bypass, 1x icons/Mars wallpaper, hardware blur, HFS+ owners

Usage:
    python3 n31/tools/build_ios9_rootfs.py \
        --decrypted-dmg /tmp/ios935_dec.dmg \
        --out /tmp/ios935_clean.img \
        [--size-mb 2400]
"""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import sys as _n31_sys
_n31_sys.path.insert(0, str(Path(__file__).resolve().parent))
import n31_media_sync
import sys as _sys
if str(Path(__file__).resolve().parent) not in _sys.path:
    _sys.path.insert(0, str(Path(__file__).resolve().parent))
from ipsw_fetch import default_ipsw_path, ensure_ipsw
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

N31 = Path(__file__).resolve().parent.parent
REPO = N31.parent
BUILD = REPO / "build"

IPSW_URL = "https://secure-appldnld.apple.com/iOS9.3.5/031-73183-20160825-6A2D8488-6711-11E6-9C7E-1B3834D2D062/iPod5,1_9.3.5_13G36_Restore.ipsw"
ROOTFS_DMG_NAME = "058-49388-036.dmg"
ROOTFS_VFDECRYPT_KEY = (
    "edf6e096858c2e8f311a5c113a998bfd89947e8b00df66ad5ea494ed80a124185ddcb8d0"
)

KEPT_LAUNCH_DAEMONS = {
    # Ultra-lean 64 MiB DRAM daemon set for iOS 9.3.5 (18 essential daemons;
    # omit mediaserverd, BTServer, BlueTool, and mobile.lockdown to free ~15-20 MiB
    # of anonymous dirty RAM so SpringBoard + backboardd stay responsive without paging).
    "com.apple.SpringBoard.plist",
    "com.apple.UIKit.pasteboardd.plist",
    "com.apple.assertiond.plist",
    "com.apple.backboardd.plist",
    "com.apple.cfprefsd.xpc.daemon.plist",
    "com.apple.configd.plist",
    "com.apple.containermanagerd.plist",
    "com.apple.distnoted.xpc.daemon.plist",
    "com.apple.lsd.plist",
    "com.apple.mobile.assertion_agent.plist",
    "com.apple.mobile.installd.plist",
    "com.apple.mobile.keybagd.plist",
    "com.apple.mobileactivationd.plist",
    "com.apple.mobilegestalt.xpc.plist",
    "com.apple.mtmergeprops.plist",
    "com.apple.notifyd.plist",
    "com.apple.powerd.plist",
    "com.apple.securityd.plist",
}

# Verified binary patches for iPod5,1 9.3.5 (13G36) dyld_shared_cache_armv7
DYLD_CACHE_PATCHES = [
    # Redirect OpenGLES.framework GLI loader from "/GLEngine.bundle/GLEngine" to "/MBXGLEngine.bundle/MBXGL"
    (0x0268C762, b"/GLEngine.bundle/GLEngine", b"/MBXGLEngine.bundle/MBXGL",
     "OpenGLES GLI loader -> /MBXGLEngine.bundle/MBXGL"),
    # Bypass tccd XPC deadlock in TCC.framework (return kTCCAccessPreflightGranted = 0 / unrestricted)
    (0x0231ECC0, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessPreflight -> movs r0, #0; bx lr (Granted)"),
    (0x0231EE10, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessRestricted -> movs r0, #0; bx lr (Unrestricted)"),
    (0x0231EF3C, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessCheckAuditToken -> movs r0, #0; bx lr (Granted)"),
    # Force AudioToolbox AudioCodecs to use SW AAC decoder/encoder (no HW DSP codec on N31)
    (0x100D886C, bytes.fromhex("411e0729"), bytes.fromhex("00207047"),
     "AudioCodecs AudioCodecHWCodecLookup::Lookup -> NULL"),
    # Avoid CoreBrightness Night Shift sleep loop in backboardd CARenderServerStart (no backlightd/ALS)
    (0x0D97F7F4, bytes.fromhex("80b56f46"), bytes.fromhex("00207047"),
     "CoreBrightness BrightnessSystemClient init -> return nil"),
    (0x0D97F964, bytes.fromhex("80b56f46"), bytes.fromhex("00207047"),
     "CoreBrightness BrightnessSystemClient setProperty:forKey: -> return NO"),
    (0x0D97F9B0, bytes.fromhex("80b56f46"), bytes.fromhex("00207047"),
     "CoreBrightness BrightnessSystemClient copyPropertyForKey: -> return nil"),
    (0x0D97F9F4, bytes.fromhex("80b56f46"), bytes.fromhex("00207047"),
     "CoreBrightness BrightnessSystemClient isAlsSupported -> return NO"),
    (0x0D97FA7C, bytes.fromhex("80b56f46"), bytes.fromhex("704700bf"),
     "CoreBrightness BrightnessSystemClient registerNotificationBlock: -> bx lr"),
    (0x0D97FAC0, bytes.fromhex("80b56f46"), bytes.fromhex("704700bf"),
     "CoreBrightness BrightnessSystemClient registerNotificationBlock:forProperties: -> bx lr"),
    # Disable camera HDR.videoprocessor in mediaserverd (N31 has no camera ISP -> prevents crash loop)
    (0x13B6C784, bytes.fromhex("b0b502af85b0"), bytes.fromhex("012040427047"),
     "HDR.videoprocessor FigSampleBufferProcessorCreateForHDR -> return -1"),
    # Bypass datamigrator XPC deadlock in DataMigration.framework (pruned on 64 MiB N31)
    (0x02C219C0, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "DMIsMigrationNeeded -> movs r0, #0; bx lr"),
    (0x02C21BF8, bytes.fromhex("00200121"), bytes.fromhex("00207047"),
     "DMPerformMigrationIfNeeded -> movs r0, #0; bx lr"),
    (0x02C21C00, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "_DMPerformMigration -> movs r0, #0; bx lr"),
    (0x02C2232C, bytes.fromhex("0021fff7"), bytes.fromhex("00207047"),
     "DMPerformMigration -> movs r0, #0; bx lr"),
]

# Verified backboardd patches for iPod5,1 9.3.5 (13G36) /usr/libexec/backboardd:
# 1. Skip DMPerformMigrationIfNeeded() at VA 0x00035986 (file offset 0x00031986)
# 2. Never set backlight-dim/off touch-swallow flag r5=1 at VA 0x2082a/0x2083c (file off 0x1c82a/0x1c83c)
BACKBOARDD_PATCHES = [
    (0x00031986, bytes.fromhex("1ef034e9"), bytes.fromhex("00bf00bf"),
     "backboardd skip DMPerformMigrationIfNeeded -> nop; nop"),
    (0x0001C82A, bytes.fromhex("0125"), bytes.fromhex("0025"),
     "backboardd never swallow touches on dimmed backlight -> movs r5, #0"),
    (0x0001C83C, bytes.fromhex("0125"), bytes.fromhex("0025"),
     "backboardd never swallow touches on off backlight -> movne r5, #0"),
]

# Verified mobileactivationd patches for iPod5,1 9.3.5 (13G36) /usr/libexec/mobileactivationd:
# 1. Force setShould_hactivate: argument at VA 0x19a1a (file off 0x15a1a): mov r2, r0 -> movs r2, #1
# 2. Force -[... should_hactivate] getter at VA 0x1a284 (file off 0x16284) -> movs r0, #1; bx lr
MOBILEACTIVATIOND_PATCHES = [
    (0x00015A1A, bytes.fromhex("0246"), bytes.fromhex("0122"),
     "mobileactivationd init setShould_hactivate:YES -> movs r2, #1"),
    (0x00016284, bytes.fromhex("42f64861"), bytes.fromhex("01207047"),
     "mobileactivationd should_hactivate -> movs r0, #1; bx lr (Activated)"),
]

# xpcd_cache.dylib __xpcd_cache section inside iPod5,1 9.3.5 dyld_shared_cache_armv7
XPCD_SECT_SIZE_OFF = 0x143690BC
XPCD_SECT_DATA_OFF = 0x14369F98
XPCD_SECT_MAX_SIZE = 0x00068066


def run(cmd, **kw):
    print("+", " ".join(str(x) for x in cmd))
    return subprocess.run([str(x) for x in cmd], check=True, **kw)


def patch_binary(path: Path, patches: list[tuple[int, bytes, bytes, str]]):
    data = bytearray(path.read_bytes())
    for off, orig, repl, desc in patches:
        cur = bytes(data[off:off + len(orig)])
        if cur == repl:
            print(f"  [patch] {path.name} @ 0x{off:x}: already patched ({desc})")
            continue
        if cur != orig:
            raise RuntimeError(
                f"{path.name} @ 0x{off:x} mismatch! expected {orig.hex()}, got {cur.hex()} ({desc})"
            )
        data[off:off + len(repl)] = repl
        print(f"  [patch] {path.name} @ 0x{off:x}: applied ({desc})")
    path.write_bytes(data)


def patch_xpcd_cache_in_dsc(dsc_path: Path, ld_dir: Path):
    """Prune and synchronize LaunchDaemons inside xpcd_cache.dylib in dyld_shared_cache_armv7."""
    with open(dsc_path, "r+b") as f:
        f.seek(XPCD_SECT_SIZE_OFF)
        cur_sz = struct.unpack("<I", f.read(4))[0]
        if cur_sz == 0 or cur_sz > XPCD_SECT_MAX_SIZE:
            raise RuntimeError(f"Unexpected xpcd_cache size 0x{cur_sz:x}")
        f.seek(XPCD_SECT_DATA_OFF)
        orig_blob = f.read(cur_sz)
        xp = plistlib.loads(orig_blob)
        orig_daemons = xp.get("LaunchDaemons", {})
        new_daemons = {}
        for pl in sorted(ld_dir.glob("*.plist")):
            key = f"/System/Library/LaunchDaemons/{pl.name}"
            new_daemons[key] = plistlib.loads(pl.read_bytes())
        xp["LaunchDaemons"] = new_daemons
        new_blob = plistlib.dumps(xp, fmt=plistlib.FMT_BINARY)
        if len(new_blob) > XPCD_SECT_MAX_SIZE:
            raise RuntimeError(f"New xpcd_cache ({len(new_blob)}) exceeds capacity ({XPCD_SECT_MAX_SIZE})")
        f.seek(XPCD_SECT_DATA_OFF)
        f.write(new_blob)
        if len(new_blob) < XPCD_SECT_MAX_SIZE:
            f.write(b"\x00" * (XPCD_SECT_MAX_SIZE - len(new_blob)))
        f.seek(XPCD_SECT_SIZE_OFF)
        f.write(struct.pack("<I", len(new_blob)))
        print(
            f"  [xpcd_cache] pruned {len(orig_daemons)} -> {len(new_daemons)} LaunchDaemons "
            f"(0x{cur_sz:x} -> 0x{len(new_blob):x} bytes in DSC)"
        )


def ensure_bluetool(ld_wrapper: Path) -> Path:
    BUILD.mkdir(parents=True, exist_ok=True)
    out = BUILD / "n31_bluetool_xpc"
    obj = BUILD / "n31_bluetool_xpc.o"
    src = N31 / "tools/n31_bluetool_xpc.c"
    lib_sys = N31 / "sdk/armv6/libSystem.B.dylib"
    if not lib_sys.exists():
        run(["sh", N31 / "sdk/build_stubs.sh"])
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["clang", "-target", "armv6-apple-ios4.0", "-O2", "-fno-stack-protector", "-Wall", "-c", src, "-o", obj])
        run([ld_wrapper, "-arch", "armv6", "-iphoneos_version_min", "4.0", "-e", "__start", obj, lib_sys, "-o", out])
    return out


def ensure_mbxglengine(ios421_dsc: Path | None) -> Path:
    out = BUILD / "MBXGLEngine"
    if out.exists():
        return out
    if ios421_dsc is None or not ios421_dsc.exists():
        sys.exit(f"Missing {out}. Pass --ios421-dsc <path-to-iOS-4.2.1-dyld_shared_cache_armv6>.")
    run([sys.executable, N31 / "tools/extract_mbxglengine.py", ios421_dsc, out])
    return out


def ensure_gles2_wrapper(ld_wrapper: Path) -> Path:
    out = BUILD / "libn31gles2.dylib"
    obj = BUILD / "n31_gles2_mbx.o"
    src = N31 / "tools/n31_gles2_mbx.c"
    sdk = N31 / "sdk/armv6"
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["clang", "-target", "armv6-apple-ios4.0", "-O2", "-fno-stack-protector", "-fno-builtin-printf", "-c", src, "-o", obj])
        run([
            ld_wrapper, "-arch", "armv6", "-dylib", "-iphoneos_version_min", "4.0",
            "-install_name", "/System/Library/Frameworks/OpenGLES.framework/MBXGLEngine.bundle/MBXGL",
            obj, sdk / "libSystem.B.dylib", "-o", out,
        ])
    return out


def ensure_ui_tweak(ld_wrapper: Path) -> Path:
    out = BUILD / "libn31ui.dylib"
    obj = BUILD / "n31_ui_tweak.o"
    src = N31 / "tools/n31_ui_tweak.c"
    sdk = N31 / "sdk/armv6"
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["clang", "-target", "armv6-apple-ios4.0", "-O2", "-fno-stack-protector", "-c", src, "-o", obj])
        run([
            ld_wrapper, "-arch", "armv6", "-dylib", "-iphoneos_version_min", "3.1",
            "-install_name", "/usr/lib/libn31ui.dylib",
            obj, sdk / "libSystem.B.dylib", sdk / "libobjc.A.dylib", "-o", out,
        ])
    return out


def ensure_exec_wrapper(ld_wrapper: Path, name: str, real_path: str, extra_env: list[str]) -> Path:
    out = BUILD / name
    src = BUILD / f"{name}.c"
    obj = BUILD / f"{name}.o"
    env_lines = "\n".join(f'    ne[n++] = "{e}";' for e in extra_env)
    code = f"""#include <stdint.h>
static int sys_execve(const char *path, char **argv, char **envp) {{
    register uint32_t r0 __asm__("r0") = (uint32_t)(uintptr_t)path;
    register uint32_t r1 __asm__("r1") = (uint32_t)(uintptr_t)argv;
    register uint32_t r2 __asm__("r2") = (uint32_t)(uintptr_t)envp;
    register uint32_t r12 __asm__("r12") = 59;
    __asm__ volatile("svc #0x80" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r12) : "memory", "cc");
    return (int)r0;
}}
static void sys_exit(int code) {{
    register uint32_t r0 __asm__("r0") = (uint32_t)code;
    register uint32_t r12 __asm__("r12") = 1;
    __asm__ volatile("svc #0x80" :: "r"(r0), "r"(r12) : "memory", "cc");
    for (;;) {{}}
}}
static char *ne[64];
__attribute__((used)) void c_start(uintptr_t *sp) {{
    int argc = (int)sp[0];
    char **argv = (char **)(sp + 1);
    char **envp = argv + argc + 1;
    int n = 0;
    while (envp[n] && n < 54) {{ ne[n] = envp[n]; n++; }}
{env_lines}
    ne[n] = 0;
    sys_execve("{real_path}", argv, ne);
    sys_exit(127);
}}
__asm__(".text\\n.align 2\\n.globl __start\\n__start:\\n mov r0, sp\\n bl _c_start\\n");
"""
    if not src.exists() or src.read_text() != code or not out.exists():
        src.write_text(code)
        run(["clang", "-target", "armv6-apple-ios4.0", "-O2", "-nostdlib", "-c", src, "-o", obj])
        run([
            "clang", "-target", "armv6-apple-ios4.0", "-nostdlib", "-e", "__start",
            f"-fuse-ld={ld_wrapper}", "-Wl,-ios_version_min,4.0", obj, "-o", out,
        ])
    return out


def apply_n31_patches(root: Path, bluetool_bin: Path, patchram_hcd: Path,
                      mbx_hw_bin: Path, gles2_wrap_bin: Path, ui_dylib: Path,
                      sb_wrap: Path, bb_wrap: Path,
                      keep_lockscreen: bool = False):
    print("[4/6] Applying N31 iOS 9.3.5 (13G36) GPU-accelerated rootfs patches...")

    # 1. /etc/fstab (mount /dev/disk0 rw, passno=0 to skip fsck_hfs)
    (root / "private/etc/fstab").write_text("/dev/disk0 / hfs rw,noatime 0 0\n")

    # 2. Prune unused LaunchDaemons (critical for 64 MiB DRAM!)
    ld_dir = root / "System/Library/LaunchDaemons"
    removed = 0
    for pl in list(ld_dir.glob("*.plist")):
        if pl.name not in KEPT_LAUNCH_DAEMONS:
            pl.unlink()
            removed += 1
    print(f"  [daemons] kept {len(list(ld_dir.glob('*.plist')))}, removed {removed} unused LaunchDaemons")

    # 3. Install PowerVR MBX Lite HW driver + GLI/GLES2-on-MBX wrapper in MBXGLEngine.bundle
    mbx_dir = root / "System/Library/Frameworks/OpenGLES.framework/MBXGLEngine.bundle"
    mbx_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(mbx_hw_bin, mbx_dir / "MBXGLEngine_hw")
    os.chmod(mbx_dir / "MBXGLEngine_hw", 0o755)
    for name in ("MBXGL", "MBXGLEngine"):
        shutil.copyfile(gles2_wrap_bin, mbx_dir / name)
        os.chmod(mbx_dir / name, 0o755)
    (mbx_dir / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleDevelopmentRegion": "English",
        "CFBundleExecutable": "MBXGL",
        "CFBundleIdentifier": "com.apple.MBXGLEngine",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "MBXGLEngine",
        "CFBundlePackageType": "BNDL",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1.0",
    }, fmt=plistlib.FMT_BINARY))
    print("  [gpu] installed MBXGLEngine.bundle (GLI -> GLES2-on-MBX Lite HW acceleration)")

    # 4. Install libn31ui.dylib + execve wrappers (keep SpringBoard.app/SpringBoard 100% original
    #    Apple-signed so installd MISValidateSignatureAndCopyInfo registers com.apple.springboard!)
    shutil.copyfile(ui_dylib, root / "usr/lib/libn31ui.dylib")
    os.chmod(root / "usr/lib/libn31ui.dylib", 0o755)
    shutil.copyfile(sb_wrap, root / "usr/libexec/n31_sb_wrap")
    os.chmod(root / "usr/libexec/n31_sb_wrap", 0o755)

    bb_bin = root / "usr/libexec/backboardd"
    bb_real = root / "usr/libexec/backboardd.real"
    if bb_bin.exists() and not bb_real.exists():
        bb_bin.rename(bb_real)
    if bb_real.exists():
        patch_binary(bb_real, BACKBOARDD_PATCHES)
    shutil.copyfile(bb_wrap, bb_bin)
    os.chmod(bb_bin, 0o755)

    # 4b. Provide 1x AppIconMask, 1x app icons & 1x Mars HERO wallpaper
    mi_fw = root / "System/Library/PrivateFrameworks/MobileIcons.framework"
    mask_2x = mi_fw / "AppIconMask@2x~iphone.png"
    if mask_2x.exists():
        for dst_name in ("AppIconMask.png", "AppIconMask~iphone.png", "AppIconMask~ipod.png"):
            dst_p = mi_fw / dst_name
            if not dst_p.exists():
                subprocess.run(["sips", "-z", "60", "60", str(mask_2x), "--out", str(dst_p)],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    apps_dir = root / "Applications"
    if apps_dir.exists():
        pruned_apps = 0
        for unused_app in (
            "DemoApp.app",
            "Diagnostics.app",
            "DiagnosticsService.app",
            "Feedback Assistant iOS.app",
            "FieldTest.app",
            "StoreDemoViewService.app",
            "iOS Diagnostics.app",
        ):
            ap_path = apps_dir / unused_app
            if ap_path.exists():
                shutil.rmtree(ap_path, ignore_errors=True)
                pruned_apps += 1
        if pruned_apps:
            print(f"  [apps] pruned {pruned_apps} unused factory diagnostic bundles")
    gen_icons = 0
    if apps_dir.exists():
        for app in sorted(apps_dir.glob("*.app")):
            plist_stems = set()
            ip = app / "Info.plist"
            if ip.exists():
                try:
                    ipl = plistlib.loads(ip.read_bytes())
                    for k in (
                        ipl.get("CFBundleIconFiles", []),
                        ipl.get("CFBundleIcons", {}).get("CFBundlePrimaryIcon", {}).get("CFBundleIconFiles", []),
                    ):
                        for item in k:
                            if isinstance(item, str):
                                plist_stems.add(item.replace("@2x", "").replace(".png", "").lower())
                except Exception:
                    pass
            for p2x in app.glob("*@2x*.png"):
                lname = p2x.name.lower()
                stem1x = lname.replace("@2x", "").replace(".png", "")
                if "icon" not in lname and not any(stem1x == s or stem1x.startswith(s) for s in plist_stems if s):
                    continue
                p1x = app / p2x.name.replace("@2x", "")
                if p1x.exists():
                    continue
                try:
                    info = subprocess.check_output(
                        ["sips", "-g", "pixelWidth", "-g", "pixelHeight", str(p2x)],
                        text=True, stderr=subprocess.DEVNULL,
                    )
                    w = h = 0
                    for line in info.splitlines():
                        if "pixelWidth:" in line:
                            w = int(line.split(":")[1].strip())
                        elif "pixelHeight:" in line:
                            h = int(line.split(":")[1].strip())
                    if w >= 16 and h >= 16:
                        subprocess.run(
                            ["sips", "-z", str(max(1, h // 2)), str(max(1, w // 2)), str(p2x), "--out", str(p1x)],
                            check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                        )
                        gen_icons += 1
                except Exception:
                    pass
    print(f"  [assets] generated {gen_icons} 1x app icon PNGs from @2x assets")

    wp_dir = root / "Library/Wallpaper/iPod"
    wp_src = wp_dir / "100.Mars_HERO@2x~ipod.png"
    if not wp_src.exists():
        cands = sorted(wp_dir.glob("*@2x~ipod.png"))
        wp_src = cands[0] if cands else wp_src
    if wp_src.exists():
        dst_wp = wp_dir / "100.Mars_HERO~ipod.png"
        subprocess.run(["sips", "-z", "432", "240", str(wp_src), "--out", str(dst_wp)],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        dw_plist = root / "Library/Wallpaper/DefaultWallpapers.plist"
        if dw_plist.exists():
            dw = plistlib.loads(dw_plist.read_bytes())
            leaf = {"default": {"path": "/Library/Wallpaper/iPod/100.Mars_HERO~ipod.png", "type": "static"}}
            ipod5 = {
                "default": leaf["default"],
                "black": {"sparrow": leaf, "black": leaf, "silver": leaf, "default": leaf["default"]},
                "white": {"silver": leaf, "pink": leaf, "red": leaf, "blue": leaf, "yellow": leaf, "default": leaf["default"]},
            }
            dw["iPod5,1"] = ipod5
            dw["iPod4,1"] = ipod5
            dw_plist.write_bytes(plistlib.dumps(dw, fmt=plistlib.FMT_BINARY))
            print("  [assets] installed 1x 240x432 Mars_HERO default wallpaper for iPod5,1")

    # 5. Configure backboardd & SpringBoard LaunchDaemons
    ogl_env = {
        "CA_ENABLE_OGL": "1",
        "CA_AUTO_ENABLE_OGL": "1",
        "CA_DISABLE_DIRTY_REGIONS": "1",
        "CA_ENABLE_MBX2D": "0",
        "CA_ENABLE_TILING": "0",
    }
    bb_ld = ld_dir / "com.apple.backboardd.plist"
    if bb_ld.exists():
        bb_pl = plistlib.loads(bb_ld.read_bytes())
        env = dict(bb_pl.get("EnvironmentVariables", {}))
        env.update(ogl_env)
        bb_pl["EnvironmentVariables"] = env
        bb_pl["ThrottleInterval"] = 5
        bb_ld.write_bytes(plistlib.dumps(bb_pl, fmt=plistlib.FMT_BINARY))

    sb_ld = ld_dir / "com.apple.SpringBoard.plist"
    if sb_ld.exists():
        sb_pl = plistlib.loads(sb_ld.read_bytes())
        env = dict(sb_pl.get("EnvironmentVariables", {}))
        env.update(ogl_env)
        env["DYLD_INSERT_LIBRARIES"] = "/usr/lib/libn31ui.dylib"
        sb_pl["EnvironmentVariables"] = env
        sb_pl["ProgramArguments"] = ["/usr/libexec/n31_sb_wrap"]
        sb_pl["RunAtLoad"] = True
        sb_pl["ThrottleInterval"] = 5
        sb_ld.write_bytes(plistlib.dumps(sb_pl, fmt=plistlib.FMT_BINARY))

    bts_ld = ld_dir / "com.apple.BTServer.plist"
    if bts_ld.exists():
        bts = plistlib.loads(bts_ld.read_bytes())
        bts["Disabled"] = False
        bts["RunAtLoad"] = False
        bts_ld.write_bytes(plistlib.dumps(bts, fmt=plistlib.FMT_BINARY))

    # 6. Default 3x3 Home Screen & 3-icon Dock icon state (offline-first iOS 6 spirit)
    default_istate = {
        "buttonBar": [
            "com.apple.Music",
            "com.apple.mobilesafari",
            "com.apple.videos",
        ],
        "iconLists": [
            [
                "com.apple.mobilecal",
                "com.apple.mobileslideshow",
                "com.apple.MobileAddressBook",
                "com.apple.mobilenotes",
                "com.apple.reminders",
                "com.apple.mobiletimer",
                "com.apple.calculator",
                "com.apple.VoiceMemos",
                "com.apple.Preferences",
            ],
            [
                "com.apple.MobileSMS",
                "com.apple.mobilemail",
                "com.apple.Maps",
                "com.apple.weather",
                "com.apple.Passbook",
                "com.apple.stocks",
                "com.apple.MobileStore",
                "com.apple.AppStore",
                "com.apple.gamecenter",
            ],
            [
                "com.apple.facetime",
                "com.apple.podcasts",
                "com.apple.iBooks",
                "com.apple.Health",
                "com.apple.news",
                {
                    "defaultDisplayName": "Extras",
                    "iconLists": [[
                        "com.apple.tips",
                        "com.apple.mobileme.fmf1",
                        "com.apple.mobileme.fmip1",
                    ]],
                },
            ],
        ],
    }
    raw_istate = plistlib.dumps(default_istate, fmt=plistlib.FMT_BINARY)
    sb_app = root / "System/Library/CoreServices/SpringBoard.app"
    for fn in ("DefaultIconState.plist", "DefaultIconState~iphone.plist", "DefaultIconState~ipod.plist",
               "DefaultIconState-568h~iphone.plist", "DefaultIconState-568h~ipod.plist"):
        if (sb_app / fn).exists():
            (sb_app / fn).write_bytes(raw_istate)

    # 7. SpringBoard user prefs + iOS 9 FinishedSetup (PurpleBuddy bypass) + HW blur enabled
    mob_prefs = root / "private/var/mobile/Library/Preferences"
    mob_prefs.mkdir(parents=True, exist_ok=True)
    sb_user = {
        "SBAutoLockTime": -1,
        "SBDidShowReorderText": True,
        "SBDontLockAfterCrash": True,
        "SBFakeCarrier": "iPod",
    }
    if not keep_lockscreen:
        sb_user["SBDontLockEver"] = True
    (mob_prefs / "com.apple.springboard.plist").write_bytes(plistlib.dumps(sb_user, fmt=plistlib.FMT_BINARY))

    acc_prefs = {
        "EnhancedBackgroundContrastEnabled": False,
        "ReduceMotionEnabled": True,
    }
    (mob_prefs / "com.apple.Accessibility.plist").write_bytes(plistlib.dumps(acc_prefs, fmt=plistlib.FMT_BINARY))

    pb_prefs = {
        "SetupDone": True,
        "SetupFinishedAllSteps": True,
        "RestoreChoice": True,
        "PBTCPresented": True,
        "PBDiagnosticsPresented": True,
        "WiFiPresented": True,
        "Language": "en",
        "Locale": "en_US",
        "AppleIDPB6Presented": True,
        "AssistantPresented": True,
        "PasscodePresented": True,
        "SetupState": "SetupUsingAssistant",
        "AppleIDForceUpgrade": False,
        "SetupVersion": 9,
    }
    pb_local = {
        "LocationServices4Presented": True,
        "CloudConfigPresented": True,
        "ShouldRunKeychainSyncMiniBuddy": False,
        "ShouldRunMesaMiniBuddy": False,
    }
    (mob_prefs / "com.apple.purplebuddy.plist").write_bytes(plistlib.dumps(pb_prefs, fmt=plistlib.FMT_BINARY))
    (mob_prefs / "com.apple.purplebuddy.notbackedup.plist").write_bytes(plistlib.dumps(pb_local, fmt=plistlib.FMT_BINARY))
    loc_off = plistlib.dumps({"LocationServicesEnabledIn8.0": 0, "LocationServicesEnabledIn9.0": 0}, fmt=plistlib.FMT_BINARY)
    (mob_prefs / "com.apple.locationd.plist").write_bytes(loc_off)
    (mob_prefs / "com.apple.locationd.notbackedup.plist").write_bytes(loc_off)
    (mob_prefs / "com.apple.mobile.user_preferences.plist").write_bytes(
        plistlib.dumps({"UserSetLanguage": True, "UserSetLocale": True}, fmt=plistlib.FMT_BINARY)
    )
    cp_dir = root / "private/var/mobile/Library/ConfigurationProfiles"
    cp_dir.mkdir(parents=True, exist_ok=True)
    (cp_dir / "CloudConfigurationDetails.plist").write_bytes(plistlib.dumps({
        "AllowPairing": True,
        "CloudConfigurationUIComplete": True,
        "IsSupervised": False,
        "PostSetupProfileWasInstalled": False,
    }, fmt=plistlib.FMT_BINARY))

    # 8. Patch dyld_shared_cache_armv7 (OpenGLES, TCC, and xpcd_cache LaunchDaemons!) + mobileactivationd
    dyld_cache = root / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7"
    if dyld_cache.exists():
        patch_binary(dyld_cache, DYLD_CACHE_PATCHES)
        patch_xpcd_cache_in_dsc(dyld_cache, ld_dir)

    mobact_bin = root / "usr/libexec/mobileactivationd"
    if mobact_bin.exists():
        patch_binary(mobact_bin, MOBILEACTIVATIOND_PATCHES)

    # 9. Lockdown pre-activated data_ark.plist + pre-generated PKCS#1 RSA-2048 keypair
    ld_root = root / "private/var/root/Library/Lockdown"
    for sub in ("activation_records", "escrow_records", "pair_records"):
        (ld_root / sub).mkdir(parents=True, exist_ok=True)
    priv_pem = ld_root / "device_private_key.pem"
    pub_pem = ld_root / "device_public_key.pem"
    if not priv_pem.exists():
        run(["openssl", "genrsa", "-traditional", "-out", str(priv_pem), "2048"])
        run(["openssl", "rsa", "-in", str(priv_pem), "-pubout", "-out", str(pub_pem)])
        os.chmod(priv_pem, 0o600)
        os.chmod(pub_pem, 0o644)
    (ld_root / "data_ark.plist").write_bytes(plistlib.dumps({
        "com.apple.mobile.lockdown_cache-ActivationState": "Activated",
        "-ActivationStateAcknowledged": True,
        "com.apple.mobile.chaperone-NotSoFresh": True,
        "-FirstPurpleBuddyCompletion": int(time.time()),
    }, fmt=plistlib.FMT_BINARY))

    # 10. Bluetooth firmware + SystemConfiguration en0 DHCP
    shutil.copyfile(bluetool_bin, root / "usr/sbin/BlueTool")
    os.chmod(root / "usr/sbin/BlueTool", 0o755)
    fw_dir = root / "usr/share/firmware/bluetooth"
    fw_dir.mkdir(parents=True, exist_ok=True)
    if (not patchram_hcd or not Path(patchram_hcd).is_file()) and (BUILD / "firmware/bcm2076b1_patchram.hcd").is_file():
        patchram_hcd = BUILD / "firmware/bcm2076b1_patchram.hcd"
    if patchram_hcd and Path(patchram_hcd).is_file():
        shutil.copyfile(patchram_hcd, fw_dir / "bcm2076b1_patchram.hcd")
    else:
        print("  [note] bcm2076b1_patchram.hcd not present; Bluetooth hardware firmware skipped")

    bt_pref_bytes = plistlib.dumps({"Powered": False}, fmt=plistlib.FMT_BINARY)
    sc_set_id = "00000000-0000-0000-0000-000000000001"
    sc_svc_id = "00000000-0000-0000-0000-000000000002"
    sc_prefs_bytes = plistlib.dumps({
        "CurrentSet": f"/Sets/{sc_set_id}",
        "NetworkServices": {
            sc_svc_id: {
                "DNS": {},
                "IPv4": {"ConfigMethod": "DHCP"},
                "IPv6": {"ConfigMethod": "Automatic"},
                "Interface": {"DeviceName": "en0", "Hardware": "Ethernet", "Type": "Ethernet", "UserDefinedName": "Bluetooth PAN"},
                "Proxies": {"ExceptionsList": ["*.local", "169.254/16"], "FTPPassive": 1},
                "UserDefinedName": "Bluetooth PAN",
            },
        },
        "Sets": {
            sc_set_id: {
                "Network": {
                    "Global": {"IPv4": {"ServiceOrder": [sc_svc_id]}},
                    "Interface": {"en0": {"__LINK__": f"/NetworkServices/{sc_svc_id}/Interface"}},
                    "Service": {sc_svc_id: {"__LINK__": f"/NetworkServices/{sc_svc_id}"}},
                },
                "UserDefinedName": "Automatic",
            },
        },
        "System": {
            "Network": {"HostNames": {"LocalHostName": "iPod-nano"}},
            "System": {"ComputerName": "iPod nano", "ComputerNameEncoding": 0, "HostName": "iPod-nano"},
        },
    }, fmt=plistlib.FMT_XML)
    for pref_dir in (root / "Library/Preferences/SystemConfiguration", root / "private/var/preferences/SystemConfiguration"):
        pref_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(pref_dir, 0o777)
        (pref_dir / "com.apple.MobileBluetooth.plist").write_bytes(bt_pref_bytes)
        os.chmod(pref_dir / "com.apple.MobileBluetooth.plist", 0o666)
        (pref_dir / "preferences.plist").write_bytes(sc_prefs_bytes)
        os.chmod(pref_dir / "preferences.plist", 0o666)

    # 11. Keep MobileMail.app/Info.plist untouched so iOS 9 installd signature verification passes!

    # 12. Standard writable directories
    for d in (
        "private/var/mobile/Applications",
        "private/var/mobile/Containers/Bundle/Application",
        "private/var/mobile/Containers/Data/Application",
        "private/var/mobile/Containers/Shared/AppGroup",
        "private/var/mobile/Library/Preferences",
        "private/var/mobile/Media/DCIM/100APPLE",
        "private/var/mobile/Media/Photos",
        "private/var/mobile/Media/iTunes_Control/Music",
        "private/var/mobile/Media/iTunes_Control/iTunes",
        "private/var/containers/Shared/SystemGroup",
        "private/var/Keychains",
        "private/var/db/mds",
        "private/var/db/lockdown",
        "private/var/run",
        "private/var/tmp",
        "private/var/log",
        "private/tmp",
    ):
        (root / d).mkdir(parents=True, exist_ok=True)
    for d in ("private/tmp", "private/var/tmp"):
        os.chmod(root / d, 0o1777)

    # 13. Remove Setup.app so PurpleBuddy never blocks Home Screen
    setup_app = root / "Applications/Setup.app"
    if setup_app.exists():
        shutil.rmtree(setup_app)
        print("  [setup] removed Setup.app (PurpleBuddy bypassed)")

    # 14. Prune heavy on-demand XPC services (frees ~5 MiB dirty RAM on 64 MiB N31)
    #     and non-English LinguisticData bundles (saves ~350 MiB disk space).
    for xpc_rel in (
        "System/Library/PrivateFrameworks/Accessibility.framework/Frameworks/AccessibilityUI.framework/XPCServices/com.apple.accessibility.AccessibilityUIServer.xpc",
        "System/Library/PrivateFrameworks/IMDPersistence.framework/XPCServices/IMDPersistenceAgent.xpc",
    ):
        xp = root / xpc_rel
        if xp.exists():
            shutil.rmtree(xp)
            print(f"  [xpc] pruned {xp.name}")
    # Prune heavy cellular/Siri/SMS/accessibility SpringBoard & BulletinBoard plugins
    # (keeps NowPlayingArtLockScreen & VoiceMemosLockScreen for music/mic UX).
    keep_sb_plugins = {"NowPlayingArtLockScreen.lockbundle", "VoiceMemosLockScreen.lockbundle"}
    for pdir_rel in (
        "System/Library/BulletinBoardPlugins",
        "System/Library/SpringBoardPlugins",
    ):
        pdir = root / pdir_rel
        if pdir.exists():
            pruned_p = 0
            for item in list(pdir.iterdir()):
                if pdir_rel.endswith("SpringBoardPlugins") and item.name in keep_sb_plugins:
                    continue
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()
                pruned_p += 1
            if pruned_p:
                print(f"  [plugins] pruned {pruned_p} bundles from {pdir_rel}")
    ld_dir = root / "System/Library/LinguisticData"
    if ld_dir.exists():
        trimmed = 0
        for b in ld_dir.glob("RequiredAssets_*.bundle"):
            if b.name != "RequiredAssets_en.bundle":
                shutil.rmtree(b)
                trimmed += 1
        if trimmed:
            print(f"  [trim] removed {trimmed} non-English LinguisticData bundles")

    n31_media_sync.configure_sync_and_media(root, 9)


def ensure_vfdecrypt() -> Path:
    BUILD.mkdir(parents=True, exist_ok=True)
    out = BUILD / "vfdecrypt"
    src = N31 / "tools/vfdecrypt.c"
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["cc", "-O2", src, "-o", out])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ipsw", type=Path,
                    default=default_ipsw_path(REPO, "iPod5,1_9.3.5_13G36_Restore.ipsw"),
                    help="Path to iPod5,1_9.3.5_13G36_Restore.ipsw")
    ap.add_argument("--decrypted-dmg", type=Path, default=None,
                    help="Optional pre-decrypted iOS 9.3.5 (iPod5,1 13G36) rootfs DMG")
    ap.add_argument("--ios421-dsc", type=Path, default=None,
                    help="Path to iOS 4.2.1 dyld_shared_cache_armv6 (if build/MBXGLEngine not yet built)")
    ap.add_argument("--out", type=Path, default=BUILD / "n31_ios9_root.hfs",
                    help="Output raw Case-sensitive Journaled HFS+ image")
    ap.add_argument("--size-mb", type=int, default=2800,
                    help="Target image size in MiB (default: 2600)")
    ap.add_argument("--skip-lockscreen", action="store_true", help="Set SBDontLockEver=true (also configurable in Settings -> Advanced)")
    ap.add_argument("--keep-lockscreen", action="store_true", default=True)
    ap.add_argument("--patchram", type=Path, default=N31 / "firmware/bcm2076b1_patchram.hcd")
    ap.add_argument("--ld-wrapper", type=Path,
                    default=N31 / "tools/ld_wrapper.sh")
    args = ap.parse_args()

    bluetool_bin = ensure_bluetool(args.ld_wrapper)
    mbx_hw_bin = ensure_mbxglengine(args.ios421_dsc)
    gles2_wrap_bin = ensure_gles2_wrapper(args.ld_wrapper)
    ui_dylib = ensure_ui_tweak(args.ld_wrapper)
    sb_wrap = ensure_exec_wrapper(
        args.ld_wrapper, "sb_wrap_ios9",
        "/System/Library/CoreServices/SpringBoard.app/SpringBoard",
        ["DYLD_INSERT_LIBRARIES=/usr/lib/libn31ui.dylib", "CA_DISABLE_DIRTY_REGIONS=1"],
    )
    bb_wrap = ensure_exec_wrapper(
        args.ld_wrapper, "bb_wrap_ios9",
        "/usr/libexec/backboardd.real",
        ["CA_DISABLE_DIRTY_REGIONS=1", "CA_ENABLE_OGL=1", "CA_AUTO_ENABLE_OGL=1", "CA_ENABLE_TILING=0"],
    )

    args.out = args.out.resolve()
    args.out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="n31_ios935_") as tmp:
        tmp_dir = Path(tmp)
        src_mnt = tmp_dir / "mnt_src"
        dst_mnt = tmp_dir / "mnt_dst"
        src_mnt.mkdir()
        dst_mnt.mkdir()

        if args.decrypted_dmg and args.decrypted_dmg.exists():
            dec_dmg = args.decrypted_dmg
            print(f"[1/6] Using pre-decrypted iOS 9.3.5 rootfs DMG: {dec_dmg}")
        else:
            ipsw = ensure_ipsw(args.ipsw, IPSW_URL)
            vfdec = ensure_vfdecrypt()
            enc_dmg = tmp_dir / ROOTFS_DMG_NAME
            dec_dmg = tmp_dir / "rootfs_dec.dmg"
            print(f"[1/6] Extracting & decrypting {ROOTFS_DMG_NAME} from {ipsw}...")
            with zipfile.ZipFile(ipsw, "r") as zf:
                with zf.open(ROOTFS_DMG_NAME) as src, open(enc_dmg, "wb") as dst:
                    shutil.copyfileobj(src, dst, 4 * 1024 * 1024)
            run([vfdec, enc_dmg, dec_dmg, ROOTFS_VFDECRYPT_KEY])
            enc_dmg.unlink(missing_ok=True)

        print(f"[2/6] Creating {args.size_mb} MiB Case-sensitive HFS+ image at {args.out}...")
        if args.out.exists():
            args.out.unlink()
        run(["truncate", "-s", f"{args.size_mb}m", args.out])
        dst_dev = subprocess.check_output(
            ["hdiutil", "attach", "-nomount", "-imagekey", "diskimage-class=CRawDiskImage", str(args.out)],
            text=True,
        ).strip().split()[0]
        src_dev = None
        try:
            run(["newfs_hfs", "-s", "-v", "Eagle13G36.N31", dst_dev])
            run(["mount", "-t", "hfs", "-o", "nobrowse", dst_dev, dst_mnt])

            att_out = subprocess.check_output(
                ["hdiutil", "attach", "-readonly", "-nobrowse", "-noverify", "-mountpoint", str(src_mnt), str(dec_dmg)],
                text=True,
            )
            src_dev = att_out.splitlines()[0].split()[0]

            print("[3/6] Copying iOS 9.3.5 rootfs via ditto (--nohfsCompression)...")
            for entry in sorted(src_mnt.iterdir()):
                if entry.name.startswith("."):
                    continue
                dst_entry = dst_mnt / entry.name
                if entry.is_symlink():
                    os.symlink(os.readlink(entry), dst_entry)
                elif entry.is_dir():
                    if entry.name == "System":
                        dst_entry.mkdir(parents=True, exist_ok=True)
                        for s_ent in sorted(entry.iterdir()):
                            if s_ent.name == "Library" and s_ent.is_dir():
                                dst_lib = dst_entry / "Library"
                                dst_lib.mkdir(parents=True, exist_ok=True)
                                for l_ent in sorted(s_ent.iterdir()):
                                    if l_ent.name == "LinguisticData" and l_ent.is_dir():
                                        dst_ld = dst_lib / "LinguisticData"
                                        dst_ld.mkdir(parents=True, exist_ok=True)
                                        trimmed = 0
                                        for ld_ent in sorted(l_ent.iterdir()):
                                            if ld_ent.name.startswith("RequiredAssets_") and ld_ent.name.endswith(".bundle") and ld_ent.name != "RequiredAssets_en.bundle":
                                                trimmed += 1
                                                continue
                                            subprocess.run(["ditto", "--nohfsCompression", "--nopreserveHFSCompression", str(ld_ent), str(dst_ld / ld_ent.name)], check=False)
                                        print(f"  [trim] skipped {trimmed} non-English LinguisticData bundles during copy")
                                    else:
                                        subprocess.run(["ditto", "--nohfsCompression", "--nopreserveHFSCompression", str(l_ent), str(dst_lib / l_ent.name)], check=False)
                            else:
                                subprocess.run(["ditto", "--nohfsCompression", "--nopreserveHFSCompression", str(s_ent), str(dst_entry / s_ent.name)], check=False)
                    else:
                        subprocess.run(
                            ["ditto", "--nohfsCompression", "--nopreserveHFSCompression", str(entry), str(dst_entry)],
                            check=False,
                        )
                else:
                    shutil.copy2(entry, dst_entry)
            run(["hdiutil", "detach", src_dev])
            src_dev = None

            apply_n31_patches(
                dst_mnt, bluetool_bin, args.patchram,
                mbx_hw_bin, gles2_wrap_bin, ui_dylib,
                sb_wrap, bb_wrap,
                keep_lockscreen=args.keep_lockscreen and not getattr(args, "skip_lockscreen", False),
            )

            print("[5/6] Unmounting and fixing HFS+ catalog UID/GID owners...")
            run(["sync"])
            run(["umount", dst_mnt])
            run(["hdiutil", "detach", dst_dev])
            dst_dev = None

            run([sys.executable, N31 / "tools/hfs_fix_owners.py", args.out])

            print("[6/6] Enabling HFS+ journaling and running fsck_hfs...")
            dst_dev = subprocess.check_output(
                ["hdiutil", "attach", "-nomount", "-imagekey", "diskimage-class=CRawDiskImage", str(args.out)],
                text=True,
            ).strip().split()[0]
            run(["fsck_hfs", "-fy", dst_dev])
            run(["mount", "-t", "hfs", "-o", "nobrowse", dst_dev, dst_mnt])
            run(["diskutil", "enableJournal", dst_mnt])
            run(["sync"])
            run(["umount", dst_mnt])
            run(["fsck_hfs", "-fn", dst_dev])
            run(["hdiutil", "detach", dst_dev])
            dst_dev = None
        finally:
            if src_dev:
                subprocess.run(["hdiutil", "detach", "-force", src_dev], check=False)
            if dst_dev:
                subprocess.run(["umount", "-f", str(dst_mnt)], check=False)
                subprocess.run(["hdiutil", "detach", "-force", dst_dev], check=False)

    print(f"\nDONE! Reproducible GPU-accelerated iOS 9.3.5 rootfs image ready: {args.out}")


if __name__ == "__main__":
    main()
