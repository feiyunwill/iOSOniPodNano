#!/usr/bin/env python3
"""
Reproducible iOS 7.1.2 (iPhone3,1 11D257, ARMv7) RootFS Image Builder for iPod nano 7G (N31).

Hardware GPU-accelerated via PowerVR MBX Lite:
  - Patches iOS 7.1.2 OpenGLES "/GLEngine.bundle/GLEngine" -> "/MBXGLEngine.bundle/MBXGL"
  - Installs standalone MBXGLEngine_hw + libn31gles2.dylib (GLI -> GLES2-on-MBX HW wrapper)
  - Configures backboardd + SpringBoard for OGL HW rendering and 240x432 3x3 layout
  - Bypasses Setup.app (PurpleBuddy) and prunes unused LaunchDaemons for 64 MiB DRAM
  - Installs libn31ui.dylib, n31_bluetool + BCM2076B1 PatchRAM, en0 DHCP Bluetooth PAN

Usage:
    python3 n31/tools/build_ios7_rootfs.py \
        --decrypted-dmg /tmp/ios712_dec.dmg \
        --out /tmp/ios712_clean.img \
        [--size-mb 1850]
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
import zipfile

N31 = Path(__file__).resolve().parent.parent
REPO = N31.parent
BUILD = REPO / "build"

IPSW_URL = "https://secure-appldnld.apple.com/iOS7.1/031-4812.20140627.cq6y8/iPhone3,1_7.1.2_11D257_Restore.ipsw"
ROOTFS_DMG_NAME = "058-4520-010.dmg"
ROOTFS_VFDECRYPT_KEY = (
    "38d0320d099b9dd34ffb3308c53d397f14955b347d6a433fe173acc2ced1ae78756b3684"
)

KEPT_LAUNCH_DAEMONS = {
    "com.apple.BTServer.plist",
    "com.apple.BlueTool.plist",
    "com.apple.SCHelper-embedded.plist",
    "com.apple.SpringBoard.plist",
    "com.apple.UIKit.pasteboardd.plist",
    "com.apple.backboardd.plist",
    "com.apple.configd.plist",
    "com.apple.distnoted.xpc.daemon.plist",
    "com.apple.lsd.plist",
    "com.apple.mDNSResponder.plist",
    "com.apple.medialibraryd.plist",
    "com.apple.mediaserverd.plist",
    "com.apple.mobile.assertion_agent.plist",
    "com.apple.mobile.installd.plist",
    "com.apple.mobile.keybagd.plist",
    "com.apple.mobile.lockdown.plist",
    "com.apple.mobilegestalt.xpc.plist",
    "com.apple.notifyd.plist",
    "com.apple.powerd.plist",
    "com.apple.securityd.plist",
    "com.apple.xpcd.plist",
}

# Verified binary patches for iPhone3,1 7.1.2 (11D257) dyld_shared_cache_armv7
DYLD_CACHE_PATCHES = [
    # Redirect OpenGLES.framework GLI loader from "/GLEngine.bundle/GLEngine" to "/MBXGLEngine.bundle/MBXGL"
    (0x0370877A, b"/GLEngine.bundle/GLEngine", b"/MBXGLEngine.bundle/MBXGL",
     "OpenGLES GLI loader -> /MBXGLEngine.bundle/MBXGL"),
    # Bypass tccd XPC deadlock in TCC.framework (return kTCCAccessPreflightGranted = 0 / unrestricted)
    (0x08940324, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessPreflight -> movs r0, #0; bx lr (Granted)"),
    (0x08940470, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessRestricted -> movs r0, #0; bx lr (Unrestricted)"),
    (0x08940598, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessCheckAuditToken -> movs r0, #0; bx lr (Granted)"),
    # Force AudioToolbox AudioCodecs to use SW AAC decoder/encoder (no HW DSP codec on N31)
    (0x00C274C8, bytes.fromhex("01464a1e"), bytes.fromhex("00207047"),
     "AudioCodecs AudioCodecHWCodecLookup::Lookup -> NULL"),
]

# Verified activation bypass for iPhone3,1 7.1.2 (11D257) /usr/libexec/lockdownd:
# Force dealwith_activation() check helper (0x22180, file off 0x21180) to return 1 (Activated)
LOCKDOWND_PATCHES = [
    (0x21180, bytes.fromhex("90b54bf6"), bytes.fromhex("01207047"),
     "lockdownd dealwith_activation -> movs r0, #1; bx lr (Activated)"),
]

# Verified backboardd startup fix for iPhone3,1 7.1.2 (11D257) /usr/libexec/backboardd:
# Skip DMPerformMigrationIfNeeded() call so BKSystemAppSentinel bootstraps SpringBoard
# immediately without spawning datamigrator (saves 30 MiB RAM & avoids migration hang).
BACKBOARDD_PATCHES = [
    (0x31564, bytes.fromhex("1ef094eb"), bytes.fromhex("00bf00bf"),
     "backboardd skip DMPerformMigrationIfNeeded -> nop; nop"),
]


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


# xpcd_cache.dylib __xpcd_cache section inside iPhone3,1 7.1.2 dyld_shared_cache_armv7
XPCD_SECT_SIZE_FIELD_OFF = 0x000760BC
XPCD_SECT_FILE_OFF = 0x00077134
XPCD_SECT_MAX_SIZE = 0x00025ECC


def patch_xpcd_cache_in_dsc(dsc_path: Path, ld_dir: Path):
    """Prune and synchronize LaunchDaemons inside xpcd_cache.dylib in dyld_shared_cache_armv7."""
    with open(dsc_path, "r+b") as f:
        f.seek(XPCD_SECT_SIZE_FIELD_OFF)
        cur_sz = struct.unpack("<I", f.read(4))[0]
        if cur_sz == 0 or cur_sz > XPCD_SECT_MAX_SIZE:
            raise RuntimeError(f"Unexpected iOS 7 xpcd_cache size 0x{cur_sz:x}")
        f.seek(XPCD_SECT_FILE_OFF)
        xp = plistlib.loads(f.read(cur_sz))
        orig_daemons = xp.get("LaunchDaemons", {})
        new_daemons = {}
        for pl_file in sorted(ld_dir.glob("*.plist")):
            key = f"/System/Library/LaunchDaemons/{pl_file.name}"
            new_daemons[key] = plistlib.loads(pl_file.read_bytes())
        xp["LaunchDaemons"] = new_daemons
        blob = plistlib.dumps(xp, fmt=plistlib.FMT_BINARY)
        if len(blob) > XPCD_SECT_MAX_SIZE:
            raise RuntimeError(f"New xpcd_cache ({len(blob)}) exceeds capacity ({XPCD_SECT_MAX_SIZE})")
        f.seek(XPCD_SECT_FILE_OFF)
        f.write(blob + b"\x00" * (XPCD_SECT_MAX_SIZE - len(blob)))
        f.seek(XPCD_SECT_SIZE_FIELD_OFF)
        f.write(struct.pack("<I", len(blob)))
        print(f"  [xpcd_cache] pruned {len(orig_daemons)} -> {len(new_daemons)} LaunchDaemons ({cur_sz} -> {len(blob)} bytes)")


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
    """Compile a tiny nostdlib ARM execve wrapper that preserves PID, argv[0], and launchd FDs
    while injecting EnvironmentVariables that iOS 6/7 launchd ignores from LaunchDaemon plists."""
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
    print("[4/6] Applying N31 iOS 7.1.2 (11D257) GPU-accelerated rootfs patches...")

    # 1. /etc/fstab (mount /dev/disk0 rw, passno=0 to skip fsck_hfs)
    (root / "private/etc/fstab").write_text("/dev/disk0 / hfs rw,noatime 0 0\n")

    # 2. Prune unused LaunchDaemons (critical for 64 MiB DRAM!)
    ld_dir = root / "System/Library/LaunchDaemons"
    removed = 0
    for pl in list(ld_dir.glob("*.plist")):
        if pl.name not in KEPT_LAUNCH_DAEMONS and not n31_media_sync.is_sync_daemon_plist(pl.name):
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

    # 4. Install libn31ui.dylib + execve wrappers for SpringBoard & backboardd
    # (iOS 7 launchd ignores EnvironmentVariables in LaunchDaemon plists!)
    shutil.copyfile(ui_dylib, root / "usr/lib/libn31ui.dylib")
    os.chmod(root / "usr/lib/libn31ui.dylib", 0o755)
    sb_bin = root / "System/Library/CoreServices/SpringBoard.app/SpringBoard"
    sb_real = root / "System/Library/CoreServices/SpringBoard.app/SpringBoard.real"
    if sb_bin.exists() and not sb_real.exists():
        sb_bin.rename(sb_real)
    shutil.copyfile(sb_wrap, sb_bin)
    os.chmod(sb_bin, 0o755)
    bb_bin = root / "usr/libexec/backboardd"
    bb_real = root / "usr/libexec/backboardd.real"
    if bb_bin.exists() and not bb_real.exists():
        bb_bin.rename(bb_real)
    if bb_real.exists():
        patch_binary(bb_real, BACKBOARDD_PATCHES)
    shutil.copyfile(bb_wrap, bb_bin)
    os.chmod(bb_bin, 0o755)

    # 4b. Provide 1x CGFontCache.plist, _UH_* font symlinks, 1x AppIconMask, 1x app icons & 1x wallpaper
    fonts_dir = root / "System/Library/Fonts"
    if (fonts_dir / "CGFontCache@2x.plist").exists() and not (fonts_dir / "CGFontCache.plist").exists():
        shutil.copyfile(fonts_dir / "CGFontCache@2x.plist", fonts_dir / "CGFontCache.plist")
    fcache_dir = fonts_dir / "Cache"
    if fcache_dir.exists():
        for fn in list(fcache_dir.iterdir()):
            if fn.name.startswith("_H_"):
                uh = fcache_dir / ("_UH_" + fn.name[3:])
                if not uh.exists() and not uh.is_symlink():
                    os.symlink(fn.name, uh)

    mi_fw = root / "System/Library/PrivateFrameworks/MobileIcons.framework"
    mask_2x = mi_fw / "AppIconMask@2x~iphone.png"
    if mask_2x.exists():
        for dst_name in ("AppIconMask.png", "AppIconMask~iphone.png"):
            dst_p = mi_fw / dst_name
            if not dst_p.exists():
                subprocess.run(["sips", "-z", "60", "60", str(mask_2x), "--out", str(dst_p)],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Generate 1x icons from @2x icon PNGs in /Applications/*.app (fixes Stocks, Weather, Calendar bg, etc.)
    apps_dir = root / "Applications"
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

    # Generate 1x default wallpaper (240x432) and register iPhone3,1 in DefaultWallpapers.plist
    wp_dir = root / "Library/Wallpaper/iPhone"
    wp_src = wp_dir / "101@2x~iphone.png"
    if wp_src.exists():
        for dst_name in ("101~iphone.png", "101.png"):
            dst_wp = wp_dir / dst_name
            if not dst_wp.exists():
                subprocess.run(["sips", "-z", "432", "240", str(wp_src), "--out", str(dst_wp)],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        dw_plist = root / "Library/Wallpaper/DefaultWallpapers.plist"
        if dw_plist.exists():
            dw = plistlib.loads(dw_plist.read_bytes())
            dw["iPhone3,1"] = {
                "default": {
                    "path": "/Library/Wallpaper/iPhone/101~iphone.png",
                    "type": "static",
                }
            }
            dw_plist.write_bytes(plistlib.dumps(dw, fmt=plistlib.FMT_BINARY))
            print("  [assets] installed 1x 240x432 default wallpaper (101~iphone.png) for iPhone3,1")

    # 5. backboardd & SpringBoard LaunchDaemons: OGL HW acceleration + console logs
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
        bb_pl["StandardOutPath"] = "/dev/console"
        bb_pl["StandardErrorPath"] = "/dev/console"
        bb_ld.write_bytes(plistlib.dumps(bb_pl, fmt=plistlib.FMT_BINARY))

    sb_ld = ld_dir / "com.apple.SpringBoard.plist"
    sb_pl = plistlib.loads(sb_ld.read_bytes())
    env = dict(sb_pl.get("EnvironmentVariables", {}))
    env.update(ogl_env)
    env["DYLD_INSERT_LIBRARIES"] = "/usr/lib/libn31ui.dylib"
    sb_pl["EnvironmentVariables"] = env
    sb_pl["RunAtLoad"] = True
    sb_pl["ThrottleInterval"] = 5
    sb_pl["StandardOutPath"] = "/dev/console"
    sb_pl["StandardErrorPath"] = "/dev/console"
    sb_ld.write_bytes(plistlib.dumps(sb_pl, fmt=plistlib.FMT_BINARY))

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
                "com.apple.mobilephone",
            ],
        ],
    }
    raw_istate = plistlib.dumps(default_istate, fmt=plistlib.FMT_BINARY)
    sb_app = root / "System/Library/CoreServices/SpringBoard.app"
    for fn in ("DefaultIconState.plist", "DefaultIconState~iphone.plist", "DefaultIconState~ipod.plist"):
        if (sb_app / fn).exists():
            (sb_app / fn).write_bytes(raw_istate)

    # 7. SpringBoard user prefs + PurpleBuddy (Setup.app) bypass + Reduce Transparency/Motion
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

    # Enable full iOS 7 frosted-glass blur (accelerated via multi-pass FRAG_BLUR on MBX Lite);
    # keep ReduceMotionEnabled=True so wallpaper parallax doesn't waste CPU/battery.
    acc_prefs = {
        "EnhancedBackgroundContrastEnabled": False,
        "ReduceMotionEnabled": True,
    }
    (mob_prefs / "com.apple.Accessibility.plist").write_bytes(plistlib.dumps(acc_prefs, fmt=plistlib.FMT_BINARY))

    pb_prefs = {
        "SetupDone": True,
        "SetupFinishedAllSteps": True,
        "SetupState": "SetupDone",
        "SetupVersion": 5,
        "SetupLastExit": "SetupDone",
    }
    raw_pb = plistlib.dumps(pb_prefs, fmt=plistlib.FMT_BINARY)
    (mob_prefs / "com.apple.purplebuddy.plist").write_bytes(raw_pb)
    (mob_prefs / "com.apple.purplebuddy.notbackedup.plist").write_bytes(raw_pb)

    # 8. Patch dyld_shared_cache_armv7 for GLI -> MBXGLEngine.bundle/MBXGL + lockdownd activation
    dyld_cache = root / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7"
    if dyld_cache.exists():
        patch_binary(dyld_cache, DYLD_CACHE_PATCHES)
    lockdownd_bin = root / "usr/libexec/lockdownd"
    if lockdownd_bin.exists():
        patch_binary(lockdownd_bin, LOCKDOWND_PATCHES)

    # 9. Lockdown Services.plist (afc2) + pre-activated data_ark.plist
    svc_path = root / "System/Library/Lockdown/Services.plist"
    if svc_path.exists():
        svcs = plistlib.loads(svc_path.read_bytes())
        svcs["com.apple.afc2"] = {
            "AllowUnactivatedService": True,
            "Label": "com.apple.afc2",
            "ProgramArguments": ["/usr/libexec/afcd", "--lockdown", "-d", "/"],
        }
        svc_path.write_bytes(plistlib.dumps(svcs, fmt=plistlib.FMT_BINARY))

    ld_root = root / "private/var/root/Library/Lockdown"
    for sub in ("activation_records", "escrow_records", "pair_records"):
        (ld_root / sub).mkdir(parents=True, exist_ok=True)
    (ld_root / "data_ark.plist").write_bytes(
        plistlib.dumps({"com.apple.mobile.lockdown_cache-ActivationState": "Activated"}, fmt=plistlib.FMT_BINARY)
    )

    # 10. Bluetooth: N31 BlueTool + BCM2076B1 PatchRAM + SystemConfiguration en0 DHCP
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

    bts_ld = ld_dir / "com.apple.BTServer.plist"
    if bts_ld.exists():
        bts = plistlib.loads(bts_ld.read_bytes())
        bts["Disabled"] = False
        bts["RunAtLoad"] = True
        bts["KeepAlive"] = False
        bts["EnableTransactions"] = True
        bts_ld.write_bytes(plistlib.dumps(bts, fmt=plistlib.FMT_BINARY))

    (ld_dir / "com.apple.BlueTool.plist").write_bytes(plistlib.dumps({
        "Label": "com.apple.BlueTool",
        "ProgramArguments": ["/usr/sbin/BlueTool"],
        "MachServices": {"com.apple.BlueTool": True},
        "UserName": "root",
        "EnableTransactions": False,
        "RunAtLoad": False,
    }, fmt=plistlib.FMT_BINARY))

    if dyld_cache.exists():
        patch_xpcd_cache_in_dsc(dyld_cache, ld_dir)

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

    # 11. Prevent MobileMail, MobilePhone, MobileSMS from auto-launching / staying resident in 64 MiB DRAM
    for app_name in ("MobileMail.app", "MobilePhone.app", "MobileSMS.app"):
        app_info = root / "Applications" / app_name / "Info.plist"
        if app_info.exists():
            mi = plistlib.loads(app_info.read_bytes())
            mi["UIApplicationExitsOnSuspend"] = True
            mi.pop("UIBackgroundModes", None)
            if app_name != "MobileMail.app":
                mi.pop("SBMachServices", None)
            mi.pop("SBLaunchOnlyInBackground", None)
            app_info.write_bytes(plistlib.dumps(mi, fmt=plistlib.FMT_BINARY))

    # 12. Standard writable directories
    for d in (
        "private/var/mobile/Applications",
        "private/var/mobile/Media/iTunes_Control/iTunes",
        "private/var/mobile/Library/Preferences",
        "private/var/mobile/Media/DCIM/100APPLE",
        "private/var/mobile/Media/Photos",
        "private/var/mobile/Media/iTunes_Control/Music",
        "private/var/mobile/Media/iTunes_Control/iTunes",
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

    # 14. Prune unused cellular/SIM/SMS/accessibility SpringBoard & BulletinBoard plugins
    #     (keeps NowPlayingArtLockScreen & VoiceMemosLockScreen for music/mic UX).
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

    n31_media_sync.configure_sync_and_media(root, 7)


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
                    default=default_ipsw_path(REPO, "iPhone3,1_7.1.2_11D257_Restore.ipsw"),
                    help="Path to iPhone3,1_7.1.2_11D257_Restore.ipsw")
    ap.add_argument("--decrypted-dmg", type=Path, default=None,
                    help="Optional pre-decrypted iOS 7.1.2 (iPhone3,1 11D257) rootfs DMG")
    ap.add_argument("--ios421-dsc", type=Path, default=None,
                    help="Path to iOS 4.2.1 dyld_shared_cache_armv6 (if build/MBXGLEngine not yet built)")
    ap.add_argument("--out", type=Path, default=BUILD / "n31_ios7_root.hfs",
                    help="Output raw Case-sensitive Journaled HFS+ image")
    ap.add_argument("--size-mb", type=int, default=2400,
                    help="Target image size in MiB (default: 2400)")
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
        args.ld_wrapper, "sb_wrap_ios7",
        "/System/Library/CoreServices/SpringBoard.app/SpringBoard.real",
        ["DYLD_INSERT_LIBRARIES=/usr/lib/libn31ui.dylib", "CA_DISABLE_DIRTY_REGIONS=1"],
    )
    bb_wrap = ensure_exec_wrapper(
        args.ld_wrapper, "bb_wrap_ios7",
        "/usr/libexec/backboardd.real",
        ["CA_DISABLE_DIRTY_REGIONS=1", "CA_ENABLE_OGL=1", "CA_AUTO_ENABLE_OGL=1", "CA_ENABLE_TILING=0"],
    )

    args.out = args.out.resolve()
    args.out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="n31_ios712_") as tmp:
        tmp_dir = Path(tmp)
        src_mnt = tmp_dir / "mnt_src"
        dst_mnt = tmp_dir / "mnt_dst"
        src_mnt.mkdir()
        dst_mnt.mkdir()

        if args.decrypted_dmg and args.decrypted_dmg.exists():
            dec_dmg = args.decrypted_dmg
            print(f"[1/6] Using pre-decrypted iOS 7.1.2 rootfs DMG: {dec_dmg}")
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

        print(f"[2/6] Creating {args.size_mb} MiB Case-sensitive Journaled HFS+ image -> {args.out}...")
        if args.out.exists():
            args.out.unlink()
        with open(args.out, "wb") as f:
            f.truncate(args.size_mb * 1024 * 1024)

        dev_out = subprocess.check_output(
            ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount", str(args.out)],
            text=True,
        ).strip().splitlines()[0].split()[0]

        src_attached = False
        dst_mounted = False
        try:
            run(["newfs_hfs", "-s", "-b", "4096", "-v", "N31_iOS712", dev_out])
            run(["mount", "-t", "hfs", "-o", "nobrowse", dev_out, dst_mnt])
            dst_mounted = True

            run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", src_mnt, dec_dmg])
            src_attached = True

            print("[3/6] Copying Apple iOS 7.1.2 rootfs into HFSX image...")
            for entry in sorted(src_mnt.iterdir()):
                if entry.name.startswith("."):
                    continue
                dst_entry = dst_mnt / entry.name
                if entry.is_symlink():
                    os.symlink(os.readlink(entry), dst_entry)
                elif entry.is_dir():
                    run(["ditto", "--nohfsCompression", "--nopreserveHFSCompression", entry, dst_entry])
                else:
                    shutil.copy2(entry, dst_entry)

            run(["hdiutil", "detach", src_mnt])
            src_attached = False

            apply_n31_patches(
                dst_mnt, bluetool_bin, args.patchram, mbx_hw_bin, gles2_wrap_bin,
                ui_dylib, sb_wrap, bb_wrap, keep_lockscreen=args.keep_lockscreen and not getattr(args, "skip_lockscreen", False),
            )

            print("[5/6] Syncing and cleanly unmounting HFSX image...")
            run(["sync"])
            run(["umount", dst_mnt])
            dst_mounted = False
        finally:
            if src_attached:
                subprocess.run(["hdiutil", "detach", "-force", str(src_mnt)], check=False)
            if dst_mounted:
                subprocess.run(["umount", "-f", str(dst_mnt)], check=False)
            subprocess.run(["hdiutil", "detach", dev_out], check=False)

        print("[6/6] Fixing HFS+ catalog UID/GID ownership (root=0, mobile=501)...")
        run([sys.executable, N31 / "tools/hfs_fix_owners.py", args.out])

        print("[6/6] Repairing hard-link chains, enabling HFS+ Journaling, and verifying fsck_hfs...")
        dev_j = subprocess.check_output(
            ["hdiutil", "attach", "-imagekey", "diskimage-class=CRawDiskImage", "-nomount", str(args.out)],
            text=True,
        ).strip().splitlines()[0].split()[0]
        j_mounted = False
        try:
            subprocess.run(["fsck_hfs", "-fy", dev_j], check=False)
            run(["mount", "-t", "hfs", "-o", "nobrowse", dev_j, dst_mnt])
            j_mounted = True
            run(["diskutil", "enableJournal", dst_mnt])
            run(["sync"])
            run(["umount", dst_mnt])
            j_mounted = False
            run(["fsck_hfs", "-fn", dev_j])
        finally:
            if j_mounted:
                subprocess.run(["umount", "-f", str(dst_mnt)], check=False)
            subprocess.run(["hdiutil", "detach", dev_j], check=False)

    print(f"[DONE] Clean iOS 7.1.2 (11D257) GPU-accelerated rootfs ready: {args.out}")


if __name__ == "__main__":
    main()
