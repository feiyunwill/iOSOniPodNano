#!/usr/bin/env python3
"""
Reproducible iOS 10.3.4 (iPhone5,2 14G61, ARMv7s) RootFS Image Builder for iPod nano 7G (N31).

Hardware GPU-accelerated via PowerVR MBX Lite:
  - Patches iOS 10.3.4 OpenGLES "/GLEngine.bundle/GLEngine" -> "/MBXGLEngine.bundle/MBXGL"
  - Patches TCC.framework, CoreBrightness, HDR.videoprocessor, DataMigration in dyld_shared_cache_armv7s
  - Prunes unused LaunchDaemons (no xpcd_cache.dylib in iOS 10) + heavy on-demand XPCs
  - Patches mobileactivationd should_hactivate -> Activated + backboardd migrate & touch-swallow skips
  - Installs standalone MBXGLEngine_hw + libn31gles2.dylib + libn31ui.dylib + execve env wrappers
  - Configures iOS 10 FinishedSetup / PurpleBuddy bypass, 1x icons (incl. Calendar-60),
    1x WWDC2016 turquoise wave wallpaper, hardware blur, and HFS+ catalog owners

Usage:
    python3 n31/tools/build_ios10_rootfs.py \
        --decrypted-dmg build/ios1034_dec.dmg \
        --out build/ios1034_clean.img \
        [--size-mb 2800]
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

# iOS 10.3.4 (14G61) rootfs DMG inside the IPSW is unencrypted (no vfdecrypt key needed)
IPSW_URL = "https://updates.cdn-apple.com/2019/ios/091-25277-20190722-0C1B94DE-992C-11E9-A2EE-E2C9A77C2E40/iPhone_4.0_32bit_10.3.4_14G61_Restore.ipsw"
ROOTFS_DMG_NAME = "058-74968-065.dmg"

KEPT_LAUNCH_DAEMONS = {
    # Ultra-lean 64 MiB DRAM daemon set for iOS 10.3.4 (17 essential daemons;
    # omit mediaserverd, BTServer, BlueTool, and lockdown to avoid 20+ MiB RAM thrash).
    "com.apple.SpringBoard.plist",
    "com.apple.assertiond.plist",
    "com.apple.backboardd.plist",
    "com.apple.cfprefsd.xpc.daemon.plist",
    "com.apple.configd.plist",
    "com.apple.containermanagerd.plist",
    "com.apple.distnoted.xpc.daemon.plist",
    "com.apple.jetsamproperties.N42.plist",
    "com.apple.lsd.plist",
    "com.apple.mobile.assertion_agent.plist",
    "com.apple.mobile.installd.plist",
    "com.apple.mobile.keybagd.plist",
    "com.apple.mobileactivationd.plist",
    "com.apple.mobilegestalt.xpc.plist",
    "com.apple.notifyd.plist",
    "com.apple.pasteboard.pasted.plist",
    "com.apple.powerd.plist",
    "com.apple.securityd.plist",
}

# Verified binary patches for iPhone5,2 10.3.4 (14G61) dyld_shared_cache_armv7s
DYLD_CACHE_PATCHES = [
    # Redirect OpenGLES.framework GLI loader from "/GLEngine.bundle/GLEngine" to "/MBXGLEngine.bundle/MBXGL"
    (0x030A870E, b"/GLEngine.bundle/GLEngine", b"/MBXGLEngine.bundle/MBXGL",
     "OpenGLES GLI loader -> /MBXGLEngine.bundle/MBXGL"),
    # Bypass tccd XPC deadlock in TCC.framework (return kTCCAccessPreflightGranted = 0 / unrestricted)
    (0x02CD9EFC, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessPreflight -> movs r0, #0; bx lr (Granted)"),
    (0x02CDAFD2, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessRestricted -> movs r0, #0; bx lr (Unrestricted)"),
    (0x02CDB218, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "TCCAccessCheckAuditToken -> movs r0, #0; bx lr (Granted)"),
    # Force AudioToolbox AudioCodecs to use SW AAC decoder/encoder (no HW DSP codec on N31)
    (0x12D8B4C8, bytes.fromhex("411e0729"), bytes.fromhex("00207047"),
     "AudioCodecs AudioCodecHWCodecLookup::Lookup -> NULL"),
    # Disable camera HDR.videoprocessor (N31 has no camera ISP)
    (0x16F6C9F8, bytes.fromhex("f0b503af85b0"), bytes.fromhex("012040427047"),
     "HDR.videoprocessor FigSampleBufferProcessorCreateForHDR -> return -1"),
    # Bypass datamigrator XPC deadlock in DataMigration.framework (pruned on 64 MiB N31)
    (0x03775764, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "DMIsMigrationNeeded -> movs r0, #0; bx lr"),
    (0x037762F8, bytes.fromhex("b0b502af"), bytes.fromhex("00207047"),
     "DMPerformMigrationIfNeeded -> movs r0, #0; bx lr"),
    (0x03776050, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "_DMPerformMigration -> movs r0, #0; bx lr"),
    (0x0377632E, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "DMPerformMigration -> movs r0, #0; bx lr"),
    (0x03776016, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "DMPerformMigrationReturningAfterPlugin -> movs r0, #0; bx lr"),
    # Bypass ManagedConfiguration profiled XPC deadlock & 16 MiB profiled+securityd RAM bloat
    (0x03E55814, bytes.fromhex("90b501af"), bytes.fromhex("704700bf"),
     "MCProfileConnection _createAndResumeXPCConnection -> bx lr"),
    (0x03E55890, bytes.fromhex("f0b503af"), bytes.fromhex("704700bf"),
     "MCProfileConnection _queueCreateAndResumeXPCConnection -> bx lr"),
    (0x03E55AE8, bytes.fromhex("90b501af"), bytes.fromhex("704700bf"),
     "MCProfileConnection _createAndResumePublicXPCConnection -> bx lr"),
    (0x03E55B64, bytes.fromhex("f0b503af"), bytes.fromhex("704700bf"),
     "MCProfileConnection _queueCreateAndResumePublicXPCConnection -> bx lr"),
    (0x03EC8028, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection restrictedAppBundleIDs -> nil"),
    (0x03EC8258, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection restrictedAppBundleIDsExcludingRemovedSystemApps -> nil"),
    (0x03EC89A8, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection effectiveBlacklistedAppBundleIDs -> nil"),
    (0x03EC8BC8, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection effectiveBlacklistedAppBundleIDsExcludingRemovedSystemApps -> nil"),
    (0x03EC9024, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection restrictionEnforcedBlacklistedAppBundleIDs -> nil"),
    (0x03EC9244, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection restrictionEnforcedBlacklistedAppBundleIDsExcludingRemovedSystemApps -> nil"),
    (0x03EC967C, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection parentalControlsBlacklistedAppBundleIDs -> nil"),
    (0x03EC9AFA, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection appWhitelistState -> 0"),
    (0x03EC9BB4, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection effectiveWhitelistedAppBundleIDs -> nil"),
    (0x03EC9FC0, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection restrictionEnforcedWhitelistedAppBundleIDs -> nil"),
    (0x03ECA510, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection parentalControlsWhitelistedAppBundleIDs -> nil"),
    (0x03EE636A, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "MCProfileConnection shouldShowSetupAssistant -> NO"),
    (0x03EE6F90, bytes.fromhex("f0b503af"), bytes.fromhex("704700bf"),
     "MCProfileConnection setupAssistantDidFinish -> bx lr"),
    # Bypass Accounts.framework accountsd semaphore deadlock (pruned on 64 MiB N31)
    (0x030F9CE6, bytes.fromhex("10464ff0"), bytes.fromhex("00207047"),
     "Accounts +[ACDispatchCerberus waitOnSemaphore:withTimeout:] -> movs r0, #0; bx lr"),
    (0x030F43C0, bytes.fromhex("f0b503af"), bytes.fromhex("00207047"),
     "Accounts -[ACRemoteAccountStoreSession _connection] -> nil"),
]

# Verified backboardd patches for iPhone5,2 10.3.4 (14G61) /usr/libexec/backboardd:
BACKBOARDD_PATCHES = [
    (0x0001A120, bytes.fromhex("48f63471"), bytes.fromhex("00207047"),
     "backboardd -[BKHIDServiceInfo shouldSwallowEvents] -> movs r0, #0; bx lr"),
    (0x000453DA, bytes.fromhex("80b56f46"), bytes.fromhex("00207047"),
     "backboardd -[BKMigrator _queue_migrateBackBoard] -> movs r0, #0; bx lr"),
]

# Verified mobileactivationd patch for iPhone5,2 10.3.4 (14G61) /usr/libexec/mobileactivationd:
MOBILEACTIVATIOND_PATCHES = [
    (0x000205E6, bytes.fromhex("42f25231"), bytes.fromhex("01207047"),
     "mobileactivationd -[DeviceType should_hactivate] -> movs r0, #1; bx lr (Activated)"),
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


def ensure_bt_sk_shim(ld_wrapper: Path) -> Path:
    BUILD.mkdir(parents=True, exist_ok=True)
    out = BUILD / "libn31bt_sk.dylib"
    obj = BUILD / "n31_bt_sk_shim.o"
    src = N31 / "tools/n31_bt_sk_shim.c"
    lib_sys = N31 / "sdk/armv6/libSystem.B.dylib"
    if not lib_sys.exists():
        run(["sh", N31 / "sdk/build_stubs.sh"])
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["clang", "-target", "armv6-apple-ios4.0", "-O2", "-fno-builtin", "-fno-stack-protector", "-Wall", "-c", src, "-o", obj])
        run([ld_wrapper, "-arch", "armv6", "-dylib", "-iphoneos_version_min", "4.0",
             "-install_name", "/usr/lib/libn31bt_sk.dylib", obj, lib_sys, "-o", out])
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
                      bt_sk_dylib: Path | None = None, bt_wrap: Path | None = None,
                      keep_lockscreen: bool = False):
    print("[4/6] Applying N31 iOS 10.3.4 (14G61) GPU-accelerated rootfs patches...")

    # 1. /etc/fstab (mount /dev/disk0 rw, passno=0 to skip fsck_hfs)
    (root / "private/etc/fstab").write_text("/dev/disk0 / hfs rw,noatime 0 0\n")

    # 2. Prune unused LaunchDaemons (critical for 64 MiB DRAM; xpcd_cache.dylib is synced after wrappers)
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

    # 4. Install libn31ui.dylib + execve wrappers (keep SpringBoard.app/SpringBoard untouched Apple-signed!)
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

    # 4b. Provide 1x AppIconMask, 1x Clock dial from SpringBoard Assets.car, 1x app icons, & 1x wallpaper
    mi_fw = root / "System/Library/PrivateFrameworks/MobileIcons.framework"
    mask_2x = mi_fw / "AppIconMask@2x~iphone.png"
    if mask_2x.exists():
        for dst_name in ("AppIconMask.png", "AppIconMask~iphone.png", "AppIconMask~ipod.png"):
            dst_p = mi_fw / dst_name
            if not dst_p.exists():
                subprocess.run(["sips", "-z", "60", "60", str(mask_2x), "--out", str(dst_p)],
                               check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Extract 60x60 @1x ClockIconBackgroundSquare from SpringBoard.app/Assets.car
    # (iOS 10 only includes a @2x rendition in Assets.car, leaving the Clock icon dial blank on @1x).
    sb_app_dir = root / "System/Library/CoreServices/SpringBoard.app"
    sb_car = sb_app_dir / "Assets.car"
    clk_1x = sb_app_dir / "ClockIconBackgroundSquare.png"
    if sb_car.exists() and not clk_1x.exists():
        with tempfile.TemporaryDirectory(prefix="n31_car_") as ctmp:
            csrc = Path(ctmp) / "extract.m"
            cbin = Path(ctmp) / "extract"
            c2x = Path(ctmp) / "dial2x.png"
            csrc.write_text(
                "#include <dlfcn.h>\n"
                "#import <Foundation/Foundation.h>\n"
                "#import <AppKit/AppKit.h>\n"
                "#import <objc/runtime.h>\n"
                "#import <objc/message.h>\n"
                "int main(int argc, char **argv) {\n"
                "  @autoreleasepool {\n"
                "    dlopen(\"/System/Library/PrivateFrameworks/CoreUI.framework/CoreUI\", RTLD_LAZY);\n"
                "    Class C = objc_getClass(\"CUICatalog\");\n"
                "    if (!C) return 1;\n"
                "    NSURL *u = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[1]]];\n"
                "    NSError *e = nil;\n"
                "    id cat = ((id(*)(id,SEL,id,NSError**))objc_msgSend)([C alloc], sel_registerName(\"initWithURL:error:\"), u, &e);\n"
                "    if (!cat) return 2;\n"
                "    id im = ((id(*)(id,SEL,id,double,long))objc_msgSend)(cat, sel_registerName(\"imageWithName:scaleFactor:deviceIdiom:\"), @\"ClockIconBackgroundSquare\", 2.0, 1);\n"
                "    if (!im) return 3;\n"
                "    CGImageRef cg = ((CGImageRef(*)(id,SEL))objc_msgSend)(im, sel_registerName(\"image\"));\n"
                "    if (!cg) return 4;\n"
                "    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithCGImage:cg];\n"
                "    [[rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}] writeToFile:[NSString stringWithUTF8String:argv[2]] atomically:YES];\n"
                "  }\n"
                "  return 0;\n"
                "}\n"
            )
            r1 = subprocess.run(["clang", "-fobjc-arc", "-framework", "Foundation", "-framework", "AppKit",
                                 str(csrc), "-o", str(cbin)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if r1.returncode == 0:
                r2 = subprocess.run([str(cbin), str(sb_car), str(c2x)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if r2.returncode == 0 and c2x.exists():
                    subprocess.run(["sips", "-z", "60", "60", str(c2x), "--out", str(clk_1x)],
                                   check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    # Also pre-apply Apple's 60x60 AppIconMask squircle so SpringBoard can load
                    # the masked 1x dial directly without re-entering MobileIcons at runtime.
                    mask_1x = mi_fw / "AppIconMask.png"
                    clk_masked = sb_app_dir / "ClockIconBackgroundSquare_masked.png"
                    if clk_1x.exists() and mask_1x.exists():
                        m1x_std = Path(ctmp) / "mask_std.png"
                        subprocess.run(["sips", "-s", "format", "png", str(mask_1x), "--out", str(m1x_std)],
                                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        try:
                            from PIL import Image
                            dial_im = Image.open(clk_1x).convert("RGBA")
                            mask_im = Image.open(m1x_std).convert("RGBA").resize(dial_im.size)
                            dial_im.putalpha(mask_im.split()[3])
                            dial_im.save(clk_masked)
                        except Exception:
                            shutil.copyfile(clk_1x, clk_masked)
                    print("  [assets] extracted 60x60 ClockIconBackgroundSquare(+masked).png from SpringBoard Assets.car")

    apps_dir = root / "Applications"
    # Prune Apple factory hardware diagnostic bundles (DiagnosticsService.app alone
    # carries 43 .appex plugins that add >90s to 1st-boot installd/lsd migration and
    # permanently bloat lsd RAM on 64 MiB DRAM).
    pruned_apps = 0
    if apps_dir.exists():
        for unused_app in (
            "DiagnosticsService.app", "Diagnostics.app", "FieldTest.app",
            "CheckerBoard.app", "PreBoard.app", "Feedback Assistant iOS.app",
            "DemoApp.app", "StoreDemoViewService.app", "SiriViewService.app",
            "AdSheet.app", "iAdOptOut.app", "ScreenSharingViewService.app",
            "CompassCalibrationViewService.app", "DataActivation.app",
            "WebApp1.app", "Magnifier.app", "Bridge.app", "Fitness.app",
            "Health.app", "HealthPrivacyService.app", "Home.app", "HomeUIService.app",
            "WatchListViewService.app", "VideoSubscriberAccountViewService.app",
            "SoftwareUpdateUIService.app", "Print Center.app", "ServerDocuments.app",
            "AACredentialRecoveryDialog.app", "AskPermissionUI.app",
            "FacebookAccountMigrationDialog.app", "TencentWeiboAccountMigrationDialog.app",
            "SLGoogleAuth.app", "SLYahooAuth.app", "HashtagImages.app",
            "iCloud.app", "iCloudDriveApp.app", "Family.app",
            "FindMyFriends.app", "FindMyiPhone.app",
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

    wp_dir = root / "Library/Wallpaper/iPhone"
    wp_src = wp_dir / "050.WWDC2016@2x~iphone.jpg"
    if not wp_src.exists():
        cands = sorted(wp_dir.glob("*@2x~iphone.*"))
        wp_src = cands[0] if cands else wp_src
    if wp_src.exists():
        dst_wp = wp_dir / "050.WWDC2016~iphone.jpg"
        subprocess.run(["sips", "-z", "432", "240", str(wp_src), "--out", str(dst_wp)],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print("  [assets] installed 1x 240x432 WWDC2016 turquoise wave wallpaper")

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
        env["DYLD_INSERT_LIBRARIES"] = "/usr/lib/libn31ui.dylib"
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

    if bt_sk_dylib and bt_sk_dylib.exists():
        shutil.copyfile(bt_sk_dylib, root / "usr/lib/libn31bt_sk.dylib")
        os.chmod(root / "usr/lib/libn31bt_sk.dylib", 0o755)
    if bt_wrap and bt_wrap.exists():
        bt_bin = root / "usr/sbin/BTServer"
        bt_real = root / "usr/sbin/BTServer.real"
        if bt_bin.exists() and not bt_real.exists():
            shutil.move(str(bt_bin), str(bt_real))
        shutil.copyfile(bt_wrap, bt_bin)
        os.chmod(bt_bin, 0o755)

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
                "com.apple.facetime",
            ],
            [
                "com.apple.podcasts",
                "com.apple.iBooks",
                "com.apple.Health",
                "com.apple.news",
                "com.apple.Home",
                "com.apple.tv",
                {
                    "defaultDisplayName": "Extras",
                    "iconLists": [[
                        "com.apple.tips",
                        "com.apple.Bridge",
                        "com.apple.mobileme.fmf1",
                        "com.apple.mobileme.fmip1",
                        "com.apple.mobilephone",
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

    # 7b. Prune heavy TV-Provider & Accessibility XPC services that OOM-crash Settings
    # or stall SpringBoard boot for 30s on 64 MiB DRAM.
    for rel in (
        "System/Library/PreferenceBundles/VideoSubscriberAccountSettings.bundle",
        "System/Library/PreferenceBundles/VideoSubscriberAccountDeveloperSettings.bundle",
        "System/Library/Frameworks/VideoSubscriberAccount.framework/XPCServices",
        "System/Library/Frameworks/VideoSubscriberAccount.framework/Support/VideoSubscriberAccountBulletind",
        "System/Library/PrivateFrameworks/AccessibilityUtilities.framework/XPCServices",
    ):
        p = root / rel
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        elif p.is_file():
            p.unlink(missing_ok=True)

    # 7. SpringBoard user prefs + iOS 10 FinishedSetup (PurpleBuddy bypass) + full HW blur & motion enabled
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
        "ReduceMotionEnabled": False,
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
        "SetupVersion": 10,
    }
    pb_local = {
        "LocationServices4Presented": True,
        "CloudConfigPresented": True,
        "ShouldRunKeychainSyncMiniBuddy": False,
        "ShouldRunMesaMiniBuddy": False,
    }
    (mob_prefs / "com.apple.purplebuddy.plist").write_bytes(plistlib.dumps(pb_prefs, fmt=plistlib.FMT_BINARY))
    (mob_prefs / "com.apple.purplebuddy.notbackedup.plist").write_bytes(plistlib.dumps(pb_local, fmt=plistlib.FMT_BINARY))
    loc_off = plistlib.dumps({
        "LocationServicesEnabledIn8.0": 0,
        "LocationServicesEnabledIn9.0": 0,
        "LocationServicesEnabledIn10.0": 0,
    }, fmt=plistlib.FMT_BINARY)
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
        "ConfigurationWasApplied": True,
        "IsSupervised": False,
        "SkipSetup": [
            "WiFi", "Location", "Restore", "AppleID", "TOS", "Passcode",
            "Siri", "Diagnostics", "TouchID", "DisplayTone", "Privacy",
            "Android", "Payment", "Zoom", "OnBoarding", "WatchMigration",
            "HomeButtonSensitivity", "iMessageAndFaceTime",
        ],
    }, fmt=plistlib.FMT_BINARY))

    # 8. Patch dyld_shared_cache_armv7s (OpenGLES GLI + TCC + CoreBrightness + HDR + DataMigration)
    dsc_path = root / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7s"
    patch_binary(dsc_path, DYLD_CACHE_PATCHES)

    # 9. Patch mobileactivationd + generate Activation / Lockdown keys
    ma_path = root / "usr/libexec/mobileactivationd"
    if ma_path.exists():
        patch_binary(ma_path, MOBILEACTIVATIOND_PATCHES)

    lock_dir = root / "private/var/root/Library/Lockdown"
    lock_dir.mkdir(parents=True, exist_ok=True)
    priv_pem = lock_dir / "device_private_key.pem"
    pub_pem = lock_dir / "device_public_key.pem"
    run(["openssl", "genrsa", "-traditional", "-out", priv_pem, "2048"])
    run(["openssl", "rsa", "-in", priv_pem, "-pubout", "-out", pub_pem])
    os.chmod(priv_pem, 0o600)
    os.chmod(pub_pem, 0o644)

    (lock_dir / "data_ark.plist").write_bytes(plistlib.dumps({
        "-ActivationState": "Activated",
        "-ActivationStateAcknowledged": True,
        "-BrickState": False,
        "-DeviceName": "iPod nano",
        "-HardwareModel": "N42AP",
        "-ProductType": "iPhone5,2",
        "-ProductVersion": "10.3.4",
        "-BuildVersion": "14G61",
        "-DeviceClass": "iPhone",
        "-HasSiDP": False,
        "-PasswordProtected": False,
        "-TimeIntervalSince1970": 1795400000.0,
        "-UniqueDeviceID": "0000000000000000000000000000000000003107",
        "-WiFiAddress": "00:1e:c2:31:07:02",
        "-BluetoothAddress": "00:1e:c2:31:07:01",
    }, fmt=plistlib.FMT_BINARY))
    (lock_dir / "activation_records").mkdir(parents=True, exist_ok=True)

    # 10. Install BCM2076B1 Bluetooth firmware + n31_bluetool + SC preferences
    fw_dir = root / "usr/share/firmware/bluetooth"
    fw_dir.mkdir(parents=True, exist_ok=True)
    if (not patchram_hcd or not Path(patchram_hcd).is_file()) and (BUILD / "firmware/bcm2076b1_patchram.hcd").is_file():
        patchram_hcd = BUILD / "firmware/bcm2076b1_patchram.hcd"
    if patchram_hcd and Path(patchram_hcd).is_file():
        shutil.copyfile(patchram_hcd, fw_dir / "bcm2076b1_patchram.hcd")
    else:
        print("  [note] bcm2076b1_patchram.hcd not present; Bluetooth hardware firmware skipped")
    shutil.copyfile(bluetool_bin, root / "usr/sbin/BlueTool")
    os.chmod(root / "usr/sbin/BlueTool", 0o755)
    bt_pref_bytes = plistlib.dumps({"ControllerPowerState": 1, "Discoverable": 1}, fmt=plistlib.FMT_XML)
    sc_prefs_bytes = plistlib.dumps({
        "CurrentSet": "/Sets/0",
        "NetworkServices": {
            "0": {
                "DNS": {"ServerAddresses": ["8.8.8.8", "1.1.1.1"]},
                "IPv4": {"ConfigMethod": "DHCP"},
                "Interface": {"DeviceName": "en0", "Hardware": "Ethernet", "Type": "Ethernet", "UserDefinedName": "Bluetooth PAN"},
                "UserDefinedName": "Bluetooth PAN",
            }
        },
        "Sets": {
            "0": {
                "Network": {
                    "Global": {"IPv4": {"ServiceOrder": ["0"]}},
                    "Interface": {"en0": {}},
                    "Service": {"0": {"__LINK__": "/NetworkServices/0"}},
                },
                "UserDefinedName": "Automatic",
            }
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

    # 11. Standard writable directories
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

    # 12. Remove Setup.app so PurpleBuddy never blocks Home Screen
    setup_app = root / "Applications/Setup.app"
    if setup_app.exists():
        shutil.rmtree(setup_app)
        print("  [setup] removed Setup.app (PurpleBuddy bypassed)")

    # 13. Prune heavy on-demand XPC services & iPhone-only SpringBoard/BulletinBoard plugins
    #     (frees ~10 MiB dirty RAM on 64 MiB N31)
    for xpc_rel in (
        "System/Library/PrivateFrameworks/Accessibility.framework/Frameworks/AccessibilityUI.framework/XPCServices/com.apple.accessibility.AccessibilityUIServer.xpc",
        "System/Library/PrivateFrameworks/IMDPersistence.framework/XPCServices/IMDPersistenceAgent.xpc",
    ):
        xp = root / xpc_rel
        if xp.exists():
            shutil.rmtree(xp)
            print(f"  [xpc] pruned {xp.name}")

    for pdir_rel in (
        "System/Library/BulletinBoardPlugins",
        "System/Library/SpringBoardPlugins",
    ):
        pdir = root / pdir_rel
        if pdir.exists():
            pruned = 0
            for item in list(pdir.iterdir()):
                if item.is_dir():
                    shutil.rmtree(item)
                else:
                    item.unlink()
                pruned += 1
            print(f"  [plugins] pruned {pruned} bundles from {pdir_rel}")

    # 14. Patch xpcd_cache.dylib (all 3 fat slices + exact __xpcd_cache section size update)
    xpcd_path = root / "System/Library/Caches/com.apple.xpcd/xpcd_cache.dylib"
    if xpcd_path.exists():
        data = bytearray(xpcd_path.read_bytes())
        magic, nfat = struct.unpack_from(">II", data, 0)
        if magic == 0xCAFEBABE:
            slices = 0
            for i in range(nfat):
                _, _, foff, fsz, _ = struct.unpack_from(">5I", data, 8 + i * 20)
                is64 = (struct.unpack_from("<I", data, foff)[0] == 0xFEEDFACF)
                ncmds = struct.unpack_from("<I", data, foff + 16)[0]
                off = foff + (32 if is64 else 28)
                for _ in range(ncmds):
                    cmd, cmdsz = struct.unpack_from("<II", data, off)
                    if (is64 and cmd == 0x19) or (not is64 and cmd == 0x1):
                        nsects = struct.unpack_from("<I", data, off + (64 if is64 else 48))[0]
                        soff = off + (72 if is64 else 56)
                        for _ in range(nsects):
                            sname = data[soff:soff + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                            if sname == "__xpcd_cache":
                                sec_sz = struct.unpack_from("<Q" if is64 else "<I", data, soff + (40 if is64 else 36))[0]
                                sec_off = struct.unpack_from("<I", data, soff + (48 if is64 else 40))[0]
                                xp = plistlib.loads(bytes(data[foff + sec_off : foff + sec_off + sec_sz]))
                                new_ld = {}
                                for pl_file in sorted(ld_dir.glob("*.plist")):
                                    key = f"/System/Library/LaunchDaemons/{pl_file.name}"
                                    new_ld[key] = plistlib.loads(pl_file.read_bytes())
                                sb_key = "/System/Library/LaunchDaemons/com.apple.SpringBoard.plist"
                                if sb_key in new_ld:
                                    new_ld[sb_key]["ProgramArguments"] = ["/usr/libexec/n31_sb_wrap"]
                                    new_ld[sb_key].pop("Program", None)
                                xp["LaunchDaemons"] = new_ld
                                patched = plistlib.dumps(xp, fmt=plistlib.FMT_BINARY)
                                max_sz = fsz - sec_off
                                assert len(patched) <= max_sz
                                data[foff + sec_off : foff + sec_off + len(patched)] = patched
                                if len(patched) < sec_sz:
                                    data[foff + sec_off + len(patched) : foff + sec_off + sec_sz] = b"\x00" * (sec_sz - len(patched))
                                struct.pack_into("<Q" if is64 else "<I", data, soff + (40 if is64 else 36), len(patched))
                                slices += 1
                            soff += (80 if is64 else 68)
                    off += cmdsz
            xpcd_path.write_bytes(data)
            os.chmod(xpcd_path, 0o644)
            print(f"  [xpcd] patched xpcd_cache.dylib ({slices} slices, {len(KEPT_LAUNCH_DAEMONS)} daemons)")

    n31_media_sync.configure_sync_and_media(root, 10)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ipsw", type=Path,
                    default=default_ipsw_path(REPO, "iPhone_4.0_32bit_10.3.4_14G61_Restore.ipsw"),
                    help="Path to iPhone_4.0_32bit_10.3.4_14G61_Restore.ipsw")
    ap.add_argument("--decrypted-dmg", type=Path, default=None,
                    help="Optional pre-extracted iOS 10.3.4 (iPhone5,2 14G61) unencrypted rootfs DMG")
    ap.add_argument("--ios421-dsc", type=Path, default=None,
                    help="Path to iOS 4.2.1 dyld_shared_cache_armv6 (if build/MBXGLEngine not yet built)")
    ap.add_argument("--out", type=Path, default=BUILD / "ios1034_clean.img",
                    help="Output raw Case-sensitive Journaled HFS+ image")
    ap.add_argument("--size-mb", type=int, default=3400,
                    help="Target image size in MiB (default: 3400)")
    ap.add_argument("--skip-lockscreen", action="store_true", help="Set SBDontLockEver=true (also configurable in Settings -> Advanced)")
    ap.add_argument("--keep-lockscreen", action="store_true", default=True)
    ap.add_argument("--patchram", type=Path, default=N31 / "firmware/bcm2076b1_patchram.hcd")
    ap.add_argument("--ld-wrapper", type=Path,
                    default=N31 / "tools/ld_wrapper.sh")
    args = ap.parse_args()

    bluetool_bin = ensure_bluetool(args.ld_wrapper)
    bt_sk_dylib = ensure_bt_sk_shim(args.ld_wrapper)
    mbx_hw_bin = ensure_mbxglengine(args.ios421_dsc)
    gles2_wrap_bin = ensure_gles2_wrapper(args.ld_wrapper)
    ui_dylib = ensure_ui_tweak(args.ld_wrapper)
    sb_wrap = ensure_exec_wrapper(
        args.ld_wrapper, "sb_wrap_ios10",
        "/System/Library/CoreServices/SpringBoard.app/SpringBoard",
        ["DYLD_INSERT_LIBRARIES=/usr/lib/libn31ui.dylib", "CA_DISABLE_DIRTY_REGIONS=1"],
    )
    bb_wrap = ensure_exec_wrapper(
        args.ld_wrapper, "bb_wrap_ios10",
        "/usr/libexec/backboardd.real",
        ["DYLD_INSERT_LIBRARIES=/usr/lib/libn31ui.dylib",
         "CA_DISABLE_DIRTY_REGIONS=1", "CA_ENABLE_OGL=1", "CA_AUTO_ENABLE_OGL=1", "CA_ENABLE_TILING=0"],
    )
    bt_wrap = ensure_exec_wrapper(
        args.ld_wrapper, "bt_wrap_ios10",
        "/usr/sbin/BTServer.real",
        ["DYLD_INSERT_LIBRARIES=/usr/lib/libn31bt_sk.dylib", "DYLD_FORCE_FLAT_NAMESPACE=1"],
    )

    args.out = args.out.resolve()
    args.out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="n31_ios1034_") as tmp:
        tmp_dir = Path(tmp)
        src_mnt = tmp_dir / "mnt_src"
        dst_mnt = tmp_dir / "mnt_dst"
        src_mnt.mkdir()
        dst_mnt.mkdir()

        if args.decrypted_dmg and args.decrypted_dmg.exists():
            dec_dmg = args.decrypted_dmg
            print(f"[1/6] Using unencrypted iOS 10.3.4 rootfs DMG: {dec_dmg}")
        else:
            ipsw = ensure_ipsw(args.ipsw, IPSW_URL)
            dec_dmg = tmp_dir / ROOTFS_DMG_NAME
            print(f"[1/6] Extracting unencrypted {ROOTFS_DMG_NAME} from {ipsw}...")
            with zipfile.ZipFile(ipsw, "r") as zf:
                with zf.open(ROOTFS_DMG_NAME) as src, open(dec_dmg, "wb") as dst:
                    shutil.copyfileobj(src, dst, 4 * 1024 * 1024)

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
            run(["newfs_hfs", "-s", "-v", "Whitetail14G61.N31", dst_dev])
            run(["mount", "-t", "hfs", "-o", "nobrowse", dst_dev, dst_mnt])

            att_out = subprocess.check_output(
                ["hdiutil", "attach", "-readonly", "-nobrowse", "-noverify", "-mountpoint", str(src_mnt), str(dec_dmg)],
                text=True,
            )
            src_dev = att_out.splitlines()[0].split()[0]

            print("[3/6] Copying iOS 10.3.4 rootfs via ditto (--nohfsCompression)...")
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
                bt_sk_dylib=bt_sk_dylib, bt_wrap=bt_wrap,
                keep_lockscreen=args.keep_lockscreen and not getattr(args, "skip_lockscreen", False),
            )

            print("[5/6] Unmounting and fixing HFS+ catalog UID/GID owners...")
            run(["sync"])
            run(["umount", dst_mnt])
            run(["hdiutil", "detach", dst_dev])
            dst_dev = None

            run([sys.executable, N31 / "tools/hfs_fix_owners.py", args.out])

            print("[6/6] Repairing hard-link chains, enabling HFS+ Journaling, and verifying fsck_hfs...")
            dst_dev = subprocess.check_output(
                ["hdiutil", "attach", "-nomount", "-imagekey", "diskimage-class=CRawDiskImage", str(args.out)],
                text=True,
            ).strip().split()[0]
            subprocess.run(["fsck_hfs", "-fy", dst_dev], check=False)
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
                subprocess.run(["umount", "-f", dst_mnt], check=False)
                subprocess.run(["hdiutil", "detach", "-force", dst_dev], check=False)

    print(f"\nDONE! Reproducible GPU-accelerated iOS 10.3.4 rootfs image ready: {args.out}")


if __name__ == "__main__":
    main()
