#!/usr/bin/env python3
"""
Reproducible iOS 6.1.6 (10B500, ARMv7) Hybrid RootFS Image Builder for iPod nano 7G (N31).

Combines iPhone 3GS (iPhone2,1 1x assets/frameworks) + iPod touch 4G (iPod4,1 N81AP iPod
capabilities, with hidpi/camera/FaceTime stripped) for native 1x 240x432 iPod UX, with
PowerVR MBX Lite GPU acceleration:
  - Patches iOS 6.1.6 OpenGLES "/GLEngine.bundle/GLEngine" -> "/MBXGLEngine.bundle/MBXGL"
  - Installs standalone MBXGLEngine_hw + libn31gles2.dylib (GLI -> GLES2-on-MBX HW wrapper)
  - Configures backboardd + SpringBoard for OGL HW rendering and 240x432 3x3 layout
  - Bypasses Setup.app (PurpleBuddy) and prunes unused LaunchDaemons for 64 MiB DRAM
  - Installs libn31ui.dylib, n31_bluetool + BCM2076B1 PatchRAM, en0 DHCP Bluetooth PAN

Usage:
    python3 n31/tools/build_ios6_rootfs.py \
        --decrypted-3gs-dmg /tmp/ios616_3gs_dec.dmg \
        --decrypted-ipod4-dmg /tmp/ios616_ipod4_dec.dmg \
        --out /tmp/ios616_clean.img \
        [--size-mb 1400]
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
import subprocess
import sys
import tempfile
import zipfile

N31 = Path(__file__).resolve().parent.parent
REPO = N31.parent
BUILD = REPO / "build"

IPSW_3GS_URL = "https://secure-appldnld.apple.com/iOS6.1/091-3457.20140221.Btt3e/iPhone2,1_6.1.6_10B500_Restore.ipsw"
ROOTFS_3GS_DMG_NAME = "048-2955-001.dmg"
ROOTFS_3GS_VFDECRYPT_KEY = (
    "7ab6f9149d78ade9b6900740a8312d6f81bf75be6688e72d9048fdf1ec0f231e1e6c3705"
)
IPSW_IPOD4_URL = "https://secure-appldnld.apple.com/iOS6.1/031-3211.20140221.Placef/iPod4,1_6.1.6_10B500_Restore.ipsw"
ROOTFS_IPOD4_DMG_NAME = "058-2543-001.dmg"
ROOTFS_IPOD4_VFDECRYPT_KEY = (
    "7fc7156c452e9c6d05983c5286c2ffd51a305c4bd61a7a5161a567b3b5ef88e1ff786ee9"
)

KEPT_LAUNCH_DAEMONS = {
    "com.apple.BTServer.plist",
    "com.apple.BlueTool.plist",
    "com.apple.SCHelper-embedded.plist",
    "com.apple.SpringBoard.plist",
    "com.apple.UIKit.pasteboardd.plist",
    "com.apple.assetsd.plist",
    "com.apple.backboardd.plist",
    "com.apple.calaccessd.plist",
    "com.apple.configd.plist",
    "com.apple.distnoted.xpc.daemon.plist",
    "com.apple.lsd.plist",
    "com.apple.mDNSResponder.plist",
    "com.apple.mDNSResponderHelper.plist",
    "com.apple.mediaremoted.plist",
    "com.apple.mediaserverd.plist",
    "com.apple.mobile.assertion_agent.plist",
    "com.apple.mobile.installd.plist",
    "com.apple.mobile.keybagd.plist",
    "com.apple.mobile.lockdown.plist",
    "com.apple.mobilecheckpoint.checkpointd.plist",
    "com.apple.notifyd.plist",
    "com.apple.powerd.plist",
    "com.apple.securityd.plist",
    "com.apple.syslogd.plist",
    "com.apple.tccd.plist",
    "com.apple.xpcd.plist",
}

# Verified binary patches for iPhone2,1 6.1.6 (10B500) dyld_shared_cache_armv7
DYLD_CACHE_PATCHES = [
    # Redirect OpenGLES.framework GLI loader from "/GLEngine.bundle/GLEngine" to "/MBXGLEngine.bundle/MBXGL"
    (0x025959A5, b"/GLEngine.bundle/GLEngine", b"/MBXGLEngine.bundle/MBXGL",
     "OpenGLES GLI loader -> /MBXGLEngine.bundle/MBXGL"),
    # Force Apple SW AAC/MP3/ALAC/HE-AAC codecs (no IOAudio2Transformer HW DSP)
    (0x00A3B884, bytes.fromhex("01464a1e"), bytes.fromhex("00207047"),
     "AudioCodecs AudioCodecHWCodecLookup::Lookup -> NULL"),
]

# Verified activation bypass for iPhone2,1 6.1.6 (10B500) /usr/libexec/lockdownd:
# Force dealwith_activation() check helper (0x1cb48, file off 0x1bb48) to return 1 (Activated)
LOCKDOWND_PATCHES = [
    (0x1bb48, bytes.fromhex("90b548f2"), bytes.fromhex("01207047"),
     "lockdownd dealwith_activation -> movs r0, #1; bx lr (Activated)"),
]

# Verified code-signing bypass for iPhone2,1 6.1.6 (10B500) /usr/libexec/installd:
# Replace blx _MISValidateSignatureAndCopyInfo (0x11470, file off 0x10470) with movs r0, #0; nop
INSTALLD_PATCHES = [
    (0x10470, bytes.fromhex("5bf0e4eb"), bytes.fromhex("002000bf"),
     "installd _MISValidateSignatureAndCopyInfo -> movs r0, #0; nop"),
]

# Map N72AP board compatible string to N81 (iPod touch 4G) in VirtualAudio.plugin so
# mediaserverd uses full playback + wired/built-in mic + BT A2DP/SCO routing instead of UnknownProduct
VIRTUALAUDIO_PATCHES = [
    (0x20d3d6, b"N81\x00", b"N72\x00",
     "VirtualAudio product table N81 -> N72 (full iPod touch audio/mic/BT routing)"),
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
    sdk = N31 / "sdk/armv6"
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["clang", "-target", "armv6-apple-ios4.0", "-O2", "-fno-stack-protector", "-c", src, "-o", obj])
        run([ld_wrapper, "-arch", "armv6", "-iphoneos_version_min", "4.0", "-e", "__start", obj, sdk / "libSystem.B.dylib", "-o", out])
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
    """Compile a tiny nostdlib ARM execve wrapper that preserves PID, argv[0], and launchd FDs
    while injecting EnvironmentVariables that iOS 6+ launchd ignores from LaunchDaemon plists."""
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


def apply_n31_patches(root: Path, n81_plist_bytes: bytes, bluetool_bin: Path,
                      patchram_hcd: Path, mbx_hw_bin: Path, gles2_wrap_bin: Path,
                      ui_dylib: Path, sb_wrap: Path, bb_wrap: Path,
                      keep_lockscreen: bool = False):
    print("[4/6] Applying N31 iOS 6.1.6 (10B500) hybrid GPU-accelerated rootfs patches...")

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
    # (iOS 6 launchd ignores EnvironmentVariables in LaunchDaemons plists!)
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
    shutil.copyfile(bb_wrap, bb_bin)
    os.chmod(bb_bin, 0o755)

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

    # 6. Hybrid 1x iPod SpringBoard capabilities (N81AP iPod base with hidpi/cameras stripped)
    n81 = plistlib.loads(n81_plist_bytes)
    caps = n81.setdefault("capabilities", {})
    for drop_key in (
        "hidpi", "front-facing-camera", "still-camera", "video-camera",
        "hd-video-capture", "720p", "camera-flash", "venice", "displayport",
        "gyroscope", "telephony", "sms", "mms", "gps", "magnetometer",
        "ringer-switch", "proximity-sensor", "auto-focus-camera",
    ):
        caps.pop(drop_key, None)
    caps["armv6"] = True
    caps["armv7"] = True
    caps["opengles-1"] = True
    caps["opengles-2"] = True
    caps["multitasking"] = True
    caps["homescreen-wallpaper"] = True
    caps["device-name"] = "iPod"
    caps["marketing-name"] = "iPod touch"
    default_istate = {
        "buttonBar": [
            "com.apple.mobileipod",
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
                "com.apple.Shoebox",
                "com.apple.stocks",
                "com.apple.MobileStore",
                "com.apple.AppStore",
                "com.apple.gamecenter",
            ],
            [
                {"displayName": "Newsstand", "listType": "newsstand", "iconLists": [[]]},
            ],
        ],
    }
    n81["iconState"] = default_istate
    n81["iconState2"] = default_istate
    raw_caps = plistlib.dumps(n81, fmt=plistlib.FMT_BINARY)
    for dst_name in ("N81AP.plist", "N88AP.plist", "N18AP.plist", "N72AP.plist", "N31AP.plist"):
        (root / "System/Library/CoreServices/SpringBoard.app" / dst_name).write_bytes(raw_caps)

    # 7. SpringBoard user prefs + PurpleBuddy (Setup.app) bypass
    mob_prefs = root / "private/var/mobile/Library/Preferences"
    mob_prefs.mkdir(parents=True, exist_ok=True)
    sb_user = {
        "SBAutoLockTime": -1,
        "SBDidShowReorderText": True,
        "SBDontLockAfterCrash": True,
        "SBPlatformName": "N81AP",
        "SBFakeCarrier": "iPod",
    }
    if not keep_lockscreen:
        sb_user["SBDontLockEver"] = True
    (mob_prefs / "com.apple.springboard.plist").write_bytes(plistlib.dumps(sb_user, fmt=plistlib.FMT_BINARY))

    pb_prefs = {
        "SetupDone": True,
        "SetupFinishedAllSteps": True,
        "SetupState": "SetupDone",
        "SetupVersion": 4,
        "SetupLastExit": "SetupDone",
    }
    pb_raw = plistlib.dumps(pb_prefs, fmt=plistlib.FMT_BINARY)
    (mob_prefs / "com.apple.purplebuddy.plist").write_bytes(pb_raw)
    (mob_prefs / "com.apple.purplebuddy.notbackedup.plist").write_bytes(pb_raw)

    # 8. Patch dyld_shared_cache_armv7 for GLI -> MBXGLEngine.bundle/MBXGL + lockdownd activation
    dyld_cache = root / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7"
    if dyld_cache.exists():
        patch_binary(dyld_cache, DYLD_CACHE_PATCHES)
    lockdownd_bin = root / "usr/libexec/lockdownd"
    if lockdownd_bin.exists():
        patch_binary(lockdownd_bin, LOCKDOWND_PATCHES)
    installd_bin = root / "usr/libexec/installd"
    if installd_bin.exists():
        patch_binary(installd_bin, INSTALLD_PATCHES)
    va_bin = root / "Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio"
    if va_bin.exists():
        patch_binary(va_bin, VIRTUALAUDIO_PATCHES)

    # 8b. MediaToolbox & Audio Tunings N72/N31 -> N88 symlinks so mediaserverd finds audio/video config plists
    for base_rel in ("System/Library/Frameworks/MediaToolbox.framework", "Library/Audio/Tunings"):
        bdir = root / base_rel
        if (bdir / "N88").is_dir():
            for alias in ("N72", "N31"):
                lp = bdir / alias
                if not lp.exists() and not lp.is_symlink():
                    os.symlink("N88", lp)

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

    # 10. Bluetooth: N31 BlueTool XPC service + BCM2076B1 PatchRAM + SystemConfiguration en0 DHCP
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

    bttool_ld = ld_dir / "com.apple.BlueTool.plist"
    bttool_ld.write_bytes(plistlib.dumps({
        "Label": "com.apple.BlueTool",
        "ProgramArguments": ["/usr/sbin/BlueTool"],
        "MachServices": {"com.apple.BlueTool": True},
        "UserName": "root",
        "EnableTransactions": False,
        "ThrottleInterval": 5,
        "StandardOutPath": "/var/tmp/bluetool_stdio.log",
        "StandardErrorPath": "/var/tmp/bluetool_stdio.log",
    }, fmt=plistlib.FMT_BINARY))

    bts_ld = ld_dir / "com.apple.BTServer.plist"
    if bts_ld.exists():
        bts = plistlib.loads(bts_ld.read_bytes())
        bts["Disabled"] = False
        bts["RunAtLoad"] = True
        bts.pop("OnDemand", None)
        bts["KeepAlive"] = True
        bts["EnableTransactions"] = False
        jp = dict(bts.get("JetsamProperties", {}))
        jp["JetsamPriority"] = 10
        jp["JetsamMemoryLimit"] = max(int(jp.get("JetsamMemoryLimit", 0)), 12288)
        bts["JetsamProperties"] = jp
        bts_ld.write_bytes(plistlib.dumps(bts, fmt=plistlib.FMT_BINARY))

    mdns_ld = ld_dir / "com.apple.mDNSResponder.plist"
    if mdns_ld.exists():
        md = plistlib.loads(mdns_ld.read_bytes())
        md["OnDemand"] = True
        md["EnableTransactions"] = True
        md["JetsamProperties"] = {"JetsamPriority": 5, "JetsamMemoryLimit": 2048}
        mdns_ld.write_bytes(plistlib.dumps(md, fmt=plistlib.FMT_BINARY))

    # 10b. 64 MiB DRAM optimization: make non-critical daemons OnDemand / Jetsam-idle-exitable
    # so clean dyld_shared_cache page cache gets ~20 MiB more headroom for fast app launches!
    # Keep lockdownd, checkpointd, and keybagd healthy so Finder sync & BT pairing never hang.
    for low_pri_name, mem_lim in (
        ("com.apple.assetsd.plist", 6144),
        ("com.apple.calaccessd.plist", 4096),
        ("com.apple.tccd.plist", 3072),
        ("com.apple.mediaremoted.plist", 3072),
        ("com.apple.mobile.keybagd.plist", 8192),
    ):
        lp_ld = ld_dir / low_pri_name
        if lp_ld.exists():
            ap = plistlib.loads(lp_ld.read_bytes())
            ap.pop("KeepAlive", None)
            ap["RunAtLoad"] = False
            ap["OnDemand"] = True
            ap["EnableTransactions"] = True
            jp = dict(ap.get("JetsamProperties", {}))
            jp["JetsamPriority"] = 5
            jp["JetsamMemoryLimit"] = mem_lim
            ap["JetsamProperties"] = jp
            lp_ld.write_bytes(plistlib.dumps(ap, fmt=plistlib.FMT_BINARY))

    bt_dbg_bytes = plistlib.dumps({
        "netConsumer": {"ServiceSettings": "TRUE"},
        "a2dp": {"ServiceSettings": "TRUE"},
        "avrcp": {"ServiceSettings": "TRUE"},
        "hid": {"ServiceSettings": "TRUE"},
    }, fmt=plistlib.FMT_BINARY)
    for dbg_dir in (root / "private/var/root/Library/Preferences", root / "Library/Preferences"):
        dbg_dir.mkdir(parents=True, exist_ok=True)
        (dbg_dir / "com.apple.MobileBluetooth.debug.plist").write_bytes(bt_dbg_bytes)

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

    # 11. Celestial & AVFoundation N31 / N72 / N81 -> N88 symlinks
    for fw in ("PrivateFrameworks/Celestial.framework", "Frameworks/AVFoundation.framework"):
        base = root / "System/Library" / fw
        if (base / "N88").exists():
            for alias in ("N81", "N72", "N31"):
                lnk = base / alias
                if not lnk.exists() and not lnk.is_symlink():
                    os.symlink("N88", lnk)

    # 12. Prevent MobileMail from auto-launching / staying resident in 64 MiB DRAM
    mail_info = root / "Applications/MobileMail.app/Info.plist"
    if mail_info.exists():
        mi = plistlib.loads(mail_info.read_bytes())
        mi["UIApplicationExitsOnSuspend"] = True
        mi.pop("UIBackgroundModes", None)
        mail_info.write_bytes(plistlib.dumps(mi, fmt=plistlib.FMT_BINARY))

    # 13. Standard writable directories
    for d in (
        "private/var/mobile/Applications",
        "private/var/mobile/Library/Preferences",
        "private/var/mobile/Library/TCC",
        "private/var/mobile/Library/Caches",
        "private/var/mobile/Library/Calendar",
        "private/var/mobile/Library/Notes",
        "private/var/mobile/Library/AddressBook",
        "private/var/mobile/Media/DCIM/100APPLE",
        "private/var/mobile/Media/Photos",
        "private/var/mobile/Media/PhotoData/Changes",
        "private/var/mobile/Media/PhotoData/MISC",
        "private/var/mobile/Media/PhotoData/Thumbnails",
        "private/var/mobile/Media/PhotoData/Sync",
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

    # 14. Fix iOS 6.1.6 CGFontCache: 3GS ships _UH_Helvetica*.ttc (CGFontCacheU.plist),
    # while non-hidpi N81AP loads CGFontCache.plist which references missing _H_Helvetica*.ttc!
    fonts_dir = root / "System/Library/Fonts"
    if (fonts_dir / "CGFontCacheU.plist").exists():
        shutil.copyfile(fonts_dir / "CGFontCacheU.plist", fonts_dir / "CGFontCache.plist")
    cache_dir = fonts_dir / "Cache"
    for uh in cache_dir.glob("_UH_*"):
        h_link = cache_dir / ("_H_" + uh.name[4:])
        if not h_link.exists():
            os.symlink(uh.name, h_link)

    # 15. Remove Setup.app so PurpleBuddy never blocks Home Screen
    setup_app = root / "Applications/Setup.app"
    if setup_app.exists():
        shutil.rmtree(setup_app)
        print("  [setup] removed Setup.app (PurpleBuddy bypassed)")

    n31_media_sync.configure_sync_and_media(root, 6)


def ensure_vfdecrypt() -> Path:
    BUILD.mkdir(parents=True, exist_ok=True)
    out = BUILD / "vfdecrypt"
    src = N31 / "tools/vfdecrypt.c"
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["cc", "-O2", src, "-o", out])
    return out


def extract_and_decrypt(ipsw: Path, dmg_name: str, key: str, tmp_dir: Path, out_name: str) -> Path:
    vfdec = ensure_vfdecrypt()
    enc_dmg = tmp_dir / dmg_name
    dec_dmg = tmp_dir / out_name
    print(f"  [decrypt] {dmg_name} from {ipsw.name}...")
    with zipfile.ZipFile(ipsw, "r") as zf:
        with zf.open(dmg_name) as src, open(enc_dmg, "wb") as dst:
            shutil.copyfileobj(src, dst, 4 * 1024 * 1024)
    run([vfdec, enc_dmg, dec_dmg, key])
    enc_dmg.unlink(missing_ok=True)
    return dec_dmg


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ipsw-3gs", type=Path,
                    default=default_ipsw_path(REPO, "iPhone2,1_6.1.6_10B500_Restore.ipsw"),
                    help="Path to iPhone2,1_6.1.6_10B500_Restore.ipsw")
    ap.add_argument("--ipsw-ipod4", type=Path,
                    default=default_ipsw_path(REPO, "iPod4,1_6.1.6_10B500_Restore.ipsw"),
                    help="Path to iPod4,1_6.1.6_10B500_Restore.ipsw")
    ap.add_argument("--decrypted-3gs-dmg", type=Path, default=None,
                    help="Optional pre-decrypted iOS 6.1.6 iPhone 3GS (iPhone2,1 10B500) 1x rootfs DMG")
    ap.add_argument("--decrypted-ipod4-dmg", type=Path, default=None,
                    help="Optional pre-decrypted iOS 6.1.6 iPod touch 4G (iPod4,1 10B500) rootfs DMG")
    ap.add_argument("--ios421-dsc", type=Path, default=None,
                    help="Path to iOS 4.2.1 dyld_shared_cache_armv6 (if build/MBXGLEngine not yet built)")
    ap.add_argument("--out", type=Path, default=BUILD / "n31_ios6_root.hfs",
                    help="Output raw Case-sensitive Journaled HFS+ image")
    ap.add_argument("--size-mb", type=int, default=1750,
                    help="Target image size in MiB (default: 1750, keeps >250 MiB free for Voice Memos)")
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
        args.ld_wrapper, "sb_wrap_ios6",
        "/System/Library/CoreServices/SpringBoard.app/SpringBoard.real",
        ["DYLD_INSERT_LIBRARIES=/usr/lib/libn31ui.dylib", "CA_DISABLE_DIRTY_REGIONS=1"],
    )
    bb_wrap = ensure_exec_wrapper(
        args.ld_wrapper, "bb_wrap_ios6",
        "/usr/libexec/backboardd.real",
        ["CA_DISABLE_DIRTY_REGIONS=1", "CA_ENABLE_OGL=1", "CA_AUTO_ENABLE_OGL=1", "CA_ENABLE_TILING=0"],
    )

    args.out = args.out.resolve()
    args.out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="n31_ios616_") as tmp:
        tmp_dir = Path(tmp)
        src3_mnt = tmp_dir / "mnt_3gs"
        src4_mnt = tmp_dir / "mnt_ipod4"
        dst_mnt = tmp_dir / "mnt_dst"
        src3_mnt.mkdir()
        src4_mnt.mkdir()
        dst_mnt.mkdir()

        if args.decrypted_ipod4_dmg and args.decrypted_ipod4_dmg.exists():
            dec_ipod4 = args.decrypted_ipod4_dmg
        else:
            ipsw_ipod4 = ensure_ipsw(args.ipsw_ipod4, IPSW_IPOD4_URL)
            dec_ipod4 = extract_and_decrypt(
                ipsw_ipod4, ROOTFS_IPOD4_DMG_NAME, ROOTFS_IPOD4_VFDECRYPT_KEY, tmp_dir, "ipod4_dec.dmg"
            )

        if args.decrypted_3gs_dmg and args.decrypted_3gs_dmg.exists():
            dec_3gs = args.decrypted_3gs_dmg
        else:
            ipsw_3gs = ensure_ipsw(args.ipsw_3gs, IPSW_3GS_URL)
            dec_3gs = extract_and_decrypt(
                ipsw_3gs, ROOTFS_3GS_DMG_NAME, ROOTFS_3GS_VFDECRYPT_KEY, tmp_dir, "3gs_dec.dmg"
            )

        print(f"[1/6] Reading N81AP.plist from iPod touch 4G DMG: {dec_ipod4}")
        run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", src4_mnt, dec_ipod4])
        try:
            n81_plist_bytes = (src4_mnt / "System/Library/CoreServices/SpringBoard.app/N81AP.plist").read_bytes()
        finally:
            subprocess.run(["hdiutil", "detach", str(src4_mnt)], check=False)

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
            run(["newfs_hfs", "-s", "-b", "4096", "-v", "N31_iOS616", dev_out])
            run(["mount", "-t", "hfs", "-o", "nobrowse", dev_out, dst_mnt])
            dst_mounted = True

            run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", src3_mnt, dec_3gs])
            src_attached = True

            print("[3/6] Copying Apple iOS 6.1.6 (3GS 1x base) rootfs into HFSX image...")
            for entry in sorted(src3_mnt.iterdir()):
                if entry.name.startswith("."):
                    continue
                dst_entry = dst_mnt / entry.name
                if entry.is_symlink():
                    os.symlink(os.readlink(entry), dst_entry)
                elif entry.is_dir():
                    run(["ditto", "--nohfsCompression", "--nopreserveHFSCompression", entry, dst_entry])
                else:
                    shutil.copy2(entry, dst_entry)

            run(["hdiutil", "detach", src3_mnt])
            src_attached = False

            apply_n31_patches(
                dst_mnt, n81_plist_bytes, bluetool_bin, args.patchram,
                mbx_hw_bin, gles2_wrap_bin, ui_dylib, sb_wrap, bb_wrap,
                keep_lockscreen=args.keep_lockscreen and not getattr(args, "skip_lockscreen", False),
            )

            print("[5/6] Syncing and cleanly unmounting HFSX image...")
            run(["sync"])
            run(["umount", dst_mnt])
            dst_mounted = False
        finally:
            if src_attached:
                subprocess.run(["hdiutil", "detach", "-force", str(src3_mnt)], check=False)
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

    print(f"[DONE] Clean iOS 6.1.6 (10B500) hybrid 1x GPU-accelerated rootfs ready: {args.out}")


if __name__ == "__main__":
    main()
