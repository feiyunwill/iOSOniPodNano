#!/usr/bin/env python3
"""
Reproducible iOS 5.1.1 (iPod3,1 9B206, ARMv7) RootFS Image Builder for iPod nano 7G (N31).

Hardware GPU-accelerated via PowerVR MBX Lite:
  - Transplants standalone relocatable MBXGLEngine_hw (extracted from iOS 4.2.1 DSC)
    plus libn31gles2.dylib (GLES 2.0 -> MBX Lite fixed-function HW wrapper)
  - Patches iOS 5.1.1 OpenGLES _eagl_init to jump straight to Apple's built-in AppleMBXDevice
    -> MBXGLEngine loader, and patches EAGLSharegroup to allow GLES 2.0 via MBXGLEngine
  - Patches AudioCodecs AudioCodecHWCodecLookup::Lookup -> NULL for SW AAC/MP3/ALAC/HE-AAC
  - Patches lockdownd activation short-circuit & PhotoLibraryServices sandbox checks
  - Bypasses Setup.app (PurpleBuddy) and prunes unused LaunchDaemons for 64 MiB DRAM
  - Installs libn31ui.dylib, libn31tls.dylib, n31_bluetool + BCM2076B1 PatchRAM, 3x3 Home Screen

Usage:
    python3 n31/tools/build_ios5_rootfs.py \
        --decrypted-dmg /tmp/ios511_dec.dmg \
        --out /tmp/ios511_clean.img \
        [--size-mb 1200]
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

IPSW_URL = "https://secure-appldnld.apple.com/iOS5.1.1/041-4300.20120427.WvgGq/iPod3,1_5.1.1_9B206_Restore.ipsw"
ROOTFS_DMG_NAME = "038-4324-006.dmg"
ROOTFS_VFDECRYPT_KEY = (
    "33148831d924a6ea1e9f1051cb0abfb15dc481a91617f37d950612de185c5f182d963a15"
)

KEPT_LAUNCH_DAEMONS = {
    "com.apple.BTServer.plist",
    "com.apple.SCHelper-embedded.plist",
    "com.apple.SpringBoard.plist",
    "com.apple.UIKit.pasteboardd.plist",
    "com.apple.assetsd.plist",
    "com.apple.configd.plist",
    "com.apple.distnoted.xpc.daemon.plist",
    "com.apple.lsd.plist",
    "com.apple.mediaremoted.plist",
    "com.apple.mediaserverd.plist",
    "com.apple.mobile.installd.plist",
    "com.apple.mobile.keybagd.plist",
    "com.apple.mobile.lockdown.plist",
    "com.apple.notifyd.plist",
    "com.apple.powerd.plist",
    "com.apple.securityd.plist",
    "com.apple.syslogd.plist",
}

# Verified Thumb-2 ARMv7 binary patches for iPod3,1 5.1.1 (9B206)
LOCKDOWND_PATCHES = [
    (0xB59C, bytes.fromhex("f0b503af"), bytes.fromhex("01207047"),
     "short-circuit activation to Activated (movs r0,#1; bx lr)"),
]

DYLD_CACHE_PATCHES = [
    # Jump straight to AppleMBXDevice -> MBXGLEngine loader in OpenGLES _eagl_init (0x367d3be0 -> 0x367d3dc4)
    (0x067D3BE0, bytes.fromhex("4af2e030"), bytes.fromhex("00f0f0b8"),
     "OpenGLES _eagl_init -> b.w AppleMBXDevice/MBXGLEngine"),
    # Allow EAGLSharegroup initWithAPI:2 (GLES 2.0) to use our GLES2-on-MBX wrapper in MBXGLEngine.bundle
    (0x067D37F8, bytes.fromhex("13d1"), bytes.fromhex("00bf"),
     "OpenGLES EAGLSharegroup allow GLES2 via MBXGLEngine"),
    # Force Apple SW AAC/MP3/ALAC/HE-AAC codecs (no IOAudio2Transformer HW DSP)
    (0x00FA7988, bytes.fromhex("411e89b2"), bytes.fromhex("00207047"),
     "AudioCodecs AudioCodecHWCodecLookup::Lookup -> NULL"),
    # Fix Photos.app / screenshots without Sandbox.kext
    (0x066CE0E4, bytes.fromhex("b0b502af"), bytes.fromhex("01207047"),
     "PhotoLibraryServices processCanReadSandboxForPath: -> YES"),
    (0x066CE124, bytes.fromhex("b0b502af"), bytes.fromhex("01207047"),
     "PhotoLibraryServices processCanWriteSandboxForPath: -> YES"),
]

VIRTUALAUDIO_PATCHES = [
    (0x29e76c, b"N81\x00", b"N72\x00",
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
    out = BUILD / "n31_bluetool"
    obj = BUILD / "n31_bluetool.o"
    src = N31 / "tools/n31_bluetool.c"
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["clang", "-target", "armv6-apple-ios4.0", "-O2", "-fno-builtin", "-fno-stack-protector", "-c", src, "-o", obj])
        run(["clang", "-target", "armv6-apple-ios4.0", "-nostdlib", "-e", "__start", f"-fuse-ld={ld_wrapper}", "-Wl,-ios_version_min,4.0", obj, "-o", out])
    return out


def ensure_mbxglengine(ios421_dsc: Path | None) -> Path:
    out = BUILD / "MBXGLEngine"
    if out.exists() and out.stat().st_size > 100000:
        return out
    if ios421_dsc is None or not ios421_dsc.exists():
        raise FileNotFoundError(
            f"MBXGLEngine_hw not built at {out}. Pass --ios421-dsc /path/to/dyld_shared_cache_armv6"
        )
    run([sys.executable, N31 / "tools/extract_mbxglengine.py", "--dsc", ios421_dsc, "--out", out])
    return out


def ensure_gles2_wrapper(ld_wrapper: Path) -> Path:
    BUILD.mkdir(parents=True, exist_ok=True)
    out = BUILD / "libn31gles2.dylib"
    obj = BUILD / "n31_gles2_mbx.o"
    src = N31 / "tools/n31_gles2_mbx.c"
    sdk = N31 / "sdk/armv6"
    if not out.exists() or out.stat().st_mtime < src.stat().st_mtime:
        run(["clang", "-target", "armv6-apple-ios4.0", "-O2", "-fno-stack-protector", "-fno-builtin-printf", "-c", src, "-o", obj])
        run([
            ld_wrapper, "-arch", "armv6", "-dylib", "-iphoneos_version_min", "4.0",
            "-install_name", "/System/Library/Frameworks/OpenGLES.framework/MBXGLEngine.bundle/MBXGLEngine_gl2",
            obj, sdk / "libSystem.B.dylib", "-o", out,
        ])
    return out


def ensure_ui_tweak(ld_wrapper: Path) -> Path:
    BUILD.mkdir(parents=True, exist_ok=True)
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


def ensure_tls_shim(ld_wrapper: Path) -> Path | None:
    out = BUILD / "libn31tls.dylib"
    return out if out.exists() else None


def apply_n31_patches(root: Path, bluetool_bin: Path, patchram_hcd: Path,
                      mbx_hw_bin: Path, gles2_wrap_bin: Path,
                      ui_dylib: Path, tls_dylib: Path | None,
                      keep_lockscreen: bool = False):
    print("[4/6] Applying N31 iOS 5.1.1 (9B206) GPU-accelerated rootfs patches...")

    # 1. /etc/fstab (mount /dev/disk0 read-write on /, passno=0 to skip fsck_hfs)
    (root / "private/etc/fstab").write_text("/dev/disk0 / hfs rw,noatime 0 0\n")

    # 2. Prune unused LaunchDaemons (critical for 64 MiB DRAM!)
    ld_dir = root / "System/Library/LaunchDaemons"
    removed = 0
    for pl in list(ld_dir.glob("*.plist")):
        if pl.name not in KEPT_LAUNCH_DAEMONS and not n31_media_sync.is_sync_daemon_plist(pl.name):
            pl.unlink()
            removed += 1
    print(f"  [daemons] kept {len(list(ld_dir.glob('*.plist')))}, removed {removed} unused LaunchDaemons")

    # 3. Install PowerVR MBX Lite HW driver + GLES 2.0 -> MBX wrapper in MBXGLEngine.bundle
    mbx_dir = root / "System/Library/Frameworks/OpenGLES.framework/MBXGLEngine.bundle"
    mbx_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(mbx_hw_bin, mbx_dir / "MBXGLEngine_hw")
    os.chmod(mbx_dir / "MBXGLEngine_hw", 0o755)
    shutil.copyfile(gles2_wrap_bin, mbx_dir / "MBXGLEngine")
    os.chmod(mbx_dir / "MBXGLEngine", 0o755)
    (mbx_dir / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleDevelopmentRegion": "English",
        "CFBundleExecutable": "MBXGLEngine",
        "CFBundleIdentifier": "com.apple.MBXGLEngine",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "MBXGLEngine",
        "CFBundlePackageType": "BNDL",
        "CFBundleShortVersionString": "1.0",
        "CFBundleVersion": "1.0",
    }, fmt=plistlib.FMT_BINARY))
    print("  [gpu] installed MBXGLEngine.bundle (PowerVR MBX Lite GLES2-on-MBX HW acceleration)")

    # 4. Install libn31ui.dylib + optional libn31tls.dylib
    shutil.copyfile(ui_dylib, root / "usr/lib/libn31ui.dylib")
    os.chmod(root / "usr/lib/libn31ui.dylib", 0o755)
    dyld_libs = ["/usr/lib/libn31ui.dylib"]
    # iOS 5.1.1 Security.framework dropped _SSLSetAllowsExpiredCerts used by the iOS 3/4 libn31tls.dylib.
    _ = tls_dylib

    # 5. SpringBoard LaunchDaemon: OGL hardware acceleration + libn31ui + libn31tls
    sb_ld = ld_dir / "com.apple.SpringBoard.plist"
    sb_pl = plistlib.loads(sb_ld.read_bytes())
    sb_pl["EnvironmentVariables"] = {
        "CA_ENABLE_OGL": "1",
        "CA_AUTO_ENABLE_OGL": "1",
        "CA_DISABLE_DIRTY_REGIONS": "1",
        "CA_ENABLE_MBX2D": "0",
        "CA_ENABLE_TILING": "0",
        "N31_NATIVE_240": "1",
        "N31_TWIDDLE_IOSURF": "1",
        "DYLD_INSERT_LIBRARIES": ":".join(dyld_libs),
    }
    sb_pl["ThrottleInterval"] = 5
    sb_pl["StandardOutPath"] = "/dev/console"
    sb_pl["StandardErrorPath"] = "/dev/console"
    sb_ld.write_bytes(plistlib.dumps(sb_pl, fmt=plistlib.FMT_BINARY))

    # 6. SpringBoard N18AP -> N72AP / N31AP capabilities + 3x3 Home Screen & 3-icon Dock
    n18_path = root / "System/Library/CoreServices/SpringBoard.app/N18AP.plist"
    n18 = plistlib.loads(n18_path.read_bytes())
    caps = n18.setdefault("capabilities", {})
    caps["armv6"] = True
    caps["armv7"] = True
    caps["opengles-1"] = True
    caps["opengles-2"] = True
    caps["multitasking"] = True
    caps["homescreen-wallpaper"] = True
    for k in ("telephony", "cellular-data", "sms", "mms", "gps"):
        caps[k] = False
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
                "com.apple.stocks",
                "com.apple.youtube",
                "com.apple.MobileStore",
                "com.apple.AppStore",
                "com.apple.gamecenter",
            ],
            [
                {
                    "defaultDisplayName": "Newsstand",
                    "displayName": "Newsstand",
                    "listType": "newsstand",
                    "iconLists": [[]],
                },
            ],
        ],
    }
    n18["iconState"] = default_istate
    n18["iconState2"] = default_istate
    raw_caps = plistlib.dumps(n18, fmt=plistlib.FMT_BINARY)
    for dst_name in ("N18AP.plist", "N72AP.plist", "N31AP.plist"):
        (root / "System/Library/CoreServices/SpringBoard.app" / dst_name).write_bytes(raw_caps)

    # 7. SpringBoard user prefs + PurpleBuddy (Setup.app) bypass!
    mob_prefs = root / "private/var/mobile/Library/Preferences"
    mob_prefs.mkdir(parents=True, exist_ok=True)
    sb_user = {
        "SBAutoLockTime": -1,
        "SBDidShowReorderText": True,
        "SBDontLockAfterCrash": True,
        "SBPlatformName": "N18AP",
        "SBFakeCarrier": "iPod",
    }
    if not keep_lockscreen:
        sb_user["SBDontLockEver"] = True
    (mob_prefs / "com.apple.springboard.plist").write_bytes(plistlib.dumps(sb_user, fmt=plistlib.FMT_BINARY))

    pb_prefs = {
        "SetupDone": True,
        "SetupFinishedAllSteps": True,
        "SetupState": "SetupDone",
        "SetupVersion": 1,
        "SetupLastExit": "SetupDone",
    }
    (mob_prefs / "com.apple.purplebuddy.plist").write_bytes(plistlib.dumps(pb_prefs, fmt=plistlib.FMT_BINARY))

    # 8. Binary patches
    patch_binary(root / "usr/libexec/lockdownd", LOCKDOWND_PATCHES)
    dyld_cache = root / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7"
    if dyld_cache.exists():
        patch_binary(dyld_cache, DYLD_CACHE_PATCHES)
    va_bin = root / "Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio"
    if va_bin.exists():
        patch_binary(va_bin, VIRTUALAUDIO_PATCHES)

    # 9. Lockdown Services.plist (afc2) + pre-activated data_ark.plist
    svc_path = root / "System/Library/Lockdown/Services.plist"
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
        bts_ld.write_bytes(plistlib.dumps(bts, fmt=plistlib.FMT_BINARY))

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

    # 11. Celestial & AVFoundation N31 / N72 -> N18 symlinks
    for fw in ("PrivateFrameworks/Celestial.framework", "Frameworks/AVFoundation.framework"):
        base = root / "System/Library" / fw
        if (base / "N18").exists():
            for alias in ("N72", "N31"):
                lnk = base / alias
                if not lnk.exists() and not lnk.is_symlink():
                    os.symlink("N18", lnk)

    # 12. Prevent MobileMail from auto-launching / staying resident in 64 MiB DRAM
    mail_info = root / "Applications/MobileMail.app/Info.plist"
    if mail_info.exists():
        mi = plistlib.loads(mail_info.read_bytes())
        mi["UIApplicationExitsOnSuspend"] = True
        mi.pop("UIBackgroundModes", None)
        mail_info.write_bytes(plistlib.dumps(mi, fmt=plistlib.FMT_BINARY))

    # 13. Standard directories + A2DP auto-route preference
    for d in (
        "private/var/mobile/Applications",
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

    # 14. Remove Setup.app so PurpleBuddy can never block Home Screen
    setup_app = root / "Applications/Setup.app"
    if setup_app.exists():
        shutil.rmtree(setup_app)
        print("  [setup] removed Setup.app (PurpleBuddy bypassed)")

    n31_media_sync.configure_sync_and_media(root, 5)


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
                    default=default_ipsw_path(REPO, "iPod3,1_5.1.1_9B206_Restore.ipsw"),
                    help="Path to iPod3,1_5.1.1_9B206_Restore.ipsw")
    ap.add_argument("--decrypted-dmg", type=Path, default=None,
                    help="Optional pre-decrypted iOS 5.1.1 (iPod3,1 9B206) rootfs DMG")
    ap.add_argument("--ios421-dsc", type=Path, default=None,
                    help="Path to iOS 4.2.1 dyld_shared_cache_armv6 (if build/MBXGLEngine not yet built)")
    ap.add_argument("--out", type=Path, default=BUILD / "n31_ios5_root.hfs",
                    help="Output raw Case-sensitive Journaled HFS+ image")
    ap.add_argument("--size-mb", type=int, default=1500,
                    help="Target image size in MiB (default: 1200)")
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
    tls_dylib = ensure_tls_shim(args.ld_wrapper)

    args.out = args.out.resolve()
    args.out.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="n31_ios511_") as tmp:
        tmp_dir = Path(tmp)
        src_mnt = tmp_dir / "mnt_src"
        dst_mnt = tmp_dir / "mnt_dst"
        src_mnt.mkdir()
        dst_mnt.mkdir()

        if args.decrypted_dmg and args.decrypted_dmg.exists():
            dec_dmg = args.decrypted_dmg
            print(f"[1/6] Using pre-decrypted rootfs DMG: {dec_dmg}")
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
            run(["newfs_hfs", "-s", "-b", "4096", "-v", "N31_iOS511", dev_out])
            run(["mount", "-t", "hfs", "-o", "nobrowse", dev_out, dst_mnt])
            dst_mounted = True

            run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", src_mnt, dec_dmg])
            src_attached = True

            print("[3/6] Copying Apple iOS 5.1.1 rootfs into HFSX image...")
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
                ui_dylib, tls_dylib, keep_lockscreen=args.keep_lockscreen and not getattr(args, "skip_lockscreen", False),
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

        print("[5/6] Fixing HFS+ catalog UID/GID ownership (root=0, mobile=501)...")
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

    print(f"[DONE] Clean iOS 5.1.1 (9B206) GPU-accelerated rootfs ready: {args.out}")


if __name__ == "__main__":
    main()
