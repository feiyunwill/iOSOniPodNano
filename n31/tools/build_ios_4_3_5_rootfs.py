#!/usr/bin/env python3
"""
Reproducible iOS 4.3.5 (iPod3,1 8L1, ARMv7) RootFS Image Builder for iPod nano 7G (N31).

Hardware GPU-accelerated via PowerVR MBX Lite:
  - Transplants standalone relocatable MBXGLEngine.bundle (extracted from iOS 4.2.1 DSC)
  - Patches iOS 4.3.5 OpenGLES _eagl_init to jump straight to Apple's built-in AppleMBXDevice
    -> MBXGLEngine loader (skipping GLEngine/SGX535 probe and saving RAM)
  - Patches QuartzCore IOMFBDisplay::begin_update ('BGRA' -> 'L565') for native 16-bpp zero-copy
    240x432 RGB565 scanout
  - Patches AudioCodecs AudioCodecHWCodecLookup::Lookup -> NULL for SW AAC/MP3/ALAC/HE-AAC
  - Patches lockdownd, installd, assetsd, PhotoLibraryServices, PhotoLibrary
  - Installs libn31ui.dylib, libn31tls.dylib, n31_bluetool + BCM2076B1 PatchRAM, 3x3 Home Screen

Usage:
    python3 n31/tools/build_ios_4_3_5_rootfs.py \
        --decrypted-dmg /tmp/ios435_dec.dmg \
        --ios421-dsc /tmp/mnt_ios421/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv6 \
        --out /tmp/ios435_clean.img \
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
import struct
import subprocess
import sys
import tempfile
import zipfile

N31 = Path(__file__).resolve().parent.parent
REPO = N31.parent
BUILD = REPO / "build"

IPSW_URL = "https://secure-appldnld.apple.com/iPhone4/041-1964.20110721.P9Cg3/iPod3,1_4.3.5_8L1_Restore.ipsw"
ROOTFS_DMG_NAME = "038-2286-002.dmg"
ROOTFS_VFDECRYPT_KEY = (
    "527d77b552fa1fa3708f5c3c2feff8641c7716a24df4dbb49613d0776a7afa3ab9cf95dd"
)

KEPT_LAUNCH_DAEMONS = {
    "com.apple.BTServer.plist",
    "com.apple.SCHelper-embedded.plist",
    "com.apple.SpringBoard.plist",
    "com.apple.UIKit.pasteboardd.plist",
    "com.apple.assetsd.plist",
    "com.apple.configd.plist",
    "com.apple.lsd.plist",
    "com.apple.mDNSResponder.plist",
    "com.apple.mDNSResponderHelper.plist",
    "com.apple.mediacontrold.plist",
    "com.apple.mediaremoted.plist",
    "com.apple.mediaserverd.plist",
    "com.apple.mobile.installd.plist",
    "com.apple.mobile.lockbot.plist",
    "com.apple.mobile.lockdown.plist",
    "com.apple.mtmergeprops.plist",
    "com.apple.notifyd.plist",
    "com.apple.search.appindexer.plist",
    "com.apple.searchd.plist",
    "com.apple.securityd.plist",
    "com.apple.syslogd.plist",
}

# Verified Thumb-2 ARMv7 binary patches for iPod3,1 4.3.5 (8L1)
SPRINGBOARD_PATCHES = [
    (0x126500, bytes.fromhex("21d1"), bytes.fromhex("21e0"), "SBUIRootView allow GLES1 (PowerVR MBX Lite)"),
]

LOCKDOWND_PATCHES = [
    (0x83AC, bytes.fromhex("80b500af"), bytes.fromhex("01207047"), "short-circuit activation to Activated (movs r0,#1; bx lr)"),
]

INSTALLD_PATCHES = [
    (0x2778, bytes.fromhex("38b1"), bytes.fromhex("07e0"), "b 0x378a (allow unsigned/decrypted IPAs)"),
]

ASSETSD_PATCHES = [
    (0x370C, bytes.fromhex("03f00eec"), bytes.fromhex("022430e0"), "GetClientAccessState -> movs r4,#2; b 0x4772"),
    (0x3856, bytes.fromhex("4ff00108"), bytes.fromhex("4ff00008"), "RequestTranslatorServicePort null-task -> r8=0"),
    (0x386A, bytes.fromhex("4ff00108"), bytes.fromhex("4ff00008"), "RequestTranslatorServicePort no-ent -> r8=0"),
    (0x5674, bytes.fromhex("84b0f0b5"), bytes.fromhex("01207047"), "HasEntitlement -> movs r0,#1; bx lr"),
]

DYLD_CACHE_PATCHES = [
    # Jump straight to AppleMBXDevice -> MBXGLEngine loader in OpenGLES _eagl_init (skips GLEngine/SGX535)
    (0x00BBE48A, bytes.fromhex("dff8ac02"), bytes.fromhex("00f0a9b8"), "OpenGLES _eagl_init -> b.w AppleMBXDevice/MBXGLEngine"),
    # Allow EAGLSharegroup initWithAPI:2 (GLES 2.0) to use our GLES2-on-MBX wrapper in MBXGLEngine.bundle
    (0x00BBE06E, bytes.fromhex("0022"), bytes.fromhex("0122"), "OpenGLES EAGLSharegroup allow GLES2 via MBXGLEngine"),
    # Native 16-bpp RGB565 scanout in QuartzCore IOMFBDisplay::begin_update & GLES2 display surface
    (0x0267FE9C, bytes.fromhex("41524742"), bytes.fromhex("3536354c"), "QuartzCore IOMFBDisplay pixel_format 'BGRA' -> 'L565'"),
    (0x026ED408, bytes.fromhex("41524742"), bytes.fromhex("3536354c"), "QuartzCore IOMFBDisplay GLES2 pixel_format 'BGRA' -> 'L565'"),
    # Force Apple SW AAC/MP3/ALAC/HE-AAC codecs (no IOAudio2Transformer HW DSP)
    (0x0243832C, bytes.fromhex("411e89b2"), bytes.fromhex("00207047"), "AudioCodecs AudioCodecHWCodecLookup::Lookup -> NULL"),
    # Fix Photos.app / screenshots without Sandbox.kext
    (0x0114F7A0, bytes.fromhex("b0b502af"), bytes.fromhex("01207047"), "PhotoLibraryServices processCanWriteSandboxForPath: -> YES"),
    (0x0114F7D8, bytes.fromhex("b0b502af"), bytes.fromhex("01207047"), "PhotoLibraryServices processCanReadSandboxForPath: -> YES"),
    (0x006AFD00, bytes.fromhex("b0b502af"), bytes.fromhex("01207047"), "PhotoLibrary processCanWriteSandboxForPath: -> YES"),
    (0x00743554, bytes.fromhex("b0b502af"), bytes.fromhex("01207047"), "PhotoLibrary processCanReadSandboxForPath: -> YES"),
    # Accept pre-seeded & Finder-synced Locations.itdb without hash72 CBK signature
    (0x028744E8, bytes.fromhex("90b501af"), bytes.fromhex("01207047"), "MusicLibrary MLSSqliteVFS CBK check -> return YES"),
    (0x02873A78, bytes.fromhex("90b501af"), bytes.fromhex("00207047"), "MusicLibrary _MLSDatabaseInitializedVFSName -> NULL (standard SQLite VFS)"),
    (0x02874574, bytes.fromhex("f0b503af"), bytes.fromhex("c0b27047"), "MusicLibrary __MLSSqliteVFSFileApplyGlobalOpenFileCheck -> pass-through"),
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
    if not ios421_dsc or not ios421_dsc.exists():
        sys.exit("Need build/MBXGLEngine or --ios421-dsc to extract standalone MBXGLEngine")
    run([sys.executable, str(N31 / "tools/extract_mbxglengine.py"), "--dsc", str(ios421_dsc), "--out", str(out)])
    return out


def attach_raw(img: Path, readonly: bool = False) -> str:
    cmd = ["hdiutil", "attach", "-nomount", "-imagekey", "diskimage-class=CRawDiskImage"]
    if readonly:
        cmd.append("-readonly")
    cmd.append(str(img))
    out = subprocess.check_output(cmd, text=True).strip()
    return out.splitlines()[0].split()[0]


def detach_dev(dev: str):
    subprocess.run(["hdiutil", "detach", dev], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def extract_hfs_partition(cdr_img: Path, out_hfs: Path):
    with open(cdr_img, "rb") as f:
        hdr = f.read(16384)
    if hdr[1024:1026] in (b"H+", b"HX"):
        shutil.copyfile(cdr_img, out_hfs)
        return
    start_sec = cnt_sec = 0
    for blk in range(1, 32):
        off = blk * 512
        if hdr[off:off + 2] != b"PM":
            break
        ptype = hdr[off + 48:off + 80].split(b"\x00", 1)[0]
        if ptype in (b"Apple_HFS", b"Apple_HFSX"):
            start_sec, cnt_sec = struct.unpack_from(">II", hdr, off + 8)
            break
    if not cnt_sec:
        raise RuntimeError(f"Could not locate Apple_HFS partition in {cdr_img}")
    with open(cdr_img, "rb") as fi, open(out_hfs, "wb") as fo:
        fi.seek(start_sec * 512)
        rem = cnt_sec * 512
        while rem > 0:
            chunk = fi.read(min(rem, 4 * 1024 * 1024))
            if not chunk:
                break
            fo.write(chunk)
            rem -= len(chunk)


def apply_n31_ios435_patches(root: Path, bluetool_bin: Path, patchram_hcd: Path, mbx_bin: Path, keep_lockscreen: bool):
    print("[4/6] Applying N31 iOS 4.3.5 (8L1) GPU-accelerated rootfs patches...")

    # 1. /private/etc/fstab
    (root / "private/etc/fstab").write_text("/dev/disk0 / hfs rw,noatime 0 0\n")

    # 2. Prune unused LaunchDaemons
    ld_dir = root / "System/Library/LaunchDaemons"
    removed = 0
    for p in sorted(ld_dir.glob("*.plist")):
        if p.name not in KEPT_LAUNCH_DAEMONS and not n31_media_sync.is_sync_daemon_plist(p.name):
            p.unlink()
            removed += 1
    print(f"  [daemons] kept {len(KEPT_LAUNCH_DAEMONS)}, removed {removed} unused LaunchDaemons")

    # 3. Install PowerVR MBX Lite HW driver + GLES 2.0-on-MBX wrapper!
    mbx_bundle = root / "System/Library/Frameworks/OpenGLES.framework/MBXGLEngine.bundle"
    mbx_bundle.mkdir(parents=True, exist_ok=True)
    gles2_wrap = BUILD / "libn31gles2.dylib"
    if not gles2_wrap.exists():
        run(["make", "-C", N31, "tools"])
    shutil.copyfile(gles2_wrap, mbx_bundle / "MBXGLEngine")
    os.chmod(mbx_bundle / "MBXGLEngine", 0o755)
    shutil.copyfile(mbx_bin, mbx_bundle / "MBXGLEngine_hw")
    os.chmod(mbx_bundle / "MBXGLEngine_hw", 0o755)
    mbx_info = {
        "CFBundleDevelopmentRegion": "English",
        "CFBundleExecutable": "MBXGLEngine",
        "CFBundleIdentifier": "com.apple.MBXGLEngine",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundlePackageType": "BNDL",
        "CFBundleSignature": "????",
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "CFBundleVersion": "76",
        "MinimumOSVersion": "4.2",
    }
    (mbx_bundle / "Info.plist").write_bytes(plistlib.dumps(mbx_info, fmt=plistlib.FMT_BINARY))
    print("  [gpu] installed MBXGLEngine.bundle (PowerVR MBX Lite HW acceleration)")

    # 4. Install libn31ui.dylib + libn31tls.dylib + CA bundle
    n31ui_bin = BUILD / "libn31ui.dylib"
    if not n31ui_bin.exists():
        run(["make", "-C", str(N31), str(n31ui_bin)])
    shutil.copyfile(n31ui_bin, root / "usr/lib/libn31ui.dylib")
    os.chmod(root / "usr/lib/libn31ui.dylib", 0o755)
    dyld_libs = ["/usr/lib/libn31ui.dylib"]

    tls_src = BUILD / "libn31tls.dylib"
    if tls_src.exists():
        shutil.copyfile(tls_src, root / "usr/lib/libn31tls.dylib")
        os.chmod(root / "usr/lib/libn31tls.dylib", 0o755)
        dyld_libs.append("/usr/lib/libn31tls.dylib")
        ssl_dir = root / "private/etc/ssl"
        ssl_dir.mkdir(parents=True, exist_ok=True)
        mac_ca = Path("/etc/ssl/cert.pem")
        if mac_ca.exists():
            want_roots = (
                "ISRG Root", "DigiCert Global Root", "DigiCert High Assurance EV",
                "GTS Root R", "GlobalSign Root", "GlobalSign", "USERTrust",
                "Sectigo", "Baltimore CyberTrust", "Amazon Root CA",
                "Apple Root CA", "Starfield Services Root", "Go Daddy Root",
                "COMODO", "Entrust Root", "Cloudflare",
            )
            kept = [
                ch.strip() + "\n-----END CERTIFICATE-----\n"
                for ch in mac_ca.read_text(errors="ignore").split("-----END CERTIFICATE-----")
                if "-----BEGIN CERTIFICATE-----" in ch and any(w in ch for w in want_roots)
            ]
            if kept:
                (ssl_dir / "n31_cacert.pem").write_text("\n".join(kept))

    # 5. SpringBoard LaunchDaemon: OGL hardware acceleration + libn31ui + libn31tls
    sb_ld = ld_dir / "com.apple.SpringBoard.plist"
    sb_pl = plistlib.loads(sb_ld.read_bytes())
    sb_pl["EnvironmentVariables"] = {
        "CA_ENABLE_OGL": "1",
        "CA_AUTO_ENABLE_OGL": "1",
        "CA_DISABLE_DIRTY_REGIONS": "1",
        "CA_ENABLE_MBX2D": "0",
        "CA_ENABLE_TILING": "0",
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
    default_istate = {
        "buttonBar": [
            "com.apple.mobileipod-AudioPlayer",
            "com.apple.mobilesafari",
            "com.apple.mobileipod-VideoPlayer",
        ],
        "iconLists": [
            [
                "com.apple.mobilecal",
                "com.apple.mobileslideshow",
                "com.apple.MobileAddressBook",
                "com.apple.mobilenotes",
                "com.apple.mobiletimer",
                "com.apple.calculator",
                "com.apple.VoiceMemos",
                "com.apple.Maps",
                "com.apple.Preferences",
            ],
            [
                "com.apple.mobilemail",
                "com.apple.weather",
                "com.apple.stocks",
                "com.apple.youtube",
                "com.apple.MobileStore",
                "com.apple.AppStore",
                "com.apple.gamecenter",
            ],
        ],
    }
    n18["iconState"] = default_istate
    n18["iconState2"] = default_istate
    raw_caps = plistlib.dumps(n18, fmt=plistlib.FMT_BINARY)
    for dst_name in ("N18AP.plist", "N72AP.plist", "N31AP.plist"):
        (root / "System/Library/CoreServices/SpringBoard.app" / dst_name).write_bytes(raw_caps)

    # 7. SpringBoard user prefs
    mob_prefs = root / "private/var/mobile/Library/Preferences"
    mob_prefs.mkdir(parents=True, exist_ok=True)
    sb_user = {
        "SBAutoLockTime": -1,
        "SBDidShowReorderText": True,
        "SBDontLockAfterCrash": True,
        "SBPlatformName": "N72AP",
    }
    if not keep_lockscreen:
        sb_user["SBDontLockEver"] = True
    (mob_prefs / "com.apple.springboard.plist").write_bytes(plistlib.dumps(sb_user, fmt=plistlib.FMT_BINARY))

    # 8. Binary patches
    patch_binary(root / "System/Library/CoreServices/SpringBoard.app/SpringBoard", SPRINGBOARD_PATCHES)
    patch_binary(root / "usr/libexec/lockdownd", LOCKDOWND_PATCHES)
    patch_binary(root / "usr/libexec/installd", INSTALLD_PATCHES)
    assetsd_bin = root / "System/Library/Frameworks/AssetsLibrary.framework/Support/assetsd"
    if assetsd_bin.exists():
        patch_binary(assetsd_bin, ASSETSD_PATCHES)
    dyld_cache = root / "System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7"
    if dyld_cache.exists():
        patch_binary(dyld_cache, DYLD_CACHE_PATCHES)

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

    bt_dbg_bytes = plistlib.dumps({
        "netConsumer": {"ServiceSettings": "TRUE"},
        "a2dp": {"ServiceSettings": "TRUE"},
        "avrcp": {"ServiceSettings": "TRUE"},
        "hid": {"ServiceSettings": "TRUE"},
    }, fmt=plistlib.FMT_BINARY)
    for dbg_dir in (root / "private/var/root/Library/Preferences", root / "Library/Preferences"):
        dbg_dir.mkdir(parents=True, exist_ok=True)
        (dbg_dir / "com.apple.MobileBluetooth.debug.plist").write_bytes(bt_dbg_bytes)

    # 11. Celestial & AVFoundation N31 / N72 -> N18 symlinks
    for fw in ("PrivateFrameworks/Celestial.framework", "Frameworks/AVFoundation.framework"):
        base = root / "System/Library" / fw
        if (base / "N18").exists():
            for alias in ("N72", "N31"):
                lnk = base / alias
                if not lnk.exists() and not lnk.is_symlink():
                    os.symlink("N18", lnk)

    # 12. Prevent MobileMail from staying persistently resident in 64 MiB DRAM
    mail_info = root / "Applications/MobileMail.app/Info.plist"
    if mail_info.exists():
        mi = plistlib.loads(mail_info.read_bytes())
        mi["UIApplicationExitsOnSuspend"] = True
        mail_info.write_bytes(plistlib.dumps(mi, fmt=plistlib.FMT_BINARY))

    # 13. Standard directories + A2DP auto-route preference
    for d in (
        "private/var/mobile/Applications",
        "private/var/mobile/Library/Preferences",
        "private/var/mobile/Library/Spotlight",
        "private/var/mobile/Media/DCIM/100APPLE",
        "private/var/mobile/Media/Photos",
        "private/var/mobile/Media/PhotoData/MISC",
        "private/var/tmp",
        "private/var/run",
        "private/var/db/dhcpclient/leases",
        "Library/Preferences/SystemConfiguration",
    ):
        (root / d).mkdir(parents=True, exist_ok=True)
    for d in (
        "private/var/mobile/Media/DCIM",
        "private/var/mobile/Media/DCIM/100APPLE",
        "private/var/mobile/Media/Photos",
        "private/var/mobile/Media/PhotoData",
        "private/var/mobile/Media/PhotoData/MISC",
        "private/var/mobile/Library/Spotlight",
        "private/var/tmp",
    ):
        os.chmod(root / d, 0o777)

    va_plist = plistlib.dumps({"AutoRouteToBluetoothA2DP": 1}, fmt=plistlib.FMT_BINARY)
    for vp in (
        root / "private/var/mobile/Library/Preferences/com.apple.audio.virtualaudio.plist",
        root / "Library/Preferences/com.apple.audio.virtualaudio.plist",
    ):
        vp.write_bytes(va_plist)
        os.chmod(vp, 0o644)

    n31_media_sync.configure_sync_and_media(root, 4)


def main():
    ap = argparse.ArgumentParser(description="Build iOS 4.3.5 (8L1) GPU-accelerated rootfs for N31")
    ap.add_argument("--ipsw", type=Path,
                    default=default_ipsw_path(REPO, "iPod3,1_4.3.5_8L1_Restore.ipsw"),
                    help="Path to iPod3,1_4.3.5_8L1_Restore.ipsw (auto-downloaded if missing)")
    ap.add_argument("--decrypted-dmg", type=Path, help="Pre-decrypted 038-2286-002.dmg")
    ap.add_argument("--ios421-dsc", type=Path, help="Path to iOS 4.2.1 dyld_shared_cache_armv6 (if build/MBXGLEngine not built)")
    ap.add_argument("--out", type=Path, required=True, help="Output raw HFSX image path")
    ap.add_argument("--size-mb", type=int, default=1200, help="Target HFSX image size in MiB (default: 1200)")
    ap.add_argument("--skip-lockscreen", action="store_true", help="Set SBDontLockEver=true (also configurable in Settings -> Advanced)")
    ap.add_argument("--keep-lockscreen", action="store_true", default=True)
    args = ap.parse_args()

    ld_wrapper = N31 / "tools/ld_wrapper.sh"
    patchram_hcd = N31 / "firmware/bcm2076b1_patchram.hcd"
    bluetool = ensure_bluetool(ld_wrapper)
    mbx_bin = ensure_mbxglengine(args.ios421_dsc)

    with tempfile.TemporaryDirectory(prefix="n31_ios435_") as td_s:
        td = Path(td_s)
        if args.decrypted_dmg and args.decrypted_dmg.exists():
            dec_dmg = args.decrypted_dmg
            print(f"[1/6] Using pre-decrypted rootfs DMG: {dec_dmg}")
        else:
            ipsw = ensure_ipsw(args.ipsw, IPSW_URL)
            vfdec = BUILD / "vfdecrypt"
            if not vfdec.exists():
                run(["cc", "-O2", N31 / "tools/vfdecrypt.c", "-o", vfdec])
            enc_dmg = td / ROOTFS_DMG_NAME
            dec_dmg = td / "rootfs_dec.dmg"
            with zipfile.ZipFile(ipsw) as zf:
                with zf.open(ROOTFS_DMG_NAME) as src, open(enc_dmg, "wb") as dst:
                    shutil.copyfileobj(src, dst, 4 * 1024 * 1024)
            run([vfdec, enc_dmg, dec_dmg, ROOTFS_VFDECRYPT_KEY])

        out_img = args.out.resolve()
        out_img.parent.mkdir(parents=True, exist_ok=True)
        out_img.unlink(missing_ok=True)
        print(f"[2/6] Creating {args.size_mb} MiB Case-sensitive Journaled HFS+ image -> {out_img}...")
        with open(out_img, "wb") as f:
            f.truncate(args.size_mb * 1024 * 1024)

        src_mnt = td / "mnt_src"
        dst_mnt = td / "mnt_dst"
        src_mnt.mkdir()
        dst_mnt.mkdir()
        dst_dev = None
        src_mounted = False
        try:
            dst_dev = attach_raw(out_img, readonly=False)
            run(["newfs_hfs", "-s", "-b", "4096", "-v", "N31_iOS435", dst_dev])
            run(["mount", "-t", "hfs", "-o", "nobrowse", dst_dev, dst_mnt])

            run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", src_mnt, dec_dmg])
            src_mounted = True

            print("[3/6] Copying Apple iOS 4.3.5 rootfs into HFSX image...")
            skip_top = {".file", ".Trashes", ".fseventsd", ".Spotlight-V100"}
            for entry in sorted(src_mnt.iterdir()):
                if entry.name in skip_top or entry.name.startswith(".HFS+"):
                    continue
                if entry.is_symlink():
                    os.symlink(os.readlink(entry), dst_mnt / entry.name)
                elif entry.is_dir():
                    run(["ditto", "--nohfsCompression", "--nopreserveHFSCompression", entry, dst_mnt / entry.name])
                else:
                    shutil.copy2(entry, dst_mnt / entry.name)
            run(["hdiutil", "detach", src_mnt])
            src_mounted = False

            apply_n31_ios435_patches(dst_mnt, bluetool, patchram_hcd, mbx_bin, args.keep_lockscreen)

            print("[5/6] Syncing and cleanly unmounting HFSX image...")
            run(["sync"])
            run(["umount", dst_mnt])
            detach_dev(dst_dev)
            dst_dev = None
        finally:
            if src_mounted:
                subprocess.run(["hdiutil", "detach", src_mnt], stderr=subprocess.DEVNULL, check=False)
            if dst_dev:
                subprocess.run(["umount", dst_mnt], stderr=subprocess.DEVNULL, check=False)
                detach_dev(dst_dev)

        print("[5/6] Fixing HFS+ catalog UID/GID ownership (root=0, mobile=501)...")
        run([sys.executable, str(N31 / "tools/hfs_fix_owners.py"), str(out_img)])

        print("[6/6] Repairing hard-link chains, enabling HFS+ Journaling, and verifying fsck_hfs...")
        dev_j = attach_raw(out_img, readonly=False)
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
            detach_dev(dev_j)

    print(f"[DONE] Clean iOS 4.3.5 (8L1) GPU-accelerated rootfs ready: {out_img}")


if __name__ == "__main__":
    main()
