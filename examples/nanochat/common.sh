# Shared settings and helpers for the NanoChat scripts (sourced, not run directly).
NANOCHAT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# examples/nanochat lives inside the iOSOniPodNano checkout
REPO="${NANO_REPO:-$(cd "$NANOCHAT/../.." && pwd)}"
BUILD="$REPO/build"
OUT="$BUILD/nanochat"          # under the repo's git-ignored build/ directory
APP="$OUT/NanoChat.app"
EMU_IMG="$BUILD/ios4.img"

need_repo() {
    if [ ! -x "$REPO/start" ]; then
        echo "iOSOniPodNano not found in $REPO (set NANO_REPO)." >&2
        exit 1
    fi
    if [ ! -x "$BUILD/ld64/bin/arm-apple-darwin11-ld" ]; then
        echo "The port's toolchain isn't built yet. Run: ./start build" >&2
        exit 1
    fi
}

need_image_closed() {
    [ -f "$EMU_IMG" ] || { echo "Missing $EMU_IMG. Run: ./start rootfs 4" >&2; exit 1; }
    if pgrep -f qemu-system-arm >/dev/null; then
        echo "The emulator is running. Close the NanoEmu window and try again." >&2
        exit 1
    fi
}

# Mounts the emulator's raw HFS+ image at $MNT (read-write).
img_mount() {
    MNT="$(mktemp -d /tmp/nanochat_mnt.XXXX)"
    DEV="$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$EMU_IMG" | head -1 | awk '{print $1}')"
    trap 'diskutil unmount "$MNT" >/dev/null 2>&1 || true; hdiutil detach "$DEV" >/dev/null 2>&1 || true' EXIT
    diskutil mount -mountPoint "$MNT" "$DEV" >/dev/null
}

# Unmounts, then fixes file owners (root / mobile) and checks the file system,
# the same way n31/tools/build_ios4_rootfs.py does.
img_finish() {
    diskutil unmount "$MNT" >/dev/null
    hdiutil detach "$DEV" >/dev/null
    trap - EXIT
    echo "== Fixing HFS+ file owners (root/mobile)"
    python3 "$REPO/n31/tools/hfs_fix_owners.py" "$EMU_IMG" >/dev/null
    DEV="$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$EMU_IMG" | head -1 | awk '{print $1}')"
    # fsck repairs hard-link chains touched by the owner fix; the long list it prints is expected
    fsck_hfs -fy "$DEV" >/dev/null 2>&1 || true
    hdiutil detach "$DEV" >/dev/null
}
