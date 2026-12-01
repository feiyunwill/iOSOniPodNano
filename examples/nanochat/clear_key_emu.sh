#!/bin/bash
# Removes the API key (and model) from NanoChat's settings in the emulator image.
# NanoChat will show the setup screen again on next launch. The emulator must be closed.
set -euo pipefail
source "$(dirname "$0")/common.sh"
need_repo
need_image_closed

img_mount
PLIST="$MNT/private/var/mobile/Library/Preferences/com.n31.nanochat.plist"
if [ -f "$PLIST" ]; then
    # overwrite with an empty plist instead of deleting, so no trace of the key is left in it
    python3 -c "import plistlib,sys; open(sys.argv[1],'wb').write(plistlib.dumps({}, fmt=plistlib.FMT_BINARY))" "$PLIST"
    echo "  removed the API key from NanoChat's settings in the emulator image"
else
    echo "  no saved key in the image"
fi
img_finish

# saved emulator states (RAM snapshots) may contain the key from the running app
if [ -d "$REPO/state" ]; then
    echo "  note: $REPO/state holds emulator RAM snapshots; delete them with: rm -rf \"$REPO/state\""
fi
echo "Done."
