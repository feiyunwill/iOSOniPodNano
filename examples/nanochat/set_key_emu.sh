#!/bin/bash
# Optional shortcut: writes your API key into NanoChat's settings inside the EMULATOR image
# from the Mac, so you don't have to type ~100 characters on the iPod keyboard.
# NanoChat then opens straight into the chat. (You can also enter the key on the setup screen.)
#
# Usage:  ./set_key_emu.sh [model]      (default: claude-haiku-5-5)
# The emulator must be closed.
set -euo pipefail
source "$(dirname "$0")/common.sh"
need_repo
need_image_closed

MODEL="${1:-claude-haiku-5-5}"
read -r -s -p "Paste your Anthropic API key (sk-ant-...): " KEY; echo
[ ${#KEY} -ge 10 ] || { echo "That doesn't look like an API key." >&2; exit 1; }

img_mount
PLIST="$MNT/private/var/mobile/Library/Preferences/com.n31.nanochat.plist"
NANOCHAT_KEY="$KEY" python3 - "$PLIST" "$MODEL" <<'PY'
import os, plistlib, sys
path, model = sys.argv[1], sys.argv[2]
data = {}
if os.path.exists(path):
    data = plistlib.loads(open(path, "rb").read())
data.pop("provider", None)
data.update({"apiKey": os.environ["NANOCHAT_KEY"], "model": model})
open(path, "wb").write(plistlib.dumps(data, fmt=plistlib.FMT_BINARY))
print(f"  saved the key and model {model} to NanoChat's settings")
PY
img_finish
echo "Done. Run ./run_emu.sh -- NanoChat will open straight into the chat."
