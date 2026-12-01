#!/usr/bin/env python3
"""
iOS 4 equivalent of `uicache`: registers an app from /Applications in
/var/mobile/Library/Caches/com.apple.mobile.installation.plist so SpringBoard shows
its icon. If the cache doesn't exist yet, does nothing (iOS builds it on boot by
scanning /Applications).

Usage: add_to_install_cache.py <rootfs mount point> /Applications/NanoChat.app
"""
import plistlib
import sys
from pathlib import Path

root = Path(sys.argv[1])
app_path = sys.argv[2]
cache = root / "private/var/mobile/Library/Caches/com.apple.mobile.installation.plist"
info = plistlib.loads((root / app_path.lstrip("/") / "Info.plist").read_bytes())
bundle_id = info["CFBundleIdentifier"]

if not cache.exists():
    print(f"  [cache] no {cache.name} yet, iOS will build it on boot")
    sys.exit(0)

raw = cache.read_bytes()
fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
data = plistlib.loads(raw)
# drop old entries pointing at the same path (e.g. after a bundle ID change)
for section in ("System", "User"):
    for bid in [k for k, v in data.get(section, {}).items() if isinstance(v, dict) and v.get("Path") == app_path]:
        del data[section][bid]
        print(f"  [cache] removed old entry {bid}")
entry = dict(info)
entry["Path"] = app_path
entry["ApplicationType"] = "System"
data.setdefault("System", {})[bundle_id] = entry
if bundle_id in data.get("User", {}):
    del data["User"][bundle_id]
cache.write_bytes(plistlib.dumps(data, fmt=fmt))
print(f"  [cache] added {bundle_id} -> {app_path}")
