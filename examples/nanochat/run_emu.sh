#!/bin/bash
# Starts the PAN router (a "Bluetooth hotspot" for the emulator: DHCP, DNS and NAT to the
# internet) and NanoEmu with iOS 4.2.1, where an emulated Bluetooth peer acts as a PAN-NAP
# hotspot. NanoChat talks to the Claude API directly through it (HTTPS).
set -euo pipefail
source "$(dirname "$0")/common.sh"
need_repo

mkdir -p "$OUT"
python3 "$REPO/n31/tools/n31_pan_router.py" > "$OUT/pan_router.log" 2>&1 &
ROUTER_PID=$!
trap 'kill $ROUTER_PID 2>/dev/null || true' EXIT INT TERM
echo "== PAN router running (log: build/pan_router.log)"

echo "== Starting the emulator (h = Home, p = Power)"
echo "   In iOS: Settings > General > Bluetooth > turn on > tap the hotspot device."
echo "   Then open NanoChat."
cd "$REPO"
NANO7_BT_PEER_PAN=1 ./start emu 4
