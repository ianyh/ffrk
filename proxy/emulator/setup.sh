#!/usr/bin/env bash
# One time: download the Android 13 image (~1.5 GB) and create the emulator.
source "$(dirname "${BASH_SOURCE[0]}")/config.sh"

BIN="$SDK/cmdline-tools/latest/bin"
[ -x "$BIN/sdkmanager" ] || die "No SDK command-line tools in $BIN"

# Look for the image itself: an interrupted download leaves the folder behind.
IMG_DIR="$SDK/${SYSIMAGE//;//}"
if [ ! -f "$IMG_DIR/system.img" ]; then
  info "Downloading $SYSIMAGE"
  "$BIN/sdkmanager" "$SYSIMAGE" || true
  [ -f "$IMG_DIR/system.img" ] || die "Image download failed; run this again"
fi

CFG="$HOME/.android/avd/$AVD_NAME.avd/config.ini"
if [ ! -f "$CFG" ]; then
  info "Creating emulator $AVD_NAME"
  echo no | "$BIN/avdmanager" create avd -n "$AVD_NAME" -k "$SYSIMAGE" >/dev/null
fi

set_prop() {
  sed -i '' "/^$1=/d" "$CFG"
  printf '%s=%s\n' "$1" "$2" >> "$CFG"
}
set_prop hw.keyboard yes           # off by default, and then you can't type or paste
set_prop hw.cpu.ncore 4
set_prop hw.ramSize 4096
set_prop hw.gpu.enabled yes
set_prop hw.gpu.mode host
set_prop hw.lcd.width 1080
set_prop hw.lcd.height 1920
set_prop hw.lcd.density 420
set_prop disk.dataPartition.size 10G
info "Ready. Next: proxy/emulator/start.sh"
