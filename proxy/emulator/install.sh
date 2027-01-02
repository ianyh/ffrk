#!/usr/bin/env bash
# Install the game: install.sh game.apk, or every part of a split APK, or an .xapk/.apkm/.apks.
source "$(dirname "${BASH_SOURCE[0]}")/config.sh"
[ $# -ge 1 ] || die "usage: install.sh <file.apk ...|file.xapk>"
is_up || die "Emulator isn't running; run proxy/emulator/start.sh"

case "$1" in
  *.xapk|*.apkm|*.apks)
    TMP="$(mktemp -d)"
    trap 'rm -rf "$TMP"' EXIT
    unzip -q "$1" '*.apk' -d "$TMP"
    # Splits for other CPUs would make the install fail.
    find "$TMP" -name '*.apk' \( -name '*armeabi*' -o -name '*x86*' \) -delete
    set -- "$TMP"/*.apk ;;
esac
if [ $# -eq 1 ]; then emu install -r "$1"; else emu install-multiple -r "$@"; fi
