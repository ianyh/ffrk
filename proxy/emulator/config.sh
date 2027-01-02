#!/usr/bin/env bash
# Shared by the emulator scripts.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}"
ADB="$SDK/platform-tools/adb"
export JAVA_HOME="${JAVA_HOME:-/Applications/Android Studio.app/Contents/jbr/Contents/Home}"

# Android 13 is the last release that reads system CAs from /system/etc/security/cacerts;
# 14+ moved them into an APEX. google_apis, not google_apis_playstore, or adb root is blocked.
SYSIMAGE="system-images;android-33;google_apis;arm64-v8a"
AVD_NAME="ffrk_proxy"
EMU_PORT=5560                      # not 5554, so it can't be mistaken for another emulator
EMU_SERIAL="emulator-$EMU_PORT"
# Software rendering: with "host" (the Mac's GPU) the game's OpenGL layer is invisible, e.g. the home screen's dungeon icons.
GPU_MODE="${GPU_MODE:-swiftshader}"
PROXY_PORT="${PROXY_PORT:-8080}"
CA="$HOME/.mitmproxy/mitmproxy-ca-cert.pem"

info() { printf '==> %s\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
emu()  { "$ADB" -s "$EMU_SERIAL" "$@"; }
is_up() { [ "$(emu get-state 2>/dev/null || true)" = "device" ]; }
