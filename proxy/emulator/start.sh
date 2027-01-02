#!/usr/bin/env bash
# Boot the emulator, trust mitmproxy's certificate, and send traffic to the proxy.
# The certificate mount doesn't survive a reboot, so run this every time.
source "$(dirname "${BASH_SOURCE[0]}")/config.sh"

[ -f "$CA" ] || die "$CA is missing; run mitmdump once to create it"

if ! is_up; then
  info "Booting $AVD_NAME"
  nohup "$SDK/emulator/emulator" -avd "$AVD_NAME" -port "$EMU_PORT" \
    -no-snapshot -no-boot-anim -gpu "$GPU_MODE" > "$HERE/.emulator.log" 2>&1 &
fi
booted=
for _ in $(seq 1 120); do
  if [ "$(emu shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; then booted=1; break; fi
  sleep 2
done
[ -n "$booted" ] || die "Emulator didn't boot; see $HERE/.emulator.log"

emu root >/dev/null
sleep 2
emu wait-for-device
[ "$(emu shell whoami | tr -d '\r')" = root ] || die "adb root failed"

info "Installing the mitmproxy certificate"
CERT="$(openssl x509 -inform PEM -subject_hash_old -noout -in "$CA").0"
emu push "$CA" "/data/local/tmp/$CERT" >/dev/null
# Overlay the read-only system store with a copy that also holds our certificate.
emu shell "set -e
  D=/system/etc/security/cacerts
  if [ ! -f \$D/$CERT ]; then
    rm -rf /data/local/tmp/cacerts
    cp -r \$D /data/local/tmp/cacerts
    mount -t tmpfs tmpfs \$D
    cp /data/local/tmp/cacerts/* \$D/
    cp /data/local/tmp/$CERT \$D/
    chown root:root \$D/*
    chmod 644 \$D/*
    chmod 755 \$D
    chcon u:object_r:system_file:s0 \$D \$D/*
  fi"
emu shell "test -f /system/etc/security/cacerts/$CERT" || die "Certificate was not installed"

# 10.0.2.2 is this Mac, as seen from the emulator.
emu shell settings put global http_proxy "10.0.2.2:$PROXY_PORT"
info "Ready on $EMU_SERIAL, proxied to port $PROXY_PORT. Start the proxy with: just proxy"
