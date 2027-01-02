#!/usr/bin/env bash
# Shut down this emulator only. The game and its login stay on it.
source "$(dirname "${BASH_SOURCE[0]}")/config.sh"
is_up || { info "Not running"; exit 0; }
emu emu kill
