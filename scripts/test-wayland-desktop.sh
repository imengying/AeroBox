#!/bin/sh
# Real Chinese input and local typography, in a private compositor/D-Bus session.
# Requires weston, gjs, ibus, ibus-libpinyin and the selected font.
set -eu
for executable in weston gjs ibus-daemon fc-match; do
  command -v "$executable" >/dev/null || { printf 'Missing: %s\n' "$executable" >&2; exit 1; }
done
test_font=${AEROBOX_TEST_FONT:-'HarmonyOS Sans SC 10'}
case "$(fc-match 'HarmonyOS Sans SC' --format '%{family}')" in
  *'HarmonyOS Sans SC'*) ;;
  *) printf '%s\n' 'HarmonyOS Sans SC is required; a substituted font is not this desktop test.' >&2; exit 1 ;;
esac
export AEROBOX_TEST_FONT="$test_font"
export AEROBOX_TEST_TEXT_SCALE=1.25
export AEROBOX_TEST_INPUT_METHOD=ibus
export AEROBOX_TEST_SCALE=1
exec "$(dirname -- "$0")/test-wayland.sh" "$@"
