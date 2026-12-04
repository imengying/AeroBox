#!/bin/sh
# Real Chinese input and local typography, in a private compositor/D-Bus session.
# Requires sway, wtype, gjs, GTK IBus modules, ibus-libpinyin and the selected font.
set -eu
for executable in sway swaymsg wtype gjs ibus-daemon fc-match dbus-update-activation-environment; do
  command -v "$executable" >/dev/null || { printf 'Missing: %s\n' "$executable" >&2; exit 1; }
done
test_font=${AEROBOX_TEST_FONT:-'HarmonyOS Sans SC 10'}
test_family=${AEROBOX_TEST_FONT_FAMILY:-'HarmonyOS Sans SC'}
case "$(fc-match "$test_family" --format '%{family}')" in
  *"$test_family"*) ;;
  *) printf 'Required font family is unavailable: %s\n' "$test_family" >&2; exit 1 ;;
esac
export AEROBOX_TEST_FONT="$test_font"
export AEROBOX_TEST_TEXT_SCALE=1.25
export AEROBOX_TEST_INPUT_METHOD=ibus
export AEROBOX_TEST_SCALE=1
exec "$(dirname -- "$0")/test-wayland.sh" "$@"
