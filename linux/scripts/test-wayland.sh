#!/bin/sh
set -eu
target_dir=${CARGO_TARGET_DIR:-target}
test_scale=${AEROBOX_TEST_SCALE:-1}
case "$test_scale" in 1|1.25|2) ;; *) printf '%s\n' 'AEROBOX_TEST_SCALE must be 1, 1.25 or 2' >&2; exit 1 ;; esac
test_width=${AEROBOX_TEST_WIDTH:-1400}
case "$test_width" in 1400|1920) ;; *) printf '%s\n' 'AEROBOX_TEST_WIDTH must be 1400 or 1920' >&2; exit 1 ;; esac
binary=${1:-"$target_dir/debug/AeroBox"}
binary=$(realpath "$binary")
output_path="$target_dir/wayland"
if [ "$test_scale" != 1 ]; then output_path="$output_path/scale-$test_scale"; fi
if [ "$test_width" != 1400 ]; then output_path="$output_path/wide-$test_width"; fi
mkdir -p "$output_path"
output_dir=$(realpath "$output_path")
# Headless runs have no desktop input-method service or real keyboard focus.
# Keep IM contexts local so closing a dialog releases its text widgets.
test_input_method=${AEROBOX_TEST_INPUT_METHOD:-simple}
case "$test_input_method" in simple|ibus) ;; *) printf '%s\n' 'AEROBOX_TEST_INPUT_METHOD must be simple or ibus' >&2; exit 1 ;; esac
export GTK_IM_MODULE="$test_input_method"
export AEROBOX_TEST_FONT=${AEROBOX_TEST_FONT:-'Sans 11'}
export AEROBOX_TEST_TEXT_SCALE=${AEROBOX_TEST_TEXT_SCALE:-1.0}
export AEROBOX_TEST_SCRIPTS=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$test_scale" = 1.25 ]; then
  exec "$(dirname "$0")/test-wayland-fractional.sh" "$binary" "$output_dir"
fi
test_dir=$(mktemp -d)
cleanup() {
  if [ -n "${weston_pid:-}" ]; then
    kill "$weston_pid" 2>/dev/null || true
    wait "$weston_pid" 2>/dev/null || true
  fi
  if [ -f "$test_dir/weston.log" ]; then cp "$test_dir/weston.log" "$output_dir/weston.log"; fi
  if [ -f "$test_dir/cache/ibus.log" ]; then cp "$test_dir/cache/ibus.log" "$output_dir/ibus.log"; fi
  rm -rf "$test_dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
rm -f "$output_dir"/*.png
mkdir -m 700 "$test_dir/runtime"
export XDG_RUNTIME_DIR="$test_dir/runtime"
export XDG_CONFIG_HOME="$test_dir/config"
export XDG_DATA_HOME="$test_dir/data"
export XDG_CACHE_HOME="$test_dir/cache"
export XDG_STATE_HOME="$test_dir/state"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME"
if [ "${AEROBOX_TEST_PORTAL:-0}" = 1 ]; then
  mkdir -p "$XDG_CONFIG_HOME/xdg-desktop-portal"
  printf '[preferred]\ndefault=none\norg.freedesktop.impl.portal.Settings=gtk\norg.freedesktop.impl.portal.FileChooser=gtk\n' > "$XDG_CONFIG_HOME/xdg-desktop-portal/portals.conf"
fi
export WAYLAND_DISPLAY=aerobox-for-linux-test
export GDK_BACKEND=wayland
export GSK_RENDERER=cairo
export GTK_ANIMATIONS=0
export G_DEBUG=fatal-criticals
export GTK_A11Y=none
export XDG_CURRENT_DESKTOP=GNOME
# Opt-in regression check for desktops without SVG/Pixbuf loader packages.
if [ "${AEROBOX_TEST_NO_SVG:-0}" = 1 ]; then
  : > "$test_dir/pixbuf-loaders.cache"
  export GDK_PIXBUF_MODULE_FILE="$test_dir/pixbuf-loaders.cache"
fi
unset DISPLAY
# Weston headless dimensions are logical pixels; --scale sets buffer density.
set --
case "$(weston --help 2>&1)" in *--fake-seat*) set -- --fake-seat ;; esac
weston --backend=headless-backend.so --use-pixman --width="$test_width" --height=1000 --scale="$test_scale" --socket="$WAYLAND_DISPLAY" --idle-time=0 --no-config --log="$test_dir/weston.log" "$@" &
weston_pid=$!
attempt=0
while [ ! -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]; do
  attempt=$((attempt+1))
  if [ "$attempt" -ge 50 ]; then cat "$test_dir/weston.log"; exit 1; fi
  sleep 0.1
done
dbus-run-session -- sh -c '
  gsettings set org.gnome.desktop.wm.preferences button-layout ":close"
  gsettings set org.gnome.desktop.interface font-name "$AEROBOX_TEST_FONT"
  gsettings set org.gnome.desktop.interface text-scaling-factor "$AEROBOX_TEST_TEXT_SCALE"
  if [ "$GTK_IM_MODULE" = ibus ]; then
    export IBUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/ibus-test.sock"
    ibus-daemon --panel=disable --emoji-extension=disable --cache=none --address="$IBUS_ADDRESS" > "$XDG_CACHE_HOME/ibus.log" 2>&1 &
    ibus_pid=$!
    trap '\''kill "$ibus_pid" 2>/dev/null || true; wait "$ibus_pid" 2>/dev/null || true'\'' EXIT
    gjs "$AEROBOX_TEST_SCRIPTS/test-wayland-ibus.js"
    "$@"
  else
    exec "$@"
  fi
' sh "$binary" --data-dir "$test_dir/data" --smoke-test "$output_dir/home.png"
test -s "$output_dir/home.png"
