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
export GTK_IM_MODULE=simple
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
weston --backend=headless-backend.so --use-pixman --width="$test_width" --height=1000 --scale="$test_scale" --socket="$WAYLAND_DISPLAY" --idle-time=0 --no-config --log="$test_dir/weston.log" &
weston_pid=$!
attempt=0
while [ ! -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" ]; do
  attempt=$((attempt+1))
  if [ "$attempt" -ge 50 ]; then cat "$test_dir/weston.log"; exit 1; fi
  sleep 0.1
done
dbus-run-session -- sh -c '
  gsettings set org.gnome.desktop.wm.preferences button-layout ":close"
  gsettings set org.gnome.desktop.interface font-name "Sans 11"
  gsettings set org.gnome.desktop.interface text-scaling-factor 1.0
  exec "$@"
' sh "$binary" --data-dir "$test_dir/data" --smoke-test "$output_dir/home.png"
test -s "$output_dir/home.png"
