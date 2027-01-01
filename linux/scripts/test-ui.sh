#!/bin/sh
set -eu
repo_root=$(cd "$(dirname "$0")/../.." && pwd)
target_dir=${CARGO_TARGET_DIR:-"$repo_root/target"}
test_scale=${AEROBOX_TEST_SCALE:-1}
case "$test_scale" in 1|1.25|2) ;; *) printf '%s\n' 'AEROBOX_TEST_SCALE must be 1, 1.25 or 2' >&2; exit 1 ;; esac
test_width=${AEROBOX_TEST_WIDTH:-1400}
case "$test_width" in 480|1400|1920) ;; *) printf '%s\n' 'AEROBOX_TEST_WIDTH must be 480, 1400 or 1920' >&2; exit 1 ;; esac
binary=${1:-"$target_dir/debug/AeroBox"}
binary=$(realpath "$binary")
output_path="$target_dir/ui-smoke"
if [ "$test_scale" != 1 ]; then output_path="$output_path/scale-$test_scale"; fi
if [ "$test_width" != 1400 ]; then output_path="$output_path/width-$test_width"; fi
mkdir -p "$output_path"
output_dir=$(realpath "$output_path")
rm -f "$output_dir"/*.png

test_dir=$(mktemp -d)
cleanup() {
  rm -rf "$test_dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

export XDG_CONFIG_HOME="$test_dir/config"
export XDG_DATA_HOME="$test_dir/data"
export XDG_CACHE_HOME="$test_dir/cache"
export XDG_STATE_HOME="$test_dir/state"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME"

export AEROBOX_TEST_SCALE="$test_scale"
export AEROBOX_TEST_WIDTH="$test_width"

"$binary" --data-dir "$test_dir/data" --smoke-test "$output_dir/home.png"

for name in home.png home-dark.png home-16pt.png nodes.png subscriptions.png subscriptions-error.png import-sub-dark.png import-sub-error.png rules.png rule-editor.png connections.png logs.png settings.png settings-error.png settings-menu.png settings-full.png settings-dark.png recovery.png; do
  if [ ! -s "$output_dir/$name" ]; then
    printf 'Missing or empty screenshot: %s\n' "$output_dir/$name" >&2
    exit 1
  fi
done
