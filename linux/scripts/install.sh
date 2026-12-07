#!/bin/sh
set -eu
package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
install_prefix=${PREFIX:-"$HOME/.local"}
mkdir -p "$install_prefix/bin"
# Replace atomically so installing an update also works while AeroBox is running.
stage_binary=$(mktemp "$install_prefix/bin/.AeroBox.XXXXXX")
trap 'rm -f "$stage_binary"' EXIT
trap 'exit 1' HUP INT TERM
# Restrict user-local installs to the owning user so a setcap'd binary cannot
# be invoked by other local accounts on a multi-user machine.
if [ "$(id -u)" -eq 0 ]; then
  binary_mode=755
else
  binary_mode=700
fi
install -m"$binary_mode" "$package_dir/AeroBox" "$stage_binary"
mv -f "$stage_binary" "$install_prefix/bin/AeroBox"
install -Dm644 "$package_dir/io.github.imengying.AeroBoxForLinux.png" "$install_prefix/share/icons/hicolor/512x512/apps/io.github.imengying.AeroBoxForLinux.png"
# Absolute Exec also works when ~/.local/bin is not in the graphical session PATH.
"$install_prefix/bin/AeroBox" --install-desktop "$install_prefix"
if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database "$install_prefix/share/applications" || true; fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then gtk-update-icon-cache -q -f -t "$install_prefix/share/icons/hicolor" || true; fi
"$install_prefix/bin/AeroBox" --version
printf 'Installed: %s/bin/AeroBox\nLaunch AeroBox from your application menu.\n更新后请完全退出正在运行的 AeroBox，再从应用菜单启动。\n' "$install_prefix"
