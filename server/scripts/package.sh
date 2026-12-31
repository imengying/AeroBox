#!/usr/bin/env bash
set -euo pipefail

binary=$(realpath "${1:?expected binary path}")
arch=${2:?expected amd64 or arm64}
libc=${3:?expected glibc or musl}
version=${4:?expected release version}
server_dir=$(cd "$(dirname "$0")/.." && pwd)
repo_root=$(cd "$server_dir/.." && pwd)
bundle=AeroBoxServer-linux-$arch-$libc
output=${AEROBOX_PACKAGE_DIR:-${CARGO_TARGET_DIR:-$repo_root/target}/packages}
staging=$(mktemp -d)
trap 'rm -rf "$staging"' EXIT

case "$arch" in
  amd64) machine="Advanced Micro Devices X86-64" ;;
  arm64) machine="AArch64" ;;
  *) printf 'Unknown architecture: %s\n' "$arch" >&2; exit 2 ;;
esac
export LC_ALL=C
header=$(readelf -hW "$binary")
segments=$(readelf -lW "$binary")
dynamic=$(readelf -dW "$binary")
grep -Fq "$machine" <<< "$header"
case "$libc" in
  glibc) grep -Eq 'Requesting program interpreter: .*ld-linux-' <<< "$segments" ;;
  musl) if grep -q INTERP <<< "$segments" || grep -q NEEDED <<< "$dynamic"; then
          echo 'Expected a static musl executable' >&2
          exit 1
        fi ;;
  *) printf 'Unknown libc: %s\n' "$libc" >&2; exit 2 ;;
esac
dest=$staging/$bundle
mkdir -p "$dest" "$output"
install -m 755 "$binary" "$dest/aerobox-server"
strip --strip-unneeded "$dest/aerobox-server"
actual_version=$("$dest/aerobox-server" --version)
if [[ "$actual_version" != "aerobox-server $version" ]]; then
  printf 'Expected aerobox-server %s, got %s\n' "$version" "$actual_version" >&2
  exit 1
fi
install -m 644 "$server_dir/config.example.json" "$server_dir/tsubasa.example.json" "$dest/"
tar -C "$staging" -czf "$staging/$bundle.tar.gz" "$bundle"
mv "$staging/$bundle.tar.gz" "$output/$bundle.tar.gz"
