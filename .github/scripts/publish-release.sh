#!/usr/bin/env bash
set -euo pipefail

assets=(dist/AeroBoxForLinux-linux-amd64.tar.gz)
for abi in arm64-v8a armeabi-v7a x86_64 x86; do
  assets+=("dist/AeroBox-${RELEASE_VERSION}-${abi}.apk")
done
for asset in "${assets[@]}"; do
  test -s "$asset" || { printf 'Missing release asset: %s\n' "$asset" >&2; exit 1; }
done

previous_tag=$(git describe --tags --match 'v[0-9]*' --abbrev=0 "$GITHUB_SHA^" 2>/dev/null || true)
release_range="$GITHUB_SHA"
if [[ -n "$previous_tag" ]]; then
  release_range="$previous_tag..$GITHUB_SHA"
fi
notes_file="$RUNNER_TEMP/release-notes.md"
source_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/blob/$GITHUB_SHA"
{
  printf 'AeroBox %s — Android 与 Linux\n\n' "$GITHUB_REF_NAME"
  printf 'Android：按设备架构下载 APK。Linux：下载 amd64 压缩包，解压后运行 ./install.sh。\n\n'
  git log --no-merges --format='- %s (%h)' "$release_range"
  printf '\n[Android 使用说明](%s/android/README.md) · [Linux 安装与使用](%s/linux/README.md)\n' "$source_url" "$source_url"
} > "$notes_file"

# One publisher owns the release. Keep it a draft until all five assets exist.
if ! gh release view "$GITHUB_REF_NAME" >/dev/null 2>&1; then
  gh release create "$GITHUB_REF_NAME" --verify-tag --draft \
    --title "AeroBox $GITHUB_REF_NAME" --notes-file "$notes_file"
fi
gh release upload "$GITHUB_REF_NAME" "${assets[@]}" --clobber
gh release edit "$GITHUB_REF_NAME" --draft=false \
  --prerelease="$RELEASE_PRERELEASE" \
  --title "AeroBox $GITHUB_REF_NAME" --notes-file "$notes_file"
