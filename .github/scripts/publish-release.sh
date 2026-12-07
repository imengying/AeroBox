#!/usr/bin/env bash
set -euo pipefail

assets=(dist/AeroBoxForLinux-linux-amd64.tar.gz "dist/AeroBox-${RELEASE_VERSION}-arm64-v8a.apk")
for arch in amd64 arm64; do
  for libc in glibc musl; do
    assets+=("dist/AeroBoxServer-linux-$arch-$libc.tar.gz")
  done
done
for asset in "${assets[@]}"; do
  test -s "$asset" || { printf 'Missing release asset: %s\n' "$asset" >&2; exit 1; }
done
(
  cd dist
  basenames=()
  for asset in "${assets[@]}"; do
    basenames+=("$(basename -- "$asset")")
  done
  sha256sum "${basenames[@]}" > SHA256SUMS
)
assets+=(dist/SHA256SUMS)

test "$(git rev-parse "refs/tags/$RELEASE_TAG^{commit}")" = "$RELEASE_SHA"
test "$(git rev-parse HEAD)" = "$RELEASE_SHA"
previous_tag=$(git describe --tags --match 'v[0-9]*' --abbrev=0 "$RELEASE_SHA^" 2>/dev/null || true)
release_range="$RELEASE_SHA"
if [[ -n "$previous_tag" ]]; then
  release_range="$previous_tag..$RELEASE_SHA"
fi
notes_file="$RUNNER_TEMP/release-notes.md"
source_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/blob/$RELEASE_SHA"
{
  printf 'AeroBox %s — Android、Linux 桌面与节点服务端\n\n' "$RELEASE_TAG"
  printf 'Android：下载 arm64-v8a APK。Linux：下载 amd64 压缩包，解压后运行 ./install.sh。\n\n'
  printf '节点服务端按 CPU 架构与 libc 下载 AeroBoxServer 压缩包。\n\n'
  printf 'Android 正式发布包使用仓库正式签名密钥签名；所有发布文件均提供 `SHA256SUMS` 校验清单。\n\n'
  git log --no-merges --format='- %s (%h)' "$release_range"
  printf '\n[Android 使用说明](%s/README.md#android-使用) · [Linux 安装与使用](%s/README.md#linux-使用) · [节点服务端](%s/README.md#节点服务端)\n' "$source_url" "$source_url" "$source_url"
} > "$notes_file"

# One publisher owns the release. Keep it a draft until all assets exist.
if ! gh release view "$RELEASE_TAG" >/dev/null 2>&1; then
  gh release create "$RELEASE_TAG" --verify-tag --draft \
    --title "AeroBox $RELEASE_TAG" --notes-file "$notes_file"
fi
gh release upload "$RELEASE_TAG" "${assets[@]}" --clobber
gh release edit "$RELEASE_TAG" --draft=false \
  --prerelease="$RELEASE_PRERELEASE" \
  --title "AeroBox $RELEASE_TAG" --notes-file "$notes_file"
