#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
variant="${1:?Usage: package-apk.sh beta|release}"
if (( $# != 1 )) || [[ "$variant" != beta && "$variant" != release ]]; then
  printf 'Usage: package-apk.sh beta|release\n' >&2
  exit 2
fi
version="${AEROBOX_VERSION_NAME:-}"
if [[ -n "$version" && ! "$version" =~ ^[0-9][0-9A-Za-z.+-]*$ ]]; then
  printf 'Invalid APK version: %s\n' "$version" >&2
  exit 2
fi
source_dir="$project_dir/app/build/outputs/apk/$variant"
dist_dir="$source_dir/dist"
apksigner="${ANDROID_SDK_ROOT:?Android SDK directory is required}/build-tools/37.0.0/apksigner"
[[ -x "$apksigner" ]] || { printf 'apksigner not found: %s\n' "$apksigner" >&2; exit 1; }
shopt -s nullglob
apks=("$source_dir"/*.apk)
if (( ${#apks[@]} != 1 )); then
  printf 'Expected one arm64 APK in %s, found %s\n' "$source_dir" "${#apks[@]}" >&2
  exit 1
fi
apk="${apks[0]}"

# Inspect the packaged library, not only the filename or Gradle configuration.
python3 - "$apk" <<'PY'
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as apk:
    libraries = [name for name in apk.namelist() if name.startswith('lib/') and name.endswith('.so')]
abis = {name.split('/')[1] for name in libraries}
if abis != {'arm64-v8a'} or libraries.count('lib/arm64-v8a/libaerobox.so') != 1:
    raise SystemExit(f'Expected one arm64 AeroBox JNI library, found: {libraries}')
PY
python3 "$project_dir/rust/scripts/audit-android-dex.py" "$apk"

# CI artifacts and tagged builds intentionally use a fresh testing key.
signing_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/aerobox-signing.XXXXXX")"
trap 'rm -rf -- "$signing_dir"' EXIT
keytool -genkeypair \
  -keystore "$signing_dir/testing.jks" \
  -storepass android -alias androiddebugkey -keypass android \
  -keyalg RSA -keysize 2048 -validity 10000 \
  -dname 'CN=Android Debug,O=Android,C=US'
signed_apk="$signing_dir/AeroBox.apk"
"$apksigner" -J-enable-native-access=ALL-UNNAMED sign \
  --ks "$signing_dir/testing.jks" \
  --ks-key-alias androiddebugkey \
  --ks-pass pass:android --key-pass pass:android \
  --v1-signing-enabled false --v2-signing-enabled false \
  --v3-signing-enabled true --v4-signing-enabled false \
  --out "$signed_apk" "$apk"
"$apksigner" -J-enable-native-access=ALL-UNNAMED \
  verify --min-sdk-version 31 --verbose "$signed_apk"

mkdir -p "$dist_dir"
name="AeroBox-${version:+$version-}arm64-v8a.apk"
install -m 644 -- "$signed_apk" "$dist_dir/$name"
printf 'Prepared APK: %s\n' "$dist_dir/$name"
