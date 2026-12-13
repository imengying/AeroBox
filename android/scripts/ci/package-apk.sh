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

umask 077
signing_dir="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/aerobox-signing.XXXXXX")"
chmod 700 "$signing_dir"
trap 'rm -rf -- "$signing_dir"' EXIT
signed_apk="$signing_dir/AeroBox.apk"

if [[ "$variant" == release ]]; then
  for required_var in KEYSTORE_BASE64 KEYSTORE_PASSWORD KEY_ALIAS KEY_PASSWORD; do
    if [[ -z "${!required_var:-}" ]]; then
      printf 'Missing required release signing secret: %s\n' "$required_var" >&2
      exit 1
    fi
  done
  release_keystore="$signing_dir/release.keystore"
  python3 - "$release_keystore" <<'PY'
import base64
import binascii
import os
import re
import sys
import urllib.parse

raw = os.environ["KEYSTORE_BASE64"]
# Remove BOM, zero-width chars, and surrounding quotes if pasted with them.
raw = raw.lstrip("\ufeff").replace("\u200b", "").strip()
if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
    raw = raw[1:-1].strip()
# Handle data URI prefixes such as data:application/octet-stream;base64,...
if raw.startswith("data:") and ";base64," in raw[:128]:
    raw = raw.split(";base64,", 1)[1]
# Handle literal \r / \n escape sequences from JSON/env copies.
raw = raw.replace("\\r", "").replace("\\n", "")
# Strip PEM / Windows certutil armor header/footer lines if present.
lines = [
    line.strip()
    for line in raw.splitlines()
    if line.strip() and not line.strip().startswith("-----")
]
cleaned = "".join(re.sub(r"\s+", "", line) for line in lines)
# Handle URL percent-encoded base64 (e.g. %2B, %2F, %3D) and trailing zsh EOL '%' marker.
if re.search(r"%(?:2[BbFf]|3[Dd])", cleaned):
    cleaned = urllib.parse.unquote(cleaned)
cleaned = cleaned.rstrip("%")
# Accept URL-safe base64 alphabet (- and _) and missing trailing '=' padding.
cleaned = cleaned.replace("-", "+").replace("_", "/")
if cleaned and len(cleaned) % 4 in (2, 3):
    cleaned += "=" * (4 - (len(cleaned) % 4))

bad_chars = sorted({ch for ch in cleaned if ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="})
if bad_chars:
    codes = ", ".join(f"U+{ord(ch):04X}" for ch in bad_chars[:8])
    raise SystemExit(
        f"KEYSTORE_BASE64 contains {len(bad_chars)} non-base64 character(s) ({codes}); "
        "ensure the GitHub Secret holds base64-encoded keystore bytes (e.g. `base64 -w0 release.jks`)."
    )
try:
    data = base64.b64decode(cleaned, validate=True)
except binascii.Error as exc:
    raise SystemExit(
        f"Failed to base64-decode KEYSTORE_BASE64 (cleaned length={len(cleaned)}): {exc}"
    ) from None
if not data:
    raise SystemExit("Decoded KEYSTORE_BASE64 is empty")
# Sanity-check common keystore binary headers (JKS, JCEKS, PKCS12 DER SEQUENCE).
if not (data.startswith(b"\xfe\xed\xfe\xed") or data.startswith(b"\xce\xce\xce\xce") or data[:1] == b"\x30"):
    raise SystemExit(
        f"Decoded KEYSTORE_BASE64 ({len(data)} bytes) does not start with a JKS/JCEKS/PKCS12 header; "
        "verify KEYSTORE_BASE64 was encoded from the keystore file itself."
    )
path = sys.argv[1]
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "wb") as handle:
    handle.write(data)
PY
  KEY_ALIAS="$(printf '%s' "$KEY_ALIAS" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  KEYSTORE_PASSWORD="${KEYSTORE_PASSWORD%$'\n'}"
  KEYSTORE_PASSWORD="${KEYSTORE_PASSWORD%$'\r'}"
  KEY_PASSWORD="${KEY_PASSWORD%$'\n'}"
  KEY_PASSWORD="${KEY_PASSWORD%$'\r'}"
  export KEYSTORE_PASSWORD KEY_PASSWORD
  "$apksigner" -J-enable-native-access=ALL-UNNAMED sign \
    --ks "$release_keystore" \
    --ks-key-alias "$KEY_ALIAS" \
    --ks-pass env:KEYSTORE_PASSWORD --key-pass env:KEY_PASSWORD \
    --v1-signing-enabled false --v2-signing-enabled false \
    --v3-signing-enabled true --v4-signing-enabled false \
    --out "$signed_apk" "$apk"
  verify_output="$("$apksigner" -J-enable-native-access=ALL-UNNAMED \
    verify --min-sdk-version 31 --print-certs --verbose "$signed_apk")"
  printf '%s\n' "$verify_output"
  if grep -q 'CN=Android Debug' <<<"$verify_output"; then
    printf 'Refusing to package release APK signed with a debug certificate\n' >&2
    exit 1
  fi
else
  # CI beta test artifacts use a fresh ephemeral testing key when release secrets are absent.
  keytool -genkeypair \
    -keystore "$signing_dir/testing.jks" \
    -storepass android -alias androiddebugkey -keypass android \
    -keyalg RSA -keysize 2048 -validity 10000 \
    -dname 'CN=Android Debug,O=Android,C=US'
  "$apksigner" -J-enable-native-access=ALL-UNNAMED sign \
    --ks "$signing_dir/testing.jks" \
    --ks-key-alias androiddebugkey \
    --ks-pass pass:android --key-pass pass:android \
    --v1-signing-enabled false --v2-signing-enabled false \
    --v3-signing-enabled true --v4-signing-enabled false \
    --out "$signed_apk" "$apk"
  "$apksigner" -J-enable-native-access=ALL-UNNAMED \
    verify --min-sdk-version 31 --verbose "$signed_apk"
fi

mkdir -p "$dist_dir"
name="AeroBox-${version:+$version-}arm64-v8a.apk"
install -m 644 -- "$signed_apk" "$dist_dir/$name"
printf 'Prepared APK: %s\n' "$dist_dir/$name"
