#!/usr/bin/env bash
set -euo pipefail

source_dir="${1:?JNI artifact directory is required}"
shift
(( $# > 0 )) || { printf 'At least one ABI is required\n' >&2; exit 2; }
: "${AEROBOX_JNI_DIR:?JNI output directory is required}"
: "${AEROBOX_BUILD_PROFILE:?Build profile is required}"
expected_revision="$(git rev-parse HEAD)"

# Artifacts come from the native jobs in this workflow run. Reject a different
# checkout/profile or an incomplete download before copying any library.
for abi in "$@"; do
  case "$abi" in
    arm64-v8a|armeabi-v7a|x86_64|x86) ;;
    *) printf 'Unknown Android ABI: %s\n' "$abi" >&2; exit 2 ;;
  esac
  [[ "$(cat "$source_dir/$abi/revision")" == "$expected_revision" ]] || {
    printf 'JNI revision does not match this checkout: %s\n' "$abi" >&2; exit 1;
  }
  [[ "$(cat "$source_dir/$abi/profile")" == "$AEROBOX_BUILD_PROFILE" ]] || {
    printf 'JNI build profile mismatch: %s\n' "$abi" >&2; exit 1;
  }
  (cd "$source_dir/$abi" && sha256sum --check --strict SHA256SUMS)
done
for abi in "$@"; do
  mkdir -p "$AEROBOX_JNI_DIR/$abi"
  cp -- "$source_dir/$abi/libaerobox.so" "$AEROBOX_JNI_DIR/$abi/libaerobox.so"
done
