#!/usr/bin/env bash
set -euo pipefail

: "${ANDROID_SDK_ROOT:?ANDROID_SDK_ROOT is required}"
: "${ANDROID_NDK_VERSION:?ANDROID_NDK_VERSION is required}"

SDKMANAGER="${ANDROID_SDK_ROOT}/cmdline-tools/latest/bin/sdkmanager"
if [ ! -x "${SDKMANAGER}" ]; then
  echo "::error::sdkmanager not found at ${SDKMANAGER}"
  exit 1
fi

(
  set +o pipefail
  yes | "${SDKMANAGER}" --licenses >/dev/null
)
case "${1:-all}" in
  all) "${SDKMANAGER}" "platforms;android-37.2" "build-tools;37.0.0" "ndk;${ANDROID_NDK_VERSION}" ;;
  ndk) "${SDKMANAGER}" "ndk;${ANDROID_NDK_VERSION}" ;;
  *) printf 'Usage: %s [all|ndk]\n' "$0" >&2; exit 2 ;;
esac
echo "ANDROID_NDK_HOME=${ANDROID_SDK_ROOT}/ndk/${ANDROID_NDK_VERSION}" >> "${GITHUB_ENV}"
