#!/usr/bin/env bash
# BASH_ENV sources this in each CI shell; nested shells reuse the same output.
if [[ "${AEROBOX_CI_LOG_ACTIVE:-}" != 1 ]]; then
    export AEROBOX_CI_LOG_ACTIVE=1
    mkdir -p "$GITHUB_WORKSPACE/linux/target/build-logs"
    exec > >(tee -a "$GITHUB_WORKSPACE/linux/target/build-logs/build.log") 2>&1
fi
