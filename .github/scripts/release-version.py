#!/usr/bin/env python3
"""Validate the shared release tag before either platform starts building."""
import os
import re
import subprocess


def release_version(tag: str) -> dict[str, str]:
    number = r"(?:0|[1-9][0-9]*)"
    identifier = r"[0-9A-Za-z-]+"
    match = re.fullmatch(
        rf"v({number})\.({number})\.({number})"
        rf"(?:-({identifier}(?:\.{identifier})*))?"
        rf"(?:\+({identifier}(?:\.{identifier})*))?",
        tag,
    )
    if not match:
        raise ValueError("Expected vMAJOR.MINOR.PATCH, optionally with a SemVer suffix")
    major, minor, patch = map(int, match.group(1, 2, 3))
    prerelease = match.group(4)
    if prerelease and any(
        part.isdigit() and len(part) > 1 and part.startswith("0")
        for part in prerelease.split(".")
    ):
        raise ValueError("Numeric prerelease identifiers must not have leading zeroes")
    code = major * 10000 + minor * 100 + patch
    if minor > 99 or patch > 99 or not 0 < code <= 2100000000:
        raise ValueError("Android versionCode requires MINOR/PATCH <= 99 and a code in 1..2100000000")
    return {
        "version": tag[1:],
        "version_code": str(code),
        "prerelease": str(bool(prerelease)).lower(),
    }


if __name__ == "__main__":
    tag = os.environ.get("RELEASE_TAG") or os.environ["GITHUB_REF_NAME"]
    values = release_version(tag)
    sha = subprocess.check_output(
        ["git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"], text=True
    ).strip()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if sha != head:
        raise ValueError("Checkout must match the selected release tag")
    values.update(tag=tag, sha=sha)
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for key, value in values.items():
            print(f"{key}={value}", file=output)
