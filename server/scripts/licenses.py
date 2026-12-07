#!/usr/bin/env python3
"""Maintain the server's additions to the embedded core's license bundle."""

import argparse
import concurrent.futures
import hashlib
import io
import os
from pathlib import Path
import re
import tarfile
import tomllib
import urllib.request


SERVER = Path(__file__).resolve().parents[1]
ROOT = SERVER.parent
INHERITED = ROOT / "android/rust/vendor/shoes/licenses/dependencies.txt"
OUTPUT = SERVER / "licenses/dependencies.txt"
PROJECT_PACKAGES = {
    "aerobox-server",
    "aerobox-crypto",
    "aerobox-primitives",
    "aerobox-tls-cert-policy",
    "shoes",  # Its complete license is copied separately by package.sh.
}
LOCAL = {"ml-dsa": ROOT / "android/rust/vendor/ml-dsa"}
# These published crates omit their repository-root license files. Fetch the
# exact source revision recorded in their .cargo_vcs_info.json, never HEAD.
UPSTREAM = {
    ("alloc-stdlib", "0.2.4"): (
        "https://raw.githubusercontent.com/dropbox/rust-alloc-no-stdlib/ae42d22078b98549e987d2f03d12df7b984fde47/LICENSE",
        "c0c56f26d9c051cac4d200c34c84e7ae9aaa853e01a982a1df08b09931e518ae",
    ),
    ("shadowsocks-service", "1.25.0"): (
        "https://raw.githubusercontent.com/shadowsocks/shadowsocks-rust/ab388c7466d21f979430e33cc9ef10e22fb05955/LICENSE",
        "b453481258ecf6dbe1ec0fb2efa621de6035fcddbee0868cb71b8ffc4c0c4782",
    ),
    ("yamux", "0.14.1"): (
        "https://raw.githubusercontent.com/paritytech/yamux/cc3d0e89f615ef4f329f7a246c95a8ff1e8cc12d/LICENSE-MIT",
        "ec353d4fecf7963b4c054384557e5dbc3c7a717997eb4a3815b315721a6aa75a",
    ),
}


def packages(text):
    return set(re.findall(r"^Package: (\S+) (\S+)$", text, re.M))


def required():
    inherited = packages(INHERITED.read_text())
    return sorted(
        (
            p
            for p in tomllib.loads((SERVER / "Cargo.lock").read_text())["package"]
            if p["name"] not in PROJECT_PACKAGES
            and (p["name"], p["version"]) not in inherited
        ),
        key=lambda p: (p["name"], p["version"]),
    )


def verified_download(url, checksum, local_candidates=()):
    cache = SERVER / "target/license-sources" / checksum
    for path in (*local_candidates, cache):
        if path.is_file():
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() == checksum:
                return data
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"Checksum mismatch: {url}")
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_bytes(data)
    return data


def is_notice(name):
    return name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE"))


def collect(package):
    name, version = package["name"], package["version"]
    if "checksum" in package:
        source = f"https://crates.io/crates/{name}/{version}"
        cargo_dir = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
        archives = sorted(
            (cargo_dir / "registry/cache").glob(f"*/{name}-{version}.crate")
        )
        data = verified_download(
            f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
            package["checksum"],
            archives,
        )
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            manifest = tomllib.loads(
                archive.extractfile(f"{name}-{version}/Cargo.toml").read().decode()
            )
            notices = {
                Path(member.name).name: archive.extractfile(member).read()
                for member in archive.getmembers()
                if member.isfile()
                and len(Path(member.name).parts) == 2
                and is_notice(Path(member.name).name)
            }
    else:
        directory = LOCAL[name]  # Fail on any unaccounted-for local dependency.
        source = str(directory.relative_to(ROOT))
        manifest = tomllib.loads((directory / "Cargo.toml").read_text())
        notices = {
            p.name: p.read_bytes()
            for p in sorted(directory.iterdir())
            if p.is_file() and is_notice(p.name)
        }
    if not notices and (name, version) in UPSTREAM:
        source, checksum = UPSTREAM[(name, version)]
        notices = {source.rsplit("/", 1)[1]: verified_download(source, checksum)}
    if not notices:
        raise ValueError(f"No license text found for {name} {version}")
    return package, manifest["package"], source, notices


def generate():
    sections = [
        "Server supplemental dependency licenses\n\n"
        "Generated from server/Cargo.lock by server/scripts/licenses.py --generate.\n"
        "Combined with licenses/dependencies.txt from the embedded shoes core, this\n"
        "covers all locked third-party package versions, including build and other\n"
        "platform dependencies. Extra entries do not imply linkage into a Linux binary.\n"
        "Registry archives and repository clarifications are verified by SHA-256.\n"
        "Identical license texts are included once and referenced by their SHA-256.\n\n"
    ]
    texts = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for package, manifest, source, notices in pool.map(collect, required()):
            section = [
                f"Package: {package['name']} {package['version']}",
                f"Source: {source}",
            ]
            if "checksum" in package:
                section.append(f"Crate checksum: {package['checksum']}")
            section.append(
                f"Declared license: {manifest.get('license', manifest.get('license-file', 'see text'))}"
            )
            if manifest.get("repository"):
                section.append(f"Repository: {manifest['repository']}")
            for name, data in sorted(notices.items()):
                digest = hashlib.sha256(data).hexdigest()
                texts[digest] = data.decode("utf-8")
                section.append(f"License text: {digest} ({name})")
            sections.append("\n".join(section) + "\n\n")
    for digest, body in sorted(texts.items()):
        sections.append(f"===== License text: {digest} =====\n\n{body}\n\n")
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text("".join(sections))


def check():
    text = OUTPUT.read_text()
    present = packages(text)
    missing = [
        (p["name"], p["version"])
        for p in required()
        if (p["name"], p["version"]) not in present
    ]
    if missing:
        raise ValueError(
            f"Missing server license notices: {missing}; run python3 server/scripts/licenses.py --generate"
        )
    referenced = set(re.findall(r"^License text: ([0-9a-f]{64}) \(", text, re.M))
    included = set(
        re.findall(r"^===== License text: ([0-9a-f]{64}) =====$", text, re.M)
    )
    if referenced != included:
        raise ValueError("Incomplete server license texts; regenerate the notices")
    blocks = re.split(
        r"^===== License text: ([0-9a-f]{64}) =====\n\n", text, flags=re.M
    )
    for index in range(1, len(blocks), 2):
        digest, body = blocks[index], blocks[index + 1]
        if hashlib.sha256(body[:-2].encode()).hexdigest() != digest:
            raise ValueError(f"Corrupted server license text: {digest}")
    print(f"Server license notices cover {len(required())} additional package versions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--generate",
        action="store_true",
        help="regenerate using SHA-256 verified crate and upstream sources",
    )
    args = parser.parse_args()
    if args.generate:
        generate()
    check()
