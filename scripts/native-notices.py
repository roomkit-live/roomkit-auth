#!/usr/bin/env python3
"""Write or check the third-party notices bundled with the Python wheel.

The wheel links the Rust dependencies of bindings/python statically, so it ships
their license texts. They come from the locked Cargo registry sources, license
files nested in a package included; no notice is fetched from the network. They
cover what the wheel links on the platforms it supports, Linux and macOS: the
crates only Android, Windows or UEFI builds link are left out. Run after a
dependency change:

    python scripts/native-notices.py write
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "bindings/python/Cargo.toml"
OUTPUT = ROOT / "python/roomkit_auth/licenses/native_dependencies.txt"
TITLE = (
    "Third-party notices for the roomkit-auth native extension.\n\n"
    "License texts from locked dependency sources.\n"
)
NOTICE_PREFIXES = ("license", "copying", "copyright", "notice")
# The targets of the wheels: what their extension links.
PLATFORMS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
)


def cargo_metadata() -> dict[str, Any]:
    return json.loads(
        subprocess.check_output(
            [
                "cargo",
                "metadata",
                "--manifest-path",
                str(MANIFEST),
                "--format-version",
                "1",
                "--locked",
                *(option for platform in PLATFORMS for option in ("--filter-platform", platform)),
            ],
            text=True,
        )
    )


def key(package: dict[str, Any]) -> str:
    return f"{package['name']}-{package['version']}"


def shipped(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """Locked registry packages the extension links: normal dependencies of the root."""
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    reached: set[str] = set()
    pending = [metadata["resolve"]["root"]]
    while pending:
        current = pending.pop()
        if current in reached:
            continue
        reached.add(current)
        pending.extend(
            dependency["pkg"]
            for dependency in nodes[current]["deps"]
            if any(kind["kind"] is None for kind in dependency["dep_kinds"])
        )
    return sorted(
        (packages[package_id] for package_id in reached if packages[package_id]["source"]),
        key=lambda package: (package["name"], package["version"]),
    )


def notice_files(package: dict[str, Any]) -> list[tuple[str, Path]]:
    """A package's notice files as (name in its heading, path): its own, then nested ones."""
    source = Path(package["manifest_path"]).parent
    found = sorted(
        path
        for path in source.rglob("*")
        if path.is_file() and path.name.lower().startswith(NOTICE_PREFIXES)
    )
    own = [path for path in found if path.parent == source]
    if not own:
        raise RuntimeError(f"Inspect missing notices for {key(package)}")
    nested = [path for path in found if path.parent != source]
    return [(path.relative_to(source).as_posix(), path) for path in own + nested]


def render(metadata: dict[str, Any]) -> str:
    parts = [TITLE]
    for package in shipped(metadata):
        for name, path in notice_files(package):
            parts.append(
                f"\n--- {key(package)}/{name} ({package['license']}) ---\n\n"
                + path.read_text(encoding="utf-8")
            )
    text = "".join(parts)
    return "\n".join(line.rstrip() for line in text.splitlines()) + "\n"


def uncovered(notices: str) -> list[str]:
    """Shipped packages that have no notice."""
    return [
        key(package)
        for package in shipped(cargo_metadata())
        if f"\n--- {key(package)}/" not in notices
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=["write", "check"])
    parser.add_argument("notices", nargs="?", type=Path, help="Notices file to check")
    options = parser.parse_args()
    if options.action == "write":
        OUTPUT.write_text(render(cargo_metadata()), encoding="utf-8")
        return
    notices = options.notices or OUTPUT
    missing = uncovered(notices.read_text(encoding="utf-8"))
    if missing:
        sys.exit(f"{notices}: no notice for {', '.join(missing)}")
    print(f"{notices}: notices cover every locked normal dependency")


if __name__ == "__main__":
    main()
