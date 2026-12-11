#!/usr/bin/env python3
"""Build the Python wheel, inspect it, and test it installed in a fresh environment.

The tests run against a local fake issuer: nothing contacts OpenAI.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from email.parser import BytesParser
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "roomkit_auth"
NOTICES = f"{PACKAGE}/licenses/native_dependencies.txt"
MATURIN = ("uv", "tool", "run", "--from", "maturin>=1.15,<2", "maturin")
# What the tests need beside the wheel: the fake issuer signs with cryptography,
# and stubtest compares the native module with its stub.
TEST_REQUIREMENTS = ("pytest>=8,<10", "cryptography>=44", "mypy>=1.18,<2")


def run(*arguments: str, cwd: Path = ROOT) -> None:
    subprocess.run(arguments, cwd=cwd, check=True)


def build_wheel(work: Path) -> Path:
    wheels = work / "wheels"
    run(*MATURIN, "build", "--locked", "--interpreter", sys.executable, "--out", str(wheels))
    (wheel,) = wheels.glob("*.whl")
    return wheel


def tracked_files() -> set[str]:
    listing = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT, text=True)
    return set(listing.split("\0")) - {""}


def check_wheel(wheel: Path, work: Path, version: str) -> None:
    """The wheel holds the package, its native module, stubs and notices, nothing else."""
    tracked = tracked_files()
    with zipfile.ZipFile(wheel) as archive:
        names = [name for name in archive.namelist() if not name.endswith("/")]
        notices = work / "native_dependencies.txt"
        notices.write_bytes(archive.read(NOTICES))
        (metadata_name,) = [name for name in names if name.endswith(".dist-info/METADATA")]
        metadata = archive.read(metadata_name)
    native = [
        name
        for name in names
        if PurePosixPath(name).parent == PurePosixPath(PACKAGE)
        and PurePosixPath(name).name.startswith("_native.")
        and PurePosixPath(name).suffix in (".so", ".pyd")
    ]
    assert len(native) == 1, native
    for required in ("__init__.py", "_errors.py", "_native.pyi", "py.typed"):
        assert f"{PACKAGE}/{required}" in names, required
    # Untracked or ignored local files must not reach the wheel.
    unexpected = []
    for name in names:
        top, _, relative = name.partition("/")
        if name in native:
            continue
        if top.endswith(".dist-info"):
            path = PurePosixPath(relative)
            allowed = (
                relative in ("METADATA", "WHEEL", "RECORD")
                # The software bill of materials maturin writes.
                or (str(path.parent) == "sboms" and path.name.endswith(".cyclonedx.json"))
                or (
                    relative.startswith("licenses/")
                    and relative.removeprefix("licenses/") in tracked
                )
            )
        else:
            allowed = top == PACKAGE and f"python/{name}" in tracked
        if not allowed:
            unexpected.append(name)
    assert not unexpected, f"{wheel.name} holds unexpected files: {unexpected}"
    run(sys.executable, str(ROOT / "scripts/native-notices.py"), "check", str(notices))

    message = BytesParser().parsebytes(metadata)
    assert message["Version"] == version, message["Version"]
    assert message["License-Expression"] == "MIT"
    assert {"LICENSE", f"python/{NOTICES}"} <= set(message.get_all("License-File", []))
    assert not message.get_all("Requires-Dist"), "the package must have no dependency"


def test_installed(wheel: Path, work: Path) -> None:
    environment = work / "environment"
    run("uv", "venv", "--python", sys.executable, str(environment))
    python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    run("uv", "pip", "install", "--python", str(python), str(wheel), *TEST_REQUIREMENTS)
    # From the work directory and isolated, so that the sources in python/ stay
    # out of reach and only the installed wheel is imported.
    tests = str(ROOT / "bindings/python/tests")
    if os.name == "nt":
        # The local fake issuer suite uses the Unix file store. Windows ships
        # the Credential Manager backend and refuses file-backed tokens.
        run(str(python), "-I", "-m", "pytest", "-q", str(Path(tests) / "test_errors.py"), cwd=work)
        run(
            str(python),
            "-I",
            "-c",
            "from roomkit_auth import ChatGpt; from tempfile import TemporaryDirectory; "
            "d = TemporaryDirectory(); "
            "assert ChatGpt(d.name, 'Release test', keychain='roomkit-auth-ci').accounts() == []",
            cwd=work,
        )
    else:
        run(str(python), "-I", "-m", "pytest", "-p", "no:cacheprovider", "-q", tests, cwd=work)
    run(str(python), "-I", "-m", "mypy.stubtest", f"{PACKAGE}._native", cwd=work)
    run(
        str(python),
        "-I",
        "-m",
        "mypy",
        "--strict",
        "--no-incremental",
        str(ROOT / "python" / PACKAGE),
        cwd=work,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wheel", type=Path, help="Check this prebuilt wheel")
    options = parser.parse_args()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    crate = tomllib.loads((ROOT / "bindings/python/Cargo.toml").read_text())["package"]["version"]
    assert project == crate, f"pyproject.toml {project} and bindings/python {crate} differ"
    with tempfile.TemporaryDirectory(prefix="roomkit-auth-python-") as temporary:
        work = Path(temporary)
        wheel = options.wheel.resolve() if options.wheel else build_wheel(work)
        check_wheel(wheel, work, project)
        test_installed(wheel, work)


if __name__ == "__main__":
    main()
