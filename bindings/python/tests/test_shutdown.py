"""Interpreter exit with a sign-in still pending must neither crash nor hang."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from fake_issuer import FakeIssuer


def run_child(body: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, "-X", "faulthandler", "-c", textwrap.dedent(body), *arguments],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    for failure in ("Fatal Python error", "Exception ignored", "Event loop is closed"):
        assert failure not in result.stderr, result.stderr
    return result


@pytest.mark.parametrize("abandon", ["task", "future", "loop"])
def test_exit_with_a_pending_wait(issuer: FakeIssuer, tmp_path: Path, abandon: str) -> None:
    # A sign-in waits up to ten minutes: the exit hook must cancel it, and a
    # completion for a loop already closed must be dropped quietly.
    result = run_child(
        """
        import asyncio
        import sys
        import roomkit_auth
        from roomkit_auth import _native

        directory, origin, abandon = sys.argv[1:]
        kept = []

        async def main():
            auth = roomkit_auth.ChatGpt._replaying(directory, "Example App", origin)
            sign_in = await auth.sign_in()
            if abandon == "task":
                kept.append(asyncio.create_task(sign_in.wait()))
            else:
                kept.append(sign_in._native.wait())
            await asyncio.sleep(0.05)

        if abandon == "loop":
            loop = asyncio.new_event_loop()
            loop.run_until_complete(main())
            loop.close()
        else:
            asyncio.run(main())
        print("pending", _native._activity())
        """,
        str(tmp_path / "auth"),
        issuer.origin,
        abandon,
    )
    assert result.stdout.startswith("pending ")
