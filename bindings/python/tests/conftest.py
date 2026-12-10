"""Fixtures of the Python tests: a fake issuer and an account manager bound to it.

No test contacts OpenAI. A coroutine test runs in its own event loop.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Iterator
from pathlib import Path

import pytest
import roomkit_auth
from fake_issuer import FakeIssuer


@pytest.hookimpl(tryfirst=True)
def pytest_pyfunc_call(pyfuncitem: pytest.Function) -> bool | None:
    if not inspect.iscoroutinefunction(pyfuncitem.obj):
        return None
    names = pyfuncitem._fixtureinfo.argnames
    asyncio.run(pyfuncitem.obj(**{name: pyfuncitem.funcargs[name] for name in names}))
    return True


@pytest.fixture
def issuer() -> Iterator[FakeIssuer]:
    issuer = FakeIssuer()
    yield issuer
    issuer.close()


@pytest.fixture
def directory(tmp_path: Path) -> Path:
    return tmp_path / "auth"


@pytest.fixture
def auth(issuer: FakeIssuer, directory: Path) -> roomkit_auth.ChatGpt:
    return roomkit_auth.ChatGpt._replaying(directory, "Example App", issuer.origin)
