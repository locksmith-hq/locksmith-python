"""Token sources, and the httpx auth that adds a bearer token to each request."""

from __future__ import annotations

import inspect
from collections.abc import AsyncGenerator, Awaitable, Callable, Generator
from typing import Any

import httpx

from ._secret import Secret

SyncTokenSource = str | Secret | Callable[[], str | Secret]
# The async clients also take a callback that returns an awaitable (an `async def`).
TokenSource = str | Secret | Callable[[], str | Secret | Awaitable[str | Secret]]
Source = Secret | Callable[[], Any]


def as_source(token: TokenSource, what: str = "token") -> Source:
    if isinstance(token, str | Secret):
        if not token:
            raise ValueError(f"{what} is empty")
        return token if isinstance(token, Secret) else Secret(token)
    if callable(token):
        return token
    raise TypeError(f"{what} must be a str, a Secret or a callable returning one")


def _checked(value: Any) -> Secret:
    if inspect.isawaitable(value):
        if inspect.iscoroutine(value):
            value.close()  # or Python warns that it was never awaited
        raise TypeError("an async token callback needs the async client")
    if not isinstance(value, str | Secret) or not value:
        raise TypeError("the token callback must return a non-empty str")
    return value if isinstance(value, Secret) else Secret(value)


def resolve(source: Source) -> Secret:
    return source if isinstance(source, Secret) else _checked(source())


async def aresolve(source: Source) -> Secret:
    if isinstance(source, Secret):
        return source
    value = source()
    return _checked(await value if inspect.isawaitable(value) else value)


class BearerAuth(httpx.Auth):
    """Adds `Authorization: Bearer <token>`, asking a callback for the token on every request."""

    def __init__(self, token: TokenSource) -> None:
        self._source = as_source(token)

    def held(self) -> Secret | None:
        """The fixed token, when there is one (a callback's is not kept)."""
        return self._source if isinstance(self._source, Secret) else None

    def sync_auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Authorization"] = "Bearer " + resolve(self._source).reveal()
        yield request

    async def async_auth_flow(self, request: httpx.Request) -> AsyncGenerator[httpx.Request, httpx.Response]:
        request.headers["Authorization"] = "Bearer " + (await aresolve(self._source)).reveal()
        yield request

    def __repr__(self) -> str:
        return "BearerAuth(<redacted>)"
