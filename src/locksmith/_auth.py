"""httpx auth that adds a bearer token per request without keeping it in a header dict."""

from __future__ import annotations

from collections.abc import Callable, Generator

import httpx

from ._secret import Secret

TokenSource = str | Secret | Callable[[], str]


def as_source(token: TokenSource) -> Secret | Callable[[], str]:
    if isinstance(token, Secret):
        return token
    if isinstance(token, str):
        if not token:
            raise ValueError("token is empty")
        return Secret(token)
    if callable(token):
        return token
    raise TypeError("token must be a str or a callable returning one")


def resolve(source: Secret | Callable[[], str]) -> Secret:
    if isinstance(source, Secret):
        return source
    value = source()
    if isinstance(value, Secret):
        return value
    if not isinstance(value, str) or not value:
        raise TypeError("the token callback must return a non-empty str")
    return Secret(value)


class BearerAuth(httpx.Auth):
    """Adds `Authorization: Bearer <token>`, asking a callback for the token on every request."""

    def __init__(self, token: TokenSource) -> None:
        self._source = as_source(token)

    def current(self) -> Secret:
        return resolve(self._source)

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Authorization"] = "Bearer " + self.current().reveal()
        yield request

    def __repr__(self) -> str:
        return "BearerAuth(<redacted>)"
