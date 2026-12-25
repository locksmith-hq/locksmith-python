"""The friendly management client: auth, the org header, errors and paging around the generated code."""

from __future__ import annotations

import os
import sys
from collections.abc import AsyncIterator, Callable, Iterator
from types import ModuleType
from typing import Any

import httpx

from ._auth import BearerAuth, TokenSource
from ._secret import Secret
from .errors import DEFAULT_TIMEOUT, LocksmithError, from_response, transport_error
from .management.client import AuthenticatedClient
from .management.types import UNSET

ORG_HEADER = "X-Locksmith-Org"
API_KEY_ENV = "LOCKSMITH_API_KEY"

Endpoint = ModuleType | Callable[..., Any]


def _module(endpoint: Endpoint) -> ModuleType:
    """Accept a generated endpoint module (`locksmith_sdk.management.api.agents.list_agents`) or any of its
    functions (`list_agents.sync`)."""
    if isinstance(endpoint, ModuleType):
        mod: ModuleType | None = endpoint
    else:
        mod = sys.modules.get(getattr(endpoint, "__module__", ""))
    if mod is None or not hasattr(mod, "_get_kwargs") or not hasattr(mod, "_parse_response"):
        raise TypeError("pass a generated endpoint module from locksmith_sdk.management.api")
    return mod


def _next_cursor(page: Any, current: str | None) -> str | None:
    nxt = getattr(page, "next_", None)
    if nxt is None or nxt is UNSET or nxt == "":
        return None
    if nxt == current:  # it would loop forever
        raise LocksmithError(200, title="the server repeated a page cursor")
    return str(nxt)


class Locksmith:
    """Client for the management API (spec/control-plane.json).

        from locksmith_sdk import Locksmith
        from locksmith_sdk.management.api.agents import get_agent, list_agents

        with Locksmith("https://locksmith.example.com", token=person_token, org="org_team") as ls:
            agent = ls.call(get_agent, agent_id="agt_a")
            for a in ls.paginate(list_agents, limit=50):
                print(a.name)

    `token` is an API key, a person's access token, or a callable that returns a fresh one (it is asked on
    every request; the async methods also take an async callable). Left out, the API key in the
    `LOCKSMITH_API_KEY` environment variable is used.
    `org` sends `X-Locksmith-Org` to act in a team workspace. `call` returns the parsed 2xx body
    and raises `LocksmithError` otherwise. `api` is the generated client, for calling `sync_detailed` and
    friends directly.
    """

    def __init__(
        self,
        base_url: str,
        *,
        token: TokenSource | None = None,
        org: str | None = None,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
        async_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not base_url or "://" not in base_url:
            raise ValueError("base_url must be an absolute URL")
        if token is None:
            token = os.environ.get(API_KEY_ENV) or None
            if token is None:
                raise ValueError(f"token is missing: pass it, or set {API_KEY_ENV}")
        self._base_url = base_url.rstrip("/")
        self._org = org
        self._auth = BearerAuth(token)
        headers = {ORG_HEADER: org} if org else {}
        self._http = httpx.Client(
            base_url=self._base_url,
            auth=self._auth,
            headers=headers,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )
        self._ahttp = httpx.AsyncClient(
            base_url=self._base_url,
            auth=self._auth,
            headers=headers,
            timeout=timeout,
            transport=async_transport,
            follow_redirects=False,
        )
        # The generated client gets our httpx clients, so it never holds the token itself.
        self.api = AuthenticatedClient(base_url=self._base_url, token="")
        self.api.set_httpx_client(self._http)
        self.api.set_async_httpx_client(self._ahttp)

    def __repr__(self) -> str:
        org = f", org={self._org!r}" if self._org else ""
        return f"Locksmith(base_url={self._base_url!r}{org})"

    def _secrets(self) -> list[Secret | None]:
        return [self._auth.held()]

    def _finish(self, mod: ModuleType, response: httpx.Response) -> Any:
        if not 200 <= response.status_code < 300:
            raise from_response(response.status_code, response.content, self._secrets())
        if not response.content:
            return None
        try:
            return mod._parse_response(client=self.api, response=response)
        except (ValueError, KeyError, TypeError):
            raise LocksmithError(response.status_code, title="unexpected response body") from None

    # -- sync --------------------------------------------------------------------------------------
    def call(self, endpoint: Endpoint, /, **kwargs: Any) -> Any:
        """Call one generated endpoint and return its parsed 2xx body (None for an empty one)."""
        mod = _module(endpoint)
        try:
            response = self._http.request(**mod._get_kwargs(**kwargs))
        except httpx.HTTPError as exc:
            raise transport_error(exc) from None
        return self._finish(mod, response)

    def pages(self, endpoint: Endpoint, /, *, limit: int | None = None, **kwargs: Any) -> Iterator[Any]:
        """Yield each page of a `{items, next}` list, passing `next` back as `cursor`."""
        cursor = kwargs.pop("cursor", None)
        while True:
            args = dict(kwargs)
            if limit is not None:
                args["limit"] = limit
            if cursor is not None:
                args["cursor"] = cursor
            page = self.call(endpoint, **args)
            yield page
            cursor = _next_cursor(page, cursor)
            if cursor is None:
                return

    def paginate(self, endpoint: Endpoint, /, *, limit: int | None = None, **kwargs: Any) -> Iterator[Any]:
        """Yield every item of a `{items, next}` list across all pages."""
        for page in self.pages(endpoint, limit=limit, **kwargs):
            yield from page.items

    # -- async -------------------------------------------------------------------------------------
    async def call_async(self, endpoint: Endpoint, /, **kwargs: Any) -> Any:
        mod = _module(endpoint)
        try:
            response = await self._ahttp.request(**mod._get_kwargs(**kwargs))
        except httpx.HTTPError as exc:
            raise transport_error(exc) from None
        return self._finish(mod, response)

    async def pages_async(
        self, endpoint: Endpoint, /, *, limit: int | None = None, **kwargs: Any
    ) -> AsyncIterator[Any]:
        cursor = kwargs.pop("cursor", None)
        while True:
            args = dict(kwargs)
            if limit is not None:
                args["limit"] = limit
            if cursor is not None:
                args["cursor"] = cursor
            page = await self.call_async(endpoint, **args)
            yield page
            cursor = _next_cursor(page, cursor)
            if cursor is None:
                return

    async def paginate_async(
        self, endpoint: Endpoint, /, *, limit: int | None = None, **kwargs: Any
    ) -> AsyncIterator[Any]:
        async for page in self.pages_async(endpoint, limit=limit, **kwargs):
            for item in page.items:
                yield item

    # -- lifecycle ---------------------------------------------------------------------------------
    def close(self) -> None:
        self._http.close()

    async def aclose(self) -> None:
        await self._ahttp.aclose()
        self._http.close()

    def __enter__(self) -> Locksmith:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    async def __aenter__(self) -> Locksmith:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()
