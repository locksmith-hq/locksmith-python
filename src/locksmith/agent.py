"""The agent client: get and refresh an agent token, list grants, relay calls, AWS credentials, MCP upstreams.

It never holds or returns a stored secret value: the gateway injects the secret into the relayed call and
redacts the answer. The only credentials it keeps are the agent's own (enrollment secret or OIDC token, and
the short-lived agent token), each in a `Secret` holder.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import os
import threading
from collections.abc import Callable, Generator, Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import httpx
from dateutil.parser import isoparse

from ._agent_types import AwsCredentials, RelayResponse
from ._auth import as_source, resolve
from ._gateway.models.grant_list import GrantList
from ._secret import Secret
from .errors import LocksmithError, from_response, transport_error

REFRESH_BEFORE = timedelta(seconds=60)
# A token can arrive already stale (expired, or within REFRESH_BEFORE because of clock skew). The client
# then exchanges once more before the call, and uses the second token whatever its expiry says: two
# exchanges at most per call, never a loop.
MAX_EXCHANGES = 2
DEFAULT_TIMEOUT = 30.0

TokenInput = str | Secret | Callable[[], str]
Headers = Mapping[str, str] | Sequence[Sequence[str]]


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _env(name: str) -> str | None:
    return os.environ.get(name) or None


def _base(url: str | None, what: str) -> str:
    if not url or "://" not in url:
        raise ValueError(f"{what} must be an absolute URL")
    return url.rstrip("/")


def _origin(url: str) -> str:
    u = httpx.URL(url)
    port = f":{u.port}" if u.port else ""
    return f"{u.scheme}://{u.host}{port}".lower()


class _Token:
    __slots__ = ("secret", "expires_at")

    def __init__(self, secret: Secret, expires_at: datetime | None) -> None:
        self.secret = secret
        self.expires_at = expires_at  # None: a caller-supplied token we cannot see into

    def fresh(self, now: datetime) -> bool:
        return self.expires_at is None or now < self.expires_at - REFRESH_BEFORE

    def __repr__(self) -> str:
        return "_Token(<redacted>)"


class _AgentBase:
    """Configuration and the parts with no I/O, shared by the sync and async clients."""

    def __init__(
        self,
        *,
        gateway_url: str | None = None,
        control_plane_url: str | None = None,
        enrollment_secret: str | Secret | None = None,
        workload_policy: str | None = None,
        oidc_token: TokenInput | None = None,
        token: TokenInput | None = None,
    ) -> None:
        self._gateway_url = _base(gateway_url or _env("LOCKSMITH_GATEWAY_URL"), "gateway_url")
        if enrollment_secret is None and workload_policy is None and token is None:
            enrollment_secret = _env("LOCKSMITH_ENROLLMENT_SECRET")
        given = [enrollment_secret is not None, workload_policy is not None, token is not None]
        if sum(given) != 1:
            raise ValueError(
                "give exactly one of enrollment_secret, workload_policy (with oidc_token) or token"
            )
        if workload_policy is not None and oidc_token is None:
            raise ValueError("workload_policy needs oidc_token")
        if oidc_token is not None and workload_policy is None:
            raise ValueError("oidc_token needs workload_policy")

        self._enrollment: Secret | None = None
        self._oidc: Secret | Callable[[], str] | None = None
        self._policy = workload_policy
        self._static: Secret | Callable[[], str] | None = None
        if enrollment_secret is not None:
            self._enrollment = (
                enrollment_secret if isinstance(enrollment_secret, Secret) else Secret(enrollment_secret)
            )
            if not self._enrollment:
                raise ValueError("enrollment_secret is empty")
        elif workload_policy is not None:
            self._oidc = as_source(oidc_token)  # type: ignore[arg-type]
        else:
            self._static = as_source(token)  # type: ignore[arg-type]

        self._control_plane_url: str | None = None
        if self._static is None:
            self._control_plane_url = _base(
                control_plane_url or _env("LOCKSMITH_CONTROL_PLANE_URL"), "control_plane_url"
            )
        self._gateway_origin = _origin(self._gateway_url)
        self._current: _Token | None = None
        self._now: Callable[[], datetime] = _utcnow

    def __repr__(self) -> str:
        if self._enrollment is not None:
            how = "enrollment_secret=<redacted>"
        elif self._policy is not None:
            how = f"workload_policy={self._policy!r}, oidc_token=<redacted>"
        else:
            how = "token=<redacted>"
        return f"{type(self).__name__}(gateway_url={self._gateway_url!r}, {how})"

    @property
    def gateway_url(self) -> str:
        return self._gateway_url

    @property
    def mcp_url(self) -> str:
        """The gateway's MCP endpoint, for MCP clients (use `auth` for the token)."""
        return f"{self._gateway_url}/mcp"

    # -- secrets held, for scrubbing server text -------------------------------------------------------
    def _secrets(self) -> list[Secret | None]:
        held: list[Secret | None] = [self._enrollment]
        for src in (self._oidc, self._static):
            if isinstance(src, Secret):
                held.append(src)
        if self._current is not None:
            held.append(self._current.secret)
        return held

    def _error(self, response: httpx.Response) -> LocksmithError:
        return from_response(response.status_code, response.content, self._secrets())

    # -- token exchange ---------------------------------------------------------------------------------
    def _needs_exchange(self) -> bool:
        return self._current is None or not self._current.fresh(self._now())

    def _exchange_request(self) -> tuple[str, dict[str, str]]:
        """The URL and JSON body of the exchange. Sent without an Authorization header."""
        assert self._control_plane_url is not None
        if self._enrollment is not None:
            return (
                f"{self._control_plane_url}/v1/agent-tokens",
                {"enrollment_secret": self._enrollment.reveal()},
            )
        assert self._oidc is not None and self._policy is not None
        return (
            f"{self._control_plane_url}/v1/workload-tokens",
            {"policy": self._policy, "token": resolve(self._oidc).reveal()},
        )

    def _accept_exchange(self, response: httpx.Response) -> _Token:
        if response.status_code != 200:
            raise self._error(response)
        try:
            body = response.json()
            secret = Secret(body["access_token"])
        except (ValueError, KeyError, TypeError):
            raise LocksmithError(response.status_code, title="unexpected token response") from None
        now = self._now()
        expires_at: datetime | None = None
        try:
            expires_at = isoparse(body["expires_at"])
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            pass
        if expires_at is None:
            seconds = body.get("expires_in")
            expires_at = now + timedelta(seconds=seconds if isinstance(seconds, int) else 0)
        return _Token(secret, expires_at)

    def _static_token(self) -> _Token:
        assert self._static is not None
        return _Token(resolve(self._static), None)

    # -- gateway requests -------------------------------------------------------------------------------
    def _url(self, path: str) -> str:
        return f"{self._gateway_url}{path}"

    @staticmethod
    def _relay_body(
        secret_id: str | UUID,
        version: int,
        method: str,
        url: str,
        headers: Headers | None,
        body: str | bytes | bytearray | memoryview | None,
    ) -> dict[str, Any]:
        wire: dict[str, Any] = {"secret_id": str(secret_id), "version": version, "method": method, "url": url}
        if headers is not None:
            items = headers.items() if isinstance(headers, Mapping) else headers
            wire["headers"] = [[str(k), str(v)] for k, v in items]
        if isinstance(body, str):
            wire["body"] = body
        elif body is not None:
            wire["body_base64"] = base64.b64encode(bytes(body)).decode("ascii")
        return wire

    def _relay_result(self, response: httpx.Response) -> RelayResponse:
        if response.status_code != 200:
            raise self._error(response)
        try:
            data = response.json()
            status = int(data["status"])
            headers = [(str(k), str(v)) for k, v in data.get("headers") or []]
            if data.get("body_base64") is not None:
                content = base64.b64decode(data["body_base64"], validate=True)
            elif data.get("body") is not None:
                content = str(data["body"]).encode("utf-8")
            else:
                content = b""
        except (ValueError, KeyError, TypeError, binascii.Error):
            raise LocksmithError(response.status_code, title="unexpected relay response") from None
        return RelayResponse(status=status, headers=headers, body=content)

    @staticmethod
    def _aws_body(
        role_arn: str | None, secret_id: str | UUID | None, duration_secs: int | None
    ) -> dict[str, Any]:
        wire: dict[str, Any] = {}
        if role_arn is not None:
            wire["role_arn"] = role_arn
        if secret_id is not None:
            wire["secret_id"] = str(secret_id)
        if duration_secs is not None:
            wire["duration_secs"] = duration_secs
        return wire

    def _aws_result(self, response: httpx.Response) -> AwsCredentials:
        if response.status_code != 200:
            raise self._error(response)
        try:
            d = response.json()
            expiration = isoparse(d["Expiration"])
            return AwsCredentials(
                version=int(d["Version"]),
                access_key_id=str(d["AccessKeyId"]),
                secret_access_key=Secret(d["SecretAccessKey"]),
                session_token=Secret(d["SessionToken"]),
                expiration=expiration,
            )
        except (ValueError, KeyError, TypeError):
            raise LocksmithError(response.status_code, title="unexpected credentials response") from None

    def _grants_result(self, response: httpx.Response) -> GrantList:
        if response.status_code != 200:
            raise self._error(response)
        try:
            return GrantList.from_dict(response.json())
        except (ValueError, KeyError, TypeError):
            raise LocksmithError(response.status_code, title="unexpected grants response") from None

    def _upstreams_result(self, response: httpx.Response) -> list[str]:
        if response.status_code != 200:
            raise self._error(response)
        try:
            return [str(u) for u in response.json()["upstreams"]]
        except (ValueError, KeyError, TypeError):
            raise LocksmithError(response.status_code, title="unexpected upstreams response") from None


class _GatewayAuth(httpx.Auth):
    """Adds the agent token for the gateway's origin only, and refuses any other origin."""

    def __init__(self, client: AgentClient | AsyncAgentClient) -> None:
        self._client = client

    def __repr__(self) -> str:
        return "GatewayAuth(<redacted>)"

    def _check(self, request: httpx.Request) -> None:
        if _origin(str(request.url)) != self._client._gateway_origin:
            raise LocksmithError(0, title="refused to send the agent token to another origin")

    def sync_auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        self._check(request)
        if not isinstance(self._client, AgentClient):
            raise TypeError("use this auth with an httpx.AsyncClient")
        request.headers["Authorization"] = "Bearer " + self._client._token().reveal()
        yield request

    async def async_auth_flow(self, request: httpx.Request):  # type: ignore[override]
        self._check(request)
        if isinstance(self._client, AsyncAgentClient):
            token = await self._client._token()
        else:
            token = await asyncio.to_thread(self._client._token)
        request.headers["Authorization"] = "Bearer " + token.reveal()
        yield request


class AgentClient(_AgentBase):
    """The agent client (blocking). Thread-safe: concurrent callers share one token exchange.

        from locksmith import AgentClient

        with AgentClient(
            gateway_url="https://gateway.example.com",
            control_plane_url="https://locksmith.example.com",
            enrollment_secret=os.environ["LOCKSMITH_ENROLLMENT_SECRET"],
        ) as agent:
            grant = agent.list_grants().grants[0]
            r = agent.relay(grant.secret_id, grant.current_version, "GET", "https://api.example.com/v1/me")
            print(r.status, r.text())

    Exactly one of: `enrollment_secret`; `workload_policy` with `oidc_token` (a str or a callable that
    reads a fresh one, for example from a Kubernetes projected token file); or `token`, an agent token
    you already have (a str or a callable). URLs and the enrollment secret fall back to
    LOCKSMITH_GATEWAY_URL, LOCKSMITH_CONTROL_PLANE_URL and LOCKSMITH_ENROLLMENT_SECRET.
    """

    def __init__(
        self,
        *,
        gateway_url: str | None = None,
        control_plane_url: str | None = None,
        enrollment_secret: str | Secret | None = None,
        workload_policy: str | None = None,
        oidc_token: TokenInput | None = None,
        token: TokenInput | None = None,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        super().__init__(
            gateway_url=gateway_url,
            control_plane_url=control_plane_url,
            enrollment_secret=enrollment_secret,
            workload_policy=workload_policy,
            oidc_token=oidc_token,
            token=token,
        )
        self._lock = threading.Lock()
        self._http = httpx.Client(timeout=timeout, transport=transport)
        self._auth = _GatewayAuth(self)

    @property
    def auth(self) -> httpx.Auth:
        """An `httpx.Auth` that adds a fresh agent token for the gateway's origin and refuses any other,
        for MCP or HTTP clients talking to the gateway directly."""
        return self._auth

    def _token(self) -> Secret:
        if self._static is not None:
            return self._static_token().secret
        with self._lock:
            for _ in range(MAX_EXCHANGES):
                if not self._needs_exchange():
                    break
                url, body = self._exchange_request()
                try:
                    response = self._http.post(url, json=body)
                except httpx.HTTPError as exc:
                    raise transport_error(exc) from None
                self._current = self._accept_exchange(response)
            assert self._current is not None
            return self._current.secret

    def _send(self, method: str, path: str, json: Any = None) -> httpx.Response:
        try:
            return self._http.request(method, self._url(path), json=json, auth=self._auth)
        except httpx.HTTPError as exc:
            raise transport_error(exc) from None

    def list_grants(self) -> GrantList:
        """The agent's unexpired grants: ids, names and versions, never a value."""
        return self._grants_result(self._send("GET", "/v1/grants"))

    def relay(
        self,
        secret_id: str | UUID,
        version: int,
        method: str,
        url: str,
        *,
        headers: Headers | None = None,
        body: str | bytes | bytearray | memoryview | None = None,
    ) -> RelayResponse:
        """Have the gateway send one HTTP call with the granted secret injected.

        A `str` body goes as text (`body`), bytes as `body_base64`. The upstream's status comes back in
        the result, whatever it is; `LocksmithError` is raised only when the gateway itself refuses.
        """
        wire = self._relay_body(secret_id, version, method, url, headers, body)
        return self._relay_result(self._send("POST", "/v1/relay", wire))

    def aws_credentials(
        self,
        *,
        role_arn: str | None = None,
        secret_id: str | UUID | None = None,
        duration_secs: int | None = None,
    ) -> AwsCredentials:
        """Short-lived AWS credentials for a bound role, in the `credential_process` shape."""
        wire = self._aws_body(role_arn, secret_id, duration_secs)
        return self._aws_result(self._send("POST", "/v1/aws/credentials", wire))

    def list_mcp_upstreams(self) -> list[str]:
        """Names of the upstream MCP servers this agent may use through the gateway."""
        return self._upstreams_result(self._send("GET", "/v1/mcp/upstreams"))

    def close(self) -> None:
        self._current = None
        self._http.close()

    def __enter__(self) -> AgentClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class AsyncAgentClient(_AgentBase):
    """The agent client for asyncio. Same options and methods as `AgentClient`, awaited. Concurrent tasks
    share one token exchange."""

    def __init__(
        self,
        *,
        gateway_url: str | None = None,
        control_plane_url: str | None = None,
        enrollment_secret: str | Secret | None = None,
        workload_policy: str | None = None,
        oidc_token: TokenInput | None = None,
        token: TokenInput | None = None,
        timeout: float | httpx.Timeout = DEFAULT_TIMEOUT,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(
            gateway_url=gateway_url,
            control_plane_url=control_plane_url,
            enrollment_secret=enrollment_secret,
            workload_policy=workload_policy,
            oidc_token=oidc_token,
            token=token,
        )
        self._lock = asyncio.Lock()
        self._http = httpx.AsyncClient(timeout=timeout, transport=transport)
        self._auth = _GatewayAuth(self)

    @property
    def auth(self) -> httpx.Auth:
        return self._auth

    async def _token(self) -> Secret:
        if self._static is not None:
            return self._static_token().secret
        async with self._lock:
            for _ in range(MAX_EXCHANGES):
                if not self._needs_exchange():
                    break
                url, body = self._exchange_request()
                try:
                    response = await self._http.post(url, json=body)
                except httpx.HTTPError as exc:
                    raise transport_error(exc) from None
                self._current = self._accept_exchange(response)
            assert self._current is not None
            return self._current.secret

    async def _send(self, method: str, path: str, json: Any = None) -> httpx.Response:
        try:
            return await self._http.request(method, self._url(path), json=json, auth=self._auth)
        except httpx.HTTPError as exc:
            raise transport_error(exc) from None

    async def list_grants(self) -> GrantList:
        return self._grants_result(await self._send("GET", "/v1/grants"))

    async def relay(
        self,
        secret_id: str | UUID,
        version: int,
        method: str,
        url: str,
        *,
        headers: Headers | None = None,
        body: str | bytes | bytearray | memoryview | None = None,
    ) -> RelayResponse:
        wire = self._relay_body(secret_id, version, method, url, headers, body)
        return self._relay_result(await self._send("POST", "/v1/relay", wire))

    async def aws_credentials(
        self,
        *,
        role_arn: str | None = None,
        secret_id: str | UUID | None = None,
        duration_secs: int | None = None,
    ) -> AwsCredentials:
        wire = self._aws_body(role_arn, secret_id, duration_secs)
        return self._aws_result(await self._send("POST", "/v1/aws/credentials", wire))

    async def list_mcp_upstreams(self) -> list[str]:
        return self._upstreams_result(await self._send("GET", "/v1/mcp/upstreams"))

    async def aclose(self) -> None:
        self._current = None
        await self._http.aclose()

    async def __aenter__(self) -> AsyncAgentClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()
