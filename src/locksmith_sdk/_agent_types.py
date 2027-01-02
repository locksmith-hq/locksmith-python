"""Result types of the agent client. None of them shows a credential in its repr or str."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ._secret import Secret


@dataclass(frozen=True)
class RelayResponse:
    """What the upstream answered, through the gateway (already redacted by it).

    `status` is the upstream's status: a 404 or 500 here is data, not an SDK error. `body` is bytes,
    decoded from the gateway's `body` (text) or `body_base64` (anything else).
    """

    status: int
    headers: list[tuple[str, str]]
    body: bytes = field(repr=False)

    def header(self, name: str) -> str | None:
        """The first header with this name (case-insensitive), or None."""
        lower = name.lower()
        for k, v in self.headers:
            if k.lower() == lower:
                return v
        return None

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding)

    def json(self) -> Any:
        return json.loads(self.body)

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def __repr__(self) -> str:
        return f"RelayResponse(status={self.status}, headers={self.headers!r}, body=<{len(self.body)} bytes>)"


class AwsCredentials:
    """Short-lived AWS credentials from POST /v1/aws/credentials.

    `secret_access_key` and `session_token` are `Secret` holders: call `.reveal()` where you hand them to
    an AWS SDK, or `credential_process_json()` to print the AWS CLI `credential_process` document.
    """

    __slots__ = ("version", "access_key_id", "secret_access_key", "session_token", "expiration")

    def __init__(
        self,
        *,
        version: int,
        access_key_id: str,
        secret_access_key: Secret,
        session_token: Secret,
        expiration: datetime,
    ) -> None:
        self.version = version
        self.access_key_id = access_key_id
        self.secret_access_key = secret_access_key
        self.session_token = session_token
        self.expiration = expiration

    def credential_process(self) -> dict[str, Any]:
        """The `credential_process` shape, values revealed. Meant for the AWS CLI's stdout only."""
        return {
            "Version": self.version,
            "AccessKeyId": self.access_key_id,
            "SecretAccessKey": self.secret_access_key.reveal(),
            "SessionToken": self.session_token.reveal(),
            "Expiration": self.expiration.isoformat().replace("+00:00", "Z"),
        }

    def credential_process_json(self) -> str:
        """`json.dumps(credential_process())`: print this from a `credential_process` helper."""
        return json.dumps(self.credential_process())

    def __repr__(self) -> str:
        return (
            f"AwsCredentials(access_key_id={self.access_key_id!r}, secret_access_key=<redacted>, "
            f"session_token=<redacted>, expiration={self.expiration.isoformat()!r})"
        )

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("AwsCredentials cannot be pickled")


class GcpCredentials:
    """A short-lived Google Cloud access token from POST /v1/gcp/credentials.

    `access_token` is a `Secret` holder: call `.reveal()` where you hand it to a Google Cloud client.
    """

    __slots__ = ("access_token", "service_account", "expires_at")

    def __init__(self, *, access_token: Secret, service_account: str, expires_at: datetime) -> None:
        self.access_token = access_token
        self.service_account = service_account
        self.expires_at = expires_at

    def __repr__(self) -> str:
        return (
            f"GcpCredentials(service_account={self.service_account!r}, access_token=<redacted>, "
            f"expires_at={self.expires_at.isoformat()!r})"
        )

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("GcpCredentials cannot be pickled")
