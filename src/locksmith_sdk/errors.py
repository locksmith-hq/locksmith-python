"""The one error type of the SDK."""

from __future__ import annotations

import json
from http import HTTPStatus
from typing import Any

from ._secret import Secret, scrub

DEFAULT_TIMEOUT = 30.0


class LocksmithError(Exception):
    """A call to Locksmith failed.

    `status` is the HTTP status (0 when no response arrived). A control-plane problem (RFC 9457) fills
    `title`, `detail` and `type`; a gateway refusal fills `error` (a fixed slug such as `no_grant`),
    `request_id`, `detail` when the gateway explains the refusal and, for `bad_request`, `reason`. No field
    ever holds a token or a secret.
    """

    def __init__(
        self,
        status: int,
        *,
        title: str | None = None,
        detail: str | None = None,
        type: str | None = None,
        error: str | None = None,
        request_id: str | None = None,
        reason: str | None = None,
    ) -> None:
        self.status = status
        self.title = title
        self.detail = detail
        self.type = type
        self.error = error
        self.request_id = request_id
        self.reason = reason
        super().__init__(self._message())

    def _message(self) -> str:
        if self.status == 0:
            return f"Locksmith call failed: {self.title or 'no response'}"
        parts = [str(self.status)]
        if self.error:
            parts.append(self.error)
            if self.reason:
                parts.append(f"({self.reason})")
        if self.title:
            parts.append(self.title)
        text = " ".join(parts)
        if self.detail:
            text += f": {self.detail}"
        if self.request_id:
            text += f" (request_id {self.request_id})"
        return text

    def __repr__(self) -> str:
        fields = ("status", "error", "reason", "title", "detail", "request_id")
        shown = ", ".join(f"{f}={getattr(self, f)!r}" for f in fields if getattr(self, f) not in (None, ""))
        return f"LocksmithError({shown})"

    def __reduce__(self) -> tuple[Any, ...]:
        kwargs = {k: getattr(self, k) for k in ("title", "detail", "type", "error", "request_id", "reason")}
        return (_rebuild, (self.status, kwargs))


def _rebuild(status: int, kwargs: dict[str, Any]) -> LocksmithError:
    return LocksmithError(status, **kwargs)


def _str_field(body: dict[str, Any], key: str, secrets: list[Secret | None]) -> str | None:
    v = body.get(key)
    return scrub(v, secrets)[:1000] if isinstance(v, str) else None


def from_response(status: int, content: bytes, secrets: list[Secret | None]) -> LocksmithError:
    """Build the error for a non-2xx answer. Only known fields are read; server text is scrubbed of
    every value this client holds, so even a server that echoed one could not leak it through here."""
    try:
        body = json.loads(content) if content else None
    except ValueError:
        body = None
    if isinstance(body, dict) and isinstance(body.get("error"), str):
        return LocksmithError(
            status,
            error=_str_field(body, "error", secrets),
            request_id=_str_field(body, "request_id", secrets),
            reason=_str_field(body, "reason", secrets),
            # The gateway calls its explanation `message`.
            detail=_str_field(body, "message", secrets),
        )
    if isinstance(body, dict) and isinstance(body.get("title"), str):
        return LocksmithError(
            status,
            title=_str_field(body, "title", secrets),
            detail=_str_field(body, "detail", secrets),
            type=_str_field(body, "type", secrets),
        )
    try:
        phrase = HTTPStatus(status).phrase
    except ValueError:
        phrase = None
    return LocksmithError(status, title=phrase)


def transport_error(exc: BaseException) -> LocksmithError:
    """No response arrived. Only the exception's class name is kept, never its text."""
    return LocksmithError(0, title=f"no response ({type(exc).__name__})")
