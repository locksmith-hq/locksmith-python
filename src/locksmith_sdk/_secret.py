"""A holder for a credential string that never shows its value."""

from __future__ import annotations

from typing import NoReturn

REDACTED = "<redacted>"


class Secret:
    """Holds a credential: an enrollment secret, an OIDC token, an agent or person token, an AWS secret.

    `str`, `repr`, `format` and f-strings show `<redacted>`; it cannot be pickled or copied, and it is not
    JSON serialisable. Call `reveal()` only where the value goes on the wire.
    """

    __slots__ = ("_v",)
    _v: str

    def __init__(self, value: str) -> None:
        if not isinstance(value, str):
            raise TypeError("Secret holds a str")
        object.__setattr__(self, "_v", value)

    def reveal(self) -> str:
        """The value, for the one place that puts it on the wire."""
        return self._v

    def __repr__(self) -> str:
        return f"Secret({REDACTED})"

    def __str__(self) -> str:
        return REDACTED

    def __format__(self, spec: str) -> str:
        return REDACTED

    def __bool__(self) -> bool:
        return bool(self._v)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("Secret is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("Secret is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("Secret cannot be pickled")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("Secret cannot be pickled")

    def __copy__(self) -> NoReturn:
        raise TypeError("Secret cannot be copied")

    def __deepcopy__(self, memo: object) -> NoReturn:
        raise TypeError("Secret cannot be copied")

    def __eq__(self, other: object) -> bool:
        return self is other

    def __hash__(self) -> int:
        return id(self)


def scrub(text: str, secrets: list[Secret | None]) -> str:
    """Replace any held value that appears in text (for server text put in an error)."""
    for s in secrets:
        if s is not None and s.reveal():
            text = text.replace(s.reveal(), REDACTED)
    return text
