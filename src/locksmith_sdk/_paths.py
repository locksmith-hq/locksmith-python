"""Path parameters."""

from __future__ import annotations

from urllib.parse import quote


def path_segment(value: object) -> str:
    """One escaped path segment.

    An empty or dot segment is refused: the HTTP client would resolve it, and the call would reach another
    resource.
    """
    text = str(value)
    if text in ("", ".", ".."):
        raise ValueError('an id must not be empty, "." or ".."')
    return quote(text, safe="")
