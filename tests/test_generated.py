"""The generated packages import on every supported Python (CI runs 3.10 to 3.13)."""

from __future__ import annotations

import importlib
import pkgutil

import locksmith_sdk._gateway
import locksmith_sdk.management


def test_every_generated_module_imports() -> None:
    count = 0
    for pkg in (locksmith_sdk.management, locksmith_sdk._gateway):
        for info in pkgutil.walk_packages(pkg.__path__, pkg.__name__ + "."):
            importlib.import_module(info.name)
            count += 1
    assert count > 300
