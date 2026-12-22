"""Shared fixtures: the scripted mock server from fixtures/ and the canary values."""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "fixtures"
SCENARIOS = sorted(p.stem for p in (FIXTURES / "scenarios").glob("*.json"))
CANARY: dict[str, str] = json.loads((FIXTURES / "canary.json").read_text())["values"]


class MockServer:
    def __init__(self, scenario: str) -> None:
        self.proc = subprocess.Popen(
            [
                sys.executable,
                str(FIXTURES / "mock_server.py"),
                str(FIXTURES / "scenarios" / f"{scenario}.json"),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline().strip()
        if not line.startswith("PORT "):
            self.proc.kill()
            raise RuntimeError(f"mock server did not start: {line!r}")
        self.url = f"http://127.0.0.1:{int(line.split()[1])}"

    def verify(self) -> dict[str, Any]:
        report: dict[str, Any] = httpx.get(f"{self.url}/__mock/verify").json()
        return report

    def stop(self) -> None:
        self.proc.kill()
        self.proc.wait(timeout=5)
        if self.proc.stdout is not None:
            self.proc.stdout.close()


@pytest.fixture
def mock_server() -> Iterator[type[MockServer]]:
    started: list[MockServer] = []

    def start(scenario: str) -> MockServer:
        server = MockServer(scenario)
        started.append(server)
        return server

    yield start  # type: ignore[misc]
    for s in started:
        s.stop()
