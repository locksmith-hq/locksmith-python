#!/usr/bin/env python3
"""A scripted Locksmith server for SDK tests. Standard library only, so every language's test
suite can start it the same way:

    python3 fixtures/mock_server.py fixtures/scenarios/agent-relay.json

It binds 127.0.0.1 on a free port and prints one line, `PORT <n>`, then serves the scenario's
steps in order: each request must match the next step's `request`, and gets that step's
`response`. The control plane and the gateway are the same base URL here.

    GET /__mock/verify   -> {"ok": bool, "errors": [...], "remaining": n}

A test calls it at the end and fails unless `ok` is true (every step was used, in order, and
nothing else was called). Matching rules for a step's `request`:
  method, path         exact
  query                every listed key has that value (others may be present)
  headers              every listed header (case-insensitive) has that value; "*" means present
  absent_headers       none of these headers are sent
  json                 the body parses as JSON and equals this value exactly
"""

import json
import socketserver
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class State:
    def __init__(self, steps):
        self.steps = steps
        self.i = 0
        self.errors = []
        self.lock = threading.Lock()


def check(step_req, method, path, query, headers, body):
    problems = []
    if step_req.get("method", "GET").upper() != method:
        problems.append(f"method {method} != {step_req.get('method')}")
    if step_req["path"] != path:
        problems.append(f"path {path} != {step_req['path']}")
    for k, v in step_req.get("query", {}).items():
        got = query.get(k)
        if got is None or got[0] != str(v):
            problems.append(f"query {k}={got} != {v}")
    lower = {k.lower(): v for k, v in headers.items()}
    for k, v in step_req.get("headers", {}).items():
        got = lower.get(k.lower())
        if got is None or (v != "*" and got != v):
            # Never echo a credential header's value into the report.
            problems.append(f"header {k} missing or different")
    for k in step_req.get("absent_headers", []):
        if k.lower() in lower:
            problems.append(f"header {k} must not be sent")
    if "json" in step_req:
        try:
            got = json.loads(body or b"null")
        except ValueError:
            got = "<not json>"
        if got != step_req["json"]:
            problems.append("json body differs")
    return problems


def handler(state):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def _send(self, status, payload, headers=None, content_type="application/json"):
            data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _handle(self):
            url = urllib.parse.urlsplit(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            if url.path == "/__mock/verify":
                with state.lock:
                    errors = list(state.errors)
                    remaining = len(state.steps) - state.i
                    if remaining:
                        errors.append(f"{remaining} step(s) never called, next: {state.steps[state.i].get('name', state.i)}")
                return self._send(200, {"ok": not errors, "errors": errors, "remaining": remaining})
            with state.lock:
                if state.i >= len(state.steps):
                    state.errors.append(f"unexpected {self.command} {url.path}")
                    return self._send(599, {"error": "mock_unexpected_call"})
                step = state.steps[state.i]
                state.i += 1
                problems = check(step["request"], self.command, url.path,
                                 urllib.parse.parse_qs(url.query), dict(self.headers), body)
                if problems:
                    state.errors.append(f"step {step.get('name', state.i - 1)}: " + "; ".join(problems))
            resp = step["response"]
            if "json" in resp:
                payload = resp["json"]
            else:
                payload = resp.get("body", "").encode()
            self._send(resp.get("status", 200), payload, resp.get("headers"),
                       resp.get("content_type", "application/json"))

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

    return H


class Server(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer also looks up the host's DNS name here, which takes many seconds on macOS. Nothing uses it.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        scenario = json.load(f)
    state = State(scenario["steps"])
    server = Server(("127.0.0.1", 0), handler(state))
    print(f"PORT {server.server_address[1]}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
