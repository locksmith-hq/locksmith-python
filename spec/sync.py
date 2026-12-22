#!/usr/bin/env python3
"""Copy the API documents the SDKs are generated from out of the locksmith repository.

    python3 spec/sync.py --from ../locksmith          # a local checkout
    python3 spec/sync.py --ref v0.1.0-beta.6          # a tag, branch or commit on GitHub
    python3 spec/sync.py --check                       # CI: the committed files match spec/SOURCE

What an SDK may call is narrower than what the server serves, so the control-plane document is
filtered: the gateway's `/internal` routes and the `internal` tag go, the browser sign-in routes
(tag `auth`: redirects and cookies) go, the dev-only `dev_org` scheme goes (an SDK always sends a
bearer token), and schemas nothing references any more go. A success body that is not JSON (PEM,
CRL, NDJSON) is described as binary, so every generator hands the caller its bytes. The gateway
document (agent side) is copied as is. Standard library only.

spec/sensitive.json lists the fields that carry a credential. The generators redact them, and
fixtures/validate.py fails when a sync brings a suspicious field nobody has classified.
"""

import argparse
import json
import pathlib
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
REPO = "locksmith-hq/locksmith"
FILES = {
    "control-plane.json": "services/control-plane/openapi.json",
    "gateway.json": "services/gateway/openapi.json",
}
# Not for an SDK: the gateway's own calls, and the console's cookie sign-in.
DROPPED_TAGS = {"internal", "auth"}
METHODS = {"get", "put", "post", "delete", "patch", "head", "options", "trace"}


def load(source: str, rel: str, local: bool) -> dict:
    if local:
        return json.loads((pathlib.Path(source) / rel).read_text())
    url = f"https://raw.githubusercontent.com/{REPO}/{source}/{rel}"
    with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 (fixed https host)
        return json.load(r)


def refs(node, out: set) -> None:
    if isinstance(node, dict):
        r = node.get("$ref")
        if isinstance(r, str) and r.startswith("#/components/"):
            out.add(r)
        for v in node.values():
            refs(v, out)
    elif isinstance(node, list):
        for v in node:
            refs(v, out)


def binary_bodies(op: dict) -> dict:
    """The operation with every non-JSON success body described as binary."""
    responses = {}
    for status, r in op.get("responses", {}).items():
        content = r.get("content")
        if status.startswith("2") and content and "application/json" not in content:
            r = {**r, "content": {ct: {"schema": {"type": "string", "format": "binary"}} for ct in content}}
        responses[status] = r
    return {**op, "responses": responses}


def public_control_plane(doc: dict) -> dict:
    paths = {}
    for path, item in doc["paths"].items():
        if path.startswith("/internal/"):
            continue
        kept = {}
        for method, op in item.items():
            if method in METHODS and DROPPED_TAGS & set(op.get("tags", [])):
                continue
            if method in METHODS and "security" in op:
                sec = [s for s in op["security"] if "dev_org" not in s and "service_token" not in s]
                op = {**op, "security": sec} if sec else {k: v for k, v in op.items() if k != "security"}
            kept[method] = binary_bodies(op) if method in METHODS else op
        if any(m in METHODS for m in kept):
            paths[path] = kept
    doc = {**doc, "paths": paths}
    comps = dict(doc.get("components", {}))
    schemes = {k: v for k, v in comps.get("securitySchemes", {}).items() if k not in ("dev_org", "service_token")}
    comps["securitySchemes"] = schemes
    doc["components"] = comps
    doc["tags"] = [t for t in doc.get("tags", []) if t.get("name") not in DROPPED_TAGS]
    # Drop components nothing reachable from the paths references, to a fixed point.
    while True:
        used: set = set()
        refs(doc["paths"], used)
        frontier = set(used)
        while frontier:
            nxt: set = set()
            for r in frontier:
                _, _, kind, name = r.split("/", 3)
                refs(comps.get(kind, {}).get(name, {}), nxt)
            frontier = nxt - used
            used |= nxt
        removed = False
        for kind in ("schemas", "responses", "parameters", "requestBodies", "headers"):
            for name in list(comps.get(kind, {})):
                if f"#/components/{kind}/{name}" not in used:
                    del comps[kind][name]
                    removed = True
        if not removed:
            return doc


def render(doc: dict) -> str:
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def build(source: str, local: bool) -> dict[str, str]:
    cp = public_control_plane(load(source, FILES["control-plane.json"], local))
    gw = load(source, FILES["gateway.json"], local)
    return {"control-plane.json": render(cp), "gateway.json": render(gw)}


def main() -> int:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--from", dest="local", help="a local locksmith checkout")
    g.add_argument("--ref", help="a tag, branch or commit of locksmith-hq/locksmith")
    g.add_argument("--check", action="store_true", help="fail if the files differ from spec/SOURCE")
    a = ap.parse_args()
    if a.check:
        ref = (ROOT / "SOURCE").read_text().split()[0]
        out, bad = build(ref, False), []
        for name, text in out.items():
            if (ROOT / name).read_text() != text:
                bad.append(name)
        if bad:
            print(f"out of date with {ref}: {', '.join(bad)}; run: python3 spec/sync.py --ref {ref}")
            return 1
        print(f"spec matches {ref}")
        return 0
    out = build(a.local or a.ref, bool(a.local))
    for name, text in out.items():
        (ROOT / name).write_text(text)
    if a.ref:
        (ROOT / "SOURCE").write_text(a.ref + "\n")
    else:
        head = subprocess.run(["git", "-C", a.local, "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
        (ROOT / "SOURCE").write_text(head.stdout)
    print("wrote " + ", ".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
