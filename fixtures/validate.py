#!/usr/bin/env python3
"""Checks every scenario in fixtures/scenarios against the synced specs, so a fixture can't
describe a route or a field the API doesn't have:

    python3 fixtures/validate.py

For each step: the method and path must be an operation in spec/control-plane.json or
spec/gateway.json; a JSON request body and a JSON success response must use only documented
properties and carry every required one (checked one level deep, and inside `items`/`grants`
arrays). Error responses must be the gateway's {error, request_id} or a problem+json body.
Also checks that every canary value is used by at least one scenario, and that every field whose
name or format suggests a credential is classified in spec/sensitive.json, so a spec sync can't
bring one the SDKs would print. In an SDK repository it also checks that the shared files are the
ones locksmith-sdks wrote (spec/SHARED.json). Standard library only.
"""

import base64
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPECS = [json.loads((ROOT / "spec" / f).read_text()) for f in ("control-plane.json", "gateway.json")]


def find_op(method, path):
    for spec in SPECS:
        for tmpl, ops in spec["paths"].items():
            rx = "^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(tmpl)) + "$"
            if re.match(rx, path) and method.lower() in ops:
                return spec, ops[method.lower()]
    return None, None


def resolve(spec, schema):
    while isinstance(schema, dict) and "$ref" in schema:
        schema = spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]]
    if isinstance(schema, dict):
        for k in ("oneOf", "anyOf", "allOf"):
            if k in schema:
                objs = [resolve(spec, s) for s in schema[k]]
                objs = [o for o in objs if o.get("type") != "null"]
                if len(objs) == 1:
                    return objs[0]
    return schema


def check_obj(spec, schema, value, where, errors):
    schema = resolve(spec, schema)
    if not isinstance(value, dict) or "properties" not in schema:
        return
    props = schema["properties"]
    for k in value:
        if k not in props:
            errors.append(f"{where}: `{k}` is not a documented property")
    for k in schema.get("required", []):
        if k not in value:
            errors.append(f"{where}: required `{k}` is missing")
    for k, v in value.items():
        if isinstance(v, list) and k in props:
            item = resolve(spec, resolve(spec, props[k]).get("items", {}))
            for i, x in enumerate(v):
                check_obj(spec, item, x, f"{where}.{k}[{i}]", errors)


SUSPICIOUS = re.compile(
    r"secret|token|password|passphrase|credential|cipher|plaintext|private|assertion|verifier|cookie|_dek$"
    r"|^(code|value|key|binding|lookup|ticket|nonce|redirect_to|start_url)$|_code$",
    re.IGNORECASE,
)


def check_sensitive(errors):
    known = json.loads((ROOT / "spec" / "sensitive.json").read_text())
    sensitive, reviewed = set(known["sensitive"]), set(known["reviewed"])
    seen = set()
    for spec in SPECS:
        for name, schema in spec["components"]["schemas"].items():
            for part in [schema, *schema.get("allOf", [])]:
                for field, s in part.get("properties", {}).items():
                    seen.add(field)
                    marked = s.get("format") == "password" or s.get("writeOnly")
                    if marked and field not in sensitive:
                        errors.append(f"spec: {name}.{field} is marked as a credential; add it to `sensitive`")
                    elif SUSPICIOUS.search(field) and field not in sensitive | reviewed:
                        errors.append(f"spec: {name}.{field} may be a credential; add it to spec/sensitive.json")
    for field in sorted((sensitive | reviewed) - seen):
        errors.append(f"spec/sensitive.json: no schema has `{field}` any more")


def check_shared(errors):
    lock = ROOT / "spec" / "SHARED.json"
    if not lock.exists():
        return  # locksmith-sdks itself
    files = json.loads(lock.read_text())["files"]
    for rel, digest in files.items():
        path = ROOT / rel
        if not path.exists() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            errors.append(f"{rel} differs from locksmith-sdks; change it there and sync")


def json_schema(content):
    for ct in ("application/json", "application/problem+json"):
        if ct in (content or {}):
            return content[ct].get("schema")
    return None


def main():
    errors = []
    canaries = json.loads((ROOT / "fixtures" / "canary.json").read_text())["values"]
    seen = ""
    files = sorted((ROOT / "fixtures" / "scenarios").glob("*.json"))
    if not files:
        errors.append("no scenarios")
    for f in files:
        text = f.read_text()
        seen += text
        sc = json.loads(text)
        if sc.get("name") != f.stem:
            errors.append(f"{f.name}: name must be {f.stem}")
        for n, step in enumerate(sc["steps"]):
            where = f"{f.stem}/{step.get('name', n)}"
            req, resp = step["request"], step["response"]
            spec, op = find_op(req.get("method", "GET"), req["path"])
            if op is None:
                errors.append(f"{where}: {req.get('method', 'GET')} {req['path']} is not in the spec")
                continue
            if "json" in req:
                body = json_schema(op.get("requestBody", {}).get("content"))
                if body is None:
                    errors.append(f"{where}: the operation takes no JSON body")
                else:
                    check_obj(spec, body, req["json"], where + " request", errors)
            status = resp.get("status", 200)
            if 200 <= status < 300 and "json" in resp:
                r = op["responses"].get(str(status))
                if r is None:
                    errors.append(f"{where}: status {status} is not documented")
                else:
                    r = resolve(spec, r) if "$ref" not in r else spec["components"]["responses"][r["$ref"].rsplit("/", 1)[1]]
                    s = json_schema(r.get("content"))
                    if s is not None:
                        check_obj(spec, s, resp["json"], where + " response", errors)
            elif status >= 400:
                j = resp.get("json", {})
                if not ({"error", "request_id"} <= set(j) or {"type", "title", "status"} <= set(j)):
                    errors.append(f"{where}: an error body must be {{error, request_id}} or problem+json")
    for name, value in canaries.items():
        if value not in seen and base64.b64encode(value.encode()).decode() not in seen:
            errors.append(f"canary `{name}` is used by no scenario")
    check_sensitive(errors)
    check_shared(errors)
    for e in errors:
        print(e)
    print(f"{len(files)} scenarios, {len(errors)} problem(s)")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
