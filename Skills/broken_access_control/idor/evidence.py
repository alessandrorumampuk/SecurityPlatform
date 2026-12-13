#!/usr/bin/env python3
"""
evidence.py — the evidence contract (XBOW pattern).

Solvers never get to SAY "this is a vulnerability". They must submit
evidence in this exact format — a format deterministic, non-AI validator
code knows how to re-test against the target. Plausibility is not proof;
confidence is not evidence. If the claim doesn't fit the schema, it is
rejected without ever touching the network.

Two contract types:

  read_idor:
    the attacker could READ an object belonging to someone else.
    Proof shape: foreign object response contains foreign_identity,
    own object response does not.

  write_idor:
    the attacker could WRITE an object belonging to someone else.
    Proof shape: a unique canary value persisted into the object.
    (A generic {"status":"updated"} response is never evidence.)
"""

import re

READ_REQUIRED = {
    "type": str, "endpoint": str, "method": str,
    "own_id": (str, int), "foreign_id": (str, int),
    "foreign_identity": str,   # e.g. the victim username/owner value expected in the body
    "attacker": str,           # attacker username — must NOT be the foreign identity
}
WRITE_REQUIRED = {
    "type": str, "endpoint": str, "method": str,
    "object_id": (str, int), "field": str, "canary": str,
}
VALID_TYPES = {"read_idor", "write_idor"}
CANARY_RE = re.compile(r"^idorprobe_[0-9a-f]{6,}@")


def validate(ev) -> tuple[bool, list[str]]:
    """Strict schema check. Returns (ok, errors). Nothing here touches
    the network — this is purely 'is the claim well-formed enough to test'."""
    errors = []
    if not isinstance(ev, dict):
        return False, ["evidence is not a dict"]

    etype = ev.get("type")
    if etype not in VALID_TYPES:
        return False, [f"type must be one of {sorted(VALID_TYPES)}, got {etype!r}"]

    spec = READ_REQUIRED if etype == "read_idor" else WRITE_REQUIRED
    for field, types in spec.items():
        if field not in ev:
            errors.append(f"missing field: {field}")
        elif not isinstance(ev[field], types):
            errors.append(f"field {field} wrong type: expected {types}")

    if errors:
        return False, errors

    if "{id}" not in ev["endpoint"]:
        errors.append("endpoint must be a template containing {id}")

    if etype == "read_idor":
        if str(ev["own_id"]) == str(ev["foreign_id"]):
            errors.append("own_id == foreign_id — that proves nothing")
        if ev["foreign_identity"] == ev["attacker"]:
            errors.append("foreign_identity equals attacker — contradiction")
        if len(ev["foreign_identity"]) < 3:
            errors.append("foreign_identity too short/generic to be proof")
    else:
        if not CANARY_RE.match(ev["canary"]):
            errors.append("canary must match idorprobe_<hex>@<domain> — "
                          "proof requires a unique unguessable marker")
        if ev["method"].upper() not in ("PUT", "POST", "PATCH"):
            errors.append("write_idor method must be PUT/POST/PATCH")

    return len(errors) == 0, errors


def poc_curl(ev: dict, target: str) -> str:
    """Human-replayable PoC for the report."""
    url = target + ev["endpoint"].replace(
        "{id}", str(ev.get("foreign_id") or ev.get("object_id")))
    if ev["type"] == "read_idor":
        return f"curl -b '<attacker-session>' '{url}'"
    body = json_dumps_compact({ev["field"]: ev["canary"]})
    return (f"curl -X {ev['method'].upper()} -b '<attacker-session>' "
            f"-H 'Content-Type: application/json' -d '{body}' '{url}'")


def json_dumps_compact(d) -> str:
    import json
    return json.dumps(d, separators=(",", ":"))
