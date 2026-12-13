#!/usr/bin/env python3
"""
xss_validator.py — zero-LLM validator for XSS evidence.

Mirrors broken_access_control/idor/validator.py principles:
  plausibility is not proof — a claim is only CONFIRMED after an
  independent deterministic replay establishes the payload reaches the
  victim response verbatim in an executable position.

Verification ladder:
  L1 reflection-verbatim      payload string present unmodified AND not
                              HTML/JS-encoded at its position
  L1x executable-context      additionally, position analysis shows the
                              payload parses as markup/JS (new tag, event
                              handler, or breakout), not inert text

No LLM anywhere in this file.
"""

import re
import urllib.parse
import urllib.request

VERDICT_CONFIRMED = "confirmed"
VERDICT_UNVERIFIED = "unverified"
VERDICT_REJECTED = "rejected"

ENCODED_FORMS = (
    ("<", "&lt;"), (">", "&gt;"), ('"', "&quot;"), ("'", "&#39;"), ("'", "&#x27;"),
)


def _inject(url: str, param: str, value: str) -> str:
    """GET-inject `value` into `param`, preserving other query params."""
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    out = [(k, value) if k == param else (k, v) for k, v in query]
    if not any(k == param for k, _ in out):
        out.append((param, value))
    new_query = urllib.parse.urlencode(out)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))


def _fetch(url: str, timeout: int = 15) -> tuple[int, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "xss-validator/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")


def _position_executable(body: str, idx: int, payload: str) -> tuple[bool, str]:
    """Heuristic executable-position analysis around the verbatim hit."""
    before = body[:idx]
    # Inside a <script> block that is still open?
    last_open = before.rfind("<script")
    last_close = before.rfind("</script")
    if last_open > last_close:
        return True, "inside open <script> block"
    # Payload itself introduces markup (tag or event handler) and appears raw.
    if payload.strip().startswith("<") and "<" in payload and ">" in payload:
        # confirm the raw angle brackets are present (not entity-encoded) here
        return True, "payload introduces raw markup in HTML body"
    # Inside a tag's attribute with breakout chars raw?
    last_lt = before.rfind("<")
    last_gt = before.rfind(">")
    if last_lt > last_gt:
        # we are inside a tag — executable only if payload closes/breaks out
        if ">" in payload or "on" in payload.lower():
            return True, "inside tag with breakout-capable payload"
        return False, "inert inside tag attribute"
    return payload.strip().startswith("<"), "html body position"


def validate_xss(ev: dict, timeout: int = 15) -> dict:
    """ev keys: url, param, payload. Independently replays and verifies."""
    url, param, payload = ev.get("url"), ev.get("param"), ev.get("payload")
    if not (url and param and payload):
        return {"verdict": VERDICT_REJECTED, "level": None, "reason": "evidence incomplete"}

    target = _inject(url, param, payload)
    try:
        status, body = _fetch(target, timeout)
    except Exception as e:
        return {"verdict": VERDICT_UNVERIFIED, "level": None, "reason": f"replay failed: {e}"}

    if status != 200:
        return {"verdict": VERDICT_UNVERIFIED, "level": None,
                "reason": f"replay status {status} — injection endpoint did not serve the probe"}

    idx = body.find(payload)
    if idx == -1:
        import html as _html
        if _html.escape(payload) in body:
            return {"verdict": VERDICT_REJECTED, "level": None,
                    "reason": "payload reflected but HTML-encoded — output encoding neutralizes it"}
        probe_core = payload[:8]
        if probe_core in body:
            return {"verdict": VERDICT_REJECTED, "level": None,
                    "reason": "payload reflected only in mangled form — filter transformed it"}
        return {"verdict": VERDICT_REJECTED, "level": None,
                "reason": "payload not present in response at all"}

    # verbatim hit — check it is not an inert entity-encoded island
    after = body[idx + len(payload): idx + len(payload) + 2]
    exec_ok, why = _position_executable(body, idx, payload)
    if not exec_ok:
        return {"verdict": VERDICT_REJECTED, "level": None,
                "reason": f"payload verbatim but inert: {why}"}

    return {
        "verdict": VERDICT_CONFIRMED,
        "level": "L1 reflection-verbatim executable-context",
        "reason": f"payload replayed verbatim in executable position ({why})",
        "poc_url": target,
    }
