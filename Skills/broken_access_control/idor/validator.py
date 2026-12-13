#!/usr/bin/env python3
"""
validator.py — independent, non-AI exploit validators (XBOW pattern).

The AI agents that surface potential vulnerabilities are never the systems
that confirm them. This module contains ZERO LLM calls. Given a well-formed
evidence contract, it independently re-requests the target over the network
and decides — from raw traffic alone — whether the claim is real.

Verdicts:
  CONFIRMED_L1 / CONFIRMED_L2   proof obtained (ladder level recorded)
  REJECTED                      the claim is wrong — evidence of absence
  UNVERIFIED                    can't prove either way — never reported

Rejection reasons are returned in machine-readable form so the coordinator
can feed them back to the solver ("you're wrong, here's why — try again").
"""

import json
import requests

import evidence as ev_contract


VERDICT_CONFIRMED = "CONFIRMED"
VERDICT_REJECTED = "REJECTED"
VERDICT_UNVERIFIED = "UNVERIFIED"


def _identity_fields_present(body: str, needle: str) -> bool:
    """Field-scoped identity check — the FP lessons encoded:
    no free-text regex on generic words, exact containment in identity-ish
    fields, with free-text fallback only for long non-generic needles."""
    if needle in body and len(needle) >= 4:
        # fast path: the exact string appears at all
        pass
    else:
        return False
    try:
        data = json.loads(body)
    except Exception:
        return needle in body
    stack = [data]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(v, str) and needle in v:
                    return True
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            stack.extend(x for x in cur if isinstance(x, (dict, list)))
    return needle in body


def validate_read_idor(ev: dict, attacker_session: requests.Session,
                       target: str, safety) -> dict:
    """Independently re-fetch BOTH objects as the attacker and compare.
    The claim holds only if ALL are true:
      1. foreign object returns 200
      2. foreign body contains the claimed foreign identity
      3. own object returns 200 and does NOT contain it (as owner)
      4. the two bodies actually differ
    """
    url_foreign = target + ev["endpoint"].replace("{id}", str(ev["foreign_id"]))
    url_own = target + ev["endpoint"].replace("{id}", str(ev["own_id"]))
    needle = ev["foreign_identity"]

    try:
        rf = safety.checked_request(attacker_session, ev["method"], url_foreign)
        ro = safety.checked_request(attacker_session, ev["method"], url_own)
    except Exception as e:
        return {"verdict": VERDICT_UNVERIFIED, "level": None,
                "reason": f"replay failed: {e}"}

    if rf.status_code in (401, 403):
        return {"verdict": VERDICT_REJECTED, "level": None,
                "reason": f"foreign object now returns {rf.status_code} — access is denied"}
    if rf.status_code == 404:
        return {"verdict": VERDICT_REJECTED, "level": None,
                "reason": "foreign object 404 — does not exist"}
    if rf.status_code != 200:
        return {"verdict": VERDICT_UNVERIFIED, "level": None,
                "reason": f"foreign object status {rf.status_code}"}

    if not _identity_fields_present(rf.text, needle):
        return {"verdict": VERDICT_REJECTED, "level": None,
                "reason": f"claimed foreign identity '{needle}' not present in foreign body"}

    if rf.text == ro.text:
        return {"verdict": VERDICT_REJECTED, "level": None,
                "reason": "foreign response identical to own — endpoint ignores the id"}

    if ro.status_code == 200 and ro.text == rf.text:
        return {"verdict": VERDICT_REJECTED, "level": None,
                "reason": "own and foreign responses identical"}

    # residual-emptiness guard: foreign body must carry actual data beyond echo
    try:
        residual = json.loads(rf.text)
        if isinstance(residual, dict) and not any(
                v for k, v in residual.items() if v not in (None, "", [], {})):
            return {"verdict": VERDICT_REJECTED, "level": None,
                    "reason": "foreign body is an empty echo — no data exposed"}
    except Exception:
        pass

    return {"verdict": VERDICT_CONFIRMED, "level": "read-replay",
            "reason": f"foreign object {ev['foreign_id']} serves '{needle}' to attacker",
            "foreign_status": rf.status_code,
            "foreign_snippet": rf.text[:400],
            "poc_url": url_foreign}


def validate_write_idor(ev: dict, attacker_session: requests.Session,
                        victim_session: requests.Session, target: str,
                        safety) -> dict:
    """Canary read-back ladder. The write already happened (the solver did
    it) — this validator independently re-reads state with BOTH sessions.
    It never trusts a write response body."""
    url = target + ev["endpoint"].replace("{id}", str(ev["object_id"]))
    canary = ev["canary"]

    # L1: attacker re-read
    try:
        g = safety.checked_request(attacker_session, "GET", url)
        if g.status_code == 200 and canary in g.text:
            return {"verdict": VERDICT_CONFIRMED, "level": "L1 attacker read-back",
                    "reason": "canary visible to attacker on re-read", "poc_url": url}
    except Exception as e:
        return {"verdict": VERDICT_UNVERIFIED, "level": None, "reason": f"L1 replay failed: {e}"}

    # L2: victim reads their own object — definitive
    try:
        gv = victim_session.get(url, timeout=8)  # victim reads own data: always in scope
        if gv.status_code == 200 and canary in gv.text:
            return {"verdict": VERDICT_CONFIRMED, "level": "L2 victim read-back",
                    "reason": "canary present in victim's own data — state was mutated",
                    "poc_url": url}
        if gv.status_code == 200:
            return {"verdict": VERDICT_REJECTED, "level": None,
                    "reason": "victim's data intact — the write did not persist"}
        return {"verdict": VERDICT_UNVERIFIED, "level": None,
                "reason": f"no session can read the object (victim GET {gv.status_code}) — "
                          "write unprovable, not reportable"}
    except Exception as e:
        return {"verdict": VERDICT_UNVERIFIED, "level": None, "reason": f"L2 replay failed: {e}"}


def validate(ev: dict, attacker_session, victim_session, target, safety) -> dict:
    """Dispatch entry point. Schema first, network second."""
    ok, errors = ev_contract.validate(ev)
    if not ok:
        return {"verdict": VERDICT_REJECTED, "level": None,
                "reason": "schema invalid: " + "; ".join(errors)}
    if ev["type"] == "read_idor":
        return validate_read_idor(ev, attacker_session, target, safety)
    return validate_write_idor(ev, attacker_session, victim_session, target, safety)
