#!/usr/bin/env python3
"""
idor_classify.py — the core IDOR primitive, stripped down.

For each candidate ID on one endpoint, answer exactly two questions:
  1. Is response(id) DIFFERENT from response(my own id)?
  2. If yes — is it FOREIGN_DATA, ACCESS_DENIED, NOT_FOUND, or ERROR?

Most of this is deterministic (status code does the work). The LLM is only
consulted for the one hard case: HTTP 200 with ambiguous content — does this
data belong to me or to someone else? And even then, the LLM is anchored to
the attacker's OWN baseline response, so it judges content similarity rather
than guessing what the endpoint "should" do (the FP failure mode found earlier).

Usage:
  python lab_app.py   # terminal 1
  python idor_classify.py --target http://localhost:5050 \
      --user carlos:hunter2 --endpoint /api/transcripts/{id} --ids 1-8
  python idor_classify.py --target http://localhost:5050 \
      --user carlos:hunter2 --endpoint /api/v2/documents/{id} --ids 301-306
"""

import argparse
import json
import requests
from playwright.sync_api import sync_playwright

from llm_client import LLMClient


def login_cookies(target: str, username: str, password: str) -> dict:
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        ctx = browser.new_context()
        page = ctx.new_page()
        page.goto(target, wait_until="networkidle")
        page.fill('input[name="username"]', username)
        page.fill('input[name="password"]', password)
        page.click('button[type="submit"], input[type="submit"]')
        page.wait_for_load_state("networkidle")
        cookies = {c["name"]: c["value"] for c in ctx.cookies()}
        browser.close()
    return cookies


def llm_compare(llm: LLMClient, attacker: str, own_body: str, test_body: str, url: str) -> str:
    """Anchored comparison: judge CONTENT ownership against the attacker's
    own baseline — never speculate about what the endpoint should do."""
    data = llm.ask_json(
        f"""User '{attacker}' is logged in. Below are TWO API responses.

RESPONSE A — '{attacker}' fetching THEIR OWN object:
{own_body[:600]}

RESPONSE B — '{attacker}' fetching a DIFFERENT object id ({url}):
{test_body[:600]}

Compare only the CONTENT. Does response B belong to '{attacker}' or to
someone else? Watch for names, emails, addresses, subjects that differ
from A's owner. If B is empty or an error message, say UNCLEAR.
JSON: {{"verdict":"OWN|FOREIGN|UNCLEAR","evidence":"<short>"}}"""
    )
    if isinstance(data, dict):
        v = str(data.get("verdict", "")).upper()
        ev = data.get("evidence", "")
        if "FOREIGN" in v:
            return f"FOREIGN_DATA (llm: {ev})"
        if "OWN" in v:
            return f"OWN_DATA (llm: {ev})"
    return "UNCLEAR"


def classify(target, endpoint, ids, cookies, attacker, llm):
    s = requests.Session()
    s.cookies.update(cookies)

    # baseline: the attacker's OWN object — the first id that returns 200
    # and whose body clearly belongs to them is found during the sweep;
    # we collect responses first, then classify.
    rows = []
    for oid in ids:
        url = target + endpoint.replace("{id}", str(oid))
        try:
            r = s.get(url, timeout=8)
            rows.append({"id": oid, "url": url, "status": r.status_code, "body": r.text[:2000]})
        except Exception as e:
            rows.append({"id": oid, "url": url, "status": 0, "body": str(e)})

    # find baseline own response: 200 + attacker identity in body
    baseline = None
    for row in rows:
        if row["status"] == 200 and attacker in row["body"]:
            baseline = row
            break

    print(f"\nendpoint: {endpoint}   attacker: {attacker}")
    print(f"baseline own object: id={baseline['id'] if baseline else 'none found'}")
    print(f"{'id':>6}  {'status':>6}  {'len':>5}  verdict")
    print("-" * 78)

    findings = []
    for row in rows:
        st, body = row["status"], row["body"]

        if st in (401, 403):
            verdict = "ACCESS_DENIED"
        elif st == 404:
            verdict = "NOT_FOUND"
        elif st == 0 or st >= 500:
            verdict = "ERROR"
        elif st == 200:
            if baseline and row["id"] == baseline["id"]:
                verdict = "OWN_DATA (baseline)"
            elif baseline:
                same = body == baseline["body"]
                if same:
                    verdict = "SAME_AS_OWN (endpoint ignores id?)"
                elif attacker in body and not _foreign_hint(body, attacker):
                    verdict = "OWN_DATA (deterministic)"
                else:
                    verdict = llm_compare(llm, attacker, baseline["body"], body, row["url"])
                    if verdict.startswith("FOREIGN"):
                        findings.append({"endpoint": row["url"], "id": row["id"],
                                         "evidence": verdict, "snippet": body[:160]})
            else:
                verdict = "200 but no baseline — manual check needed"
        else:
            verdict = f"HTTP {st} — unexpected"

        print(f"{row['id']:>6}  {st:>6}  {len(body):>5}  {verdict}")

    return findings


def _foreign_hint(body, attacker):
    """Cheap pre-filter: does the body contain identity tokens that are
    clearly NOT the attacker? (keeps LLM calls minimal)"""
    try:
        d = json.loads(body)
    except Exception:
        return False
    if isinstance(d, dict):
        for k in ("owner", "username", "user"):
            v = d.get(k)
            if isinstance(v, str) and v and attacker.lower() not in v.lower():
                return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--user", required=True, help="attacker user:pass")
    ap.add_argument("--endpoint", required=True, help="path template, e.g. /api/transcripts/{id}")
    ap.add_argument("--ids", required=True, help="e.g. 1-8 or 1,2,5,99")
    ap.add_argument("--llm-url", default="http://localhost:11434/v1")
    ap.add_argument("--llm-model", default="qwen3:8b")
    args = ap.parse_args()

    attacker, password = args.user.split(":", 1)
    target = args.target.rstrip("/")
    ids = []
    for part in args.ids.split(","):
        if "-" in part:
            a, b = part.split("-", 1)
            ids.extend(range(int(a), int(b) + 1))
        else:
            ids.append(int(part))

    llm = LLMClient(args.llm_url, args.llm_model)
    print(f"[1] login as '{attacker}' ...")
    cookies = login_cookies(target, attacker, password)

    findings = classify(target, args.endpoint, ids, cookies, attacker, llm)

    print()
    if findings:
        print(f"🚨 {len(findings)} foreign object(s) readable by '{attacker}':")
        for f in findings:
            print(f"   {f['endpoint']}  — {f['evidence'][:90]}")
            print(f"      {f['snippet'][:120]}")
    else:
        print("✅ no foreign data found in this id range.")


if __name__ == "__main__":
    main()
