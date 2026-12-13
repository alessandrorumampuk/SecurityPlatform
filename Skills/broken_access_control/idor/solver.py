#!/usr/bin/env python3
"""
solver.py — short-lived, fresh-context attack solver (XBOW pattern).

One solver = one narrow objective (e.g. "test /api/transcripts/{id} ids 1-8
for read-IDOR"). It runs an LLM action loop with a HARD iteration cap, then
it is retired and never reused — a new objective gets a brand new solver
unburdened by whatever false assumptions this one accumulated.

Micro-level design (XBOW): the LLM does not drive raw HTTP for everything.
It gets LLM-friendly tools that do deterministic heavy lifting and return
compact structured output:
  sweep_ids      — deterministic enumeration, returns a compact table
  fetch          — one safety-checked raw request (flexibility escape hatch)
  write_canary   — inject a unique canary into an object (write probing)
  submit_evidence— hand a claim to the INDEPENDENT validator; rejection
                   reasons are fed back into the loop
  done           — retire early

The solver can discover, but it can never confirm — verdicts come only
from validator.py's non-AI replay.
"""

import json
import re
import secrets

import validator
from safety import SafetyViolation

MAX_ITERATIONS = 20
MAX_INVALID = 4

SYSTEM = """You are an IDOR attack solver with ONE narrow objective. You act by
emitting exactly ONE JSON object per turn — no prose, no markdown.

Actions:
{"action":"sweep_ids","ids":[1,2,3]}
  -> deterministic GET sweep of the objective endpoint; returns compact rows.
{"action":"fetch","method":"GET","path":"/api/x/1","json_body":null}
  -> one raw request (path must start with /).
{"action":"write_canary","object_id":1001,"field":"email"}
  -> PUT a unique canary value into the object; returns the canary.
{"action":"submit_evidence","evidence":{...}}
  -> submit proof to the independent validator. It re-checks everything
     itself. If you are wrong you get the reason back — correct and retry.
{"action":"done"}
  -> retire. Use when objective is confirmed or hopeless.

Evidence schemas (EXACT — anything else is rejected):
read_idor: {"type":"read_idor","endpoint":"/path/{id}","method":"GET",
            "own_id":<id whose data is YOURS>,"foreign_id":<id that is NOT yours>,
            "foreign_identity":"<victim username or owner string in the body>",
            "attacker":"<your username>"}
write_idor: {"type":"write_idor","endpoint":"/path/{id}","method":"PUT",
             "object_id":<id>,"field":"<field you wrote>","canary":"<canary from write_canary>"}

Rules:
- Never claim success without submit_evidence returning CONFIRMED.
- A 200 response alone proves nothing. Foreign DATA is proof.
- If the validator rejects, read the reason and adapt — do not resubmit
  the identical claim.
- Work efficiently: sweep first, then dig into interesting rows."""


def extract_action(text: str):
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except json.JSONDecodeError:
        return None


class SolverResult:
    def __init__(self):
        self.status = "exhausted"      # confirmed | rejected-gave-up | exhausted | error
        self.confirmed = []            # validated findings
        self.iterations = 0
        self.transcript = []


class Solver:
    """One objective, fresh context, bounded loop, then retirement."""

    def __init__(self, objective: dict, llm, attacker_session, victim_session,
                 target: str, safety, max_iterations: int = MAX_ITERATIONS):
        self.objective = objective
        self.llm = llm
        self.sa = attacker_session
        self.sv = victim_session
        self.target = target.rstrip("/")
        self.safety = safety
        self.max_iterations = max_iterations
        self.attacker = objective["attacker"]

    # ---------- LLM-friendly tools ----------

    def tool_sweep_ids(self, ids: list) -> str:
        rows = []
        ep = self.objective["endpoint"]
        for oid in ids[:25]:
            url = self.target + ep.replace("{id}", str(oid))
            try:
                r = self.safety.checked_request(self.sa, "GET", url)
                owner = ""
                try:
                    d = r.json()
                    if isinstance(d, dict):
                        owner = str(d.get("owner") or d.get("username") or d.get("user") or "")
                except Exception:
                    pass
                rows.append({"id": oid, "status": r.status_code, "len": len(r.text),
                             "owner": owner, "snippet": r.text[:150]})
            except SafetyViolation as e:
                rows.append({"id": oid, "status": "BLOCKED", "len": 0, "owner": "",
                             "snippet": str(e)})
            except Exception as e:
                rows.append({"id": oid, "status": 0, "len": 0, "owner": "", "snippet": str(e)[:80]})
        return json.dumps(rows)

    def tool_fetch(self, method: str, path: str, json_body=None) -> str:
        url = self.target + path
        try:
            r = self.safety.checked_request(self.sa, method, url, json=json_body)
            return json.dumps({"status": r.status_code, "body": r.text[:800]})
        except SafetyViolation as e:
            return json.dumps({"status": "BLOCKED", "body": str(e)})
        except Exception as e:
            return json.dumps({"status": 0, "body": str(e)})

    def tool_write_canary(self, object_id, field: str) -> str:
        canary = f"idorprobe_{secrets.token_hex(4)}@lab.local"
        ep = self.objective["endpoint"]
        url = self.target + ep.replace("{id}", str(object_id))
        try:
            r = self.safety.checked_request(self.sa, "PUT", url, json={field: canary})
            return json.dumps({"canary": canary, "put_status": r.status_code,
                               "put_body": r.text[:200]})
        except SafetyViolation as e:
            return json.dumps({"canary": None, "put_status": "BLOCKED", "put_body": str(e)})
        except Exception as e:
            return json.dumps({"canary": None, "put_status": 0, "put_body": str(e)})

    # ---------- the loop ----------

    def run(self) -> SolverResult:
        result = SolverResult()
        obj_desc = json.dumps({k: v for k, v in self.objective.items()
                               if k not in ("session_note",)})
        if self.objective.get("kind") == "write_idor":
            opening = (
                f"Objective: {obj_desc}\n"
                f"You are logged in as '{self.attacker}'. This is a WRITE-IDOR test.\n"
                f"The victim created sacrificial objects for you — attack ONLY those ids.\n"
                f"Steps: 1) write_canary on one sacrificial id using one of the field_hints. "
                f"2) submit_evidence type write_idor with the canary you received. "
                f"Do NOT sweep — GET is protected here, the write is what matters.")
        else:
            opening = (
                f"Objective: {obj_desc}\n"
                f"You are logged in as '{self.attacker}'. Start with sweep_ids "
                f"over the objective's id range.")
        msgs = [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": opening},
        ]
        invalid_streak = 0

        for it in range(1, self.max_iterations + 1):
            result.iterations = it
            try:
                reply = self.llm.chat_messages(msgs)
            except Exception as e:
                result.status = "error"
                result.transcript.append({"iter": it, "error": f"llm: {e}"})
                break

            action = extract_action(reply)
            if not isinstance(action, dict) or "action" not in action:
                invalid_streak += 1
                msgs.append({"role": "assistant", "content": reply})
                msgs.append({"role": "user", "content":
                             "Invalid. Emit exactly ONE JSON action object."})
                if invalid_streak >= MAX_INVALID:
                    break
                continue
            invalid_streak = 0
            msgs.append({"role": "assistant", "content": reply})

            kind = action.get("action")
            observation, done = self._dispatch(kind, action, result)
            result.transcript.append({"iter": it, "action": kind,
                                      "observation": observation[:300]})
            if done:
                break
            msgs.append({"role": "user", "content": observation})

        return result

    def _dispatch(self, kind, action, result) -> tuple[str, bool]:
        if kind == "sweep_ids":
            ids = action.get("ids") or self.objective.get("ids", [])
            return self.tool_sweep_ids(ids), False

        if kind == "fetch":
            return self.tool_fetch(str(action.get("method", "GET")),
                                   str(action.get("path", "/")),
                                   action.get("json_body")), False

        if kind == "write_canary":
            return self.tool_write_canary(action.get("object_id"),
                                          str(action.get("field", "email"))), False

        if kind == "submit_evidence":
            ev = action.get("evidence")
            verdict = validator.validate(ev, self.sa, self.sv, self.target, self.safety)
            if verdict["verdict"] == "CONFIRMED":
                result.status = "confirmed"
                result.confirmed.append({"evidence": ev, "verdict": verdict})
                return json.dumps({"validator": "CONFIRMED", "detail": verdict["reason"]}), True
            reason = verdict["reason"]
            obs = {"validator": verdict["verdict"],
                   "reason": reason,
                   "instruction": "Your claim was rejected by independent replay. "
                                  "Adapt or give up with done."}
            return json.dumps(obs), False

        if kind == "done":
            if result.status != "confirmed":
                result.status = "exhausted" if not result.confirmed else "confirmed"
            return json.dumps({"solver": "retired"}), True

        return json.dumps({"error": f"unknown action {kind!r}"}), False
