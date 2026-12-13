#!/usr/bin/env python3
"""
coordinator.py — the macro level (XBOW pattern).

A persistent orchestrator that runs the decision engine: it directs
discovery, decomposes the target into narrow attack objectives, spawns
short-lived fresh-context solvers one after another, collects their claims,
and lets the independent non-AI validators decide what's real. Solvers
propose; validators dispose. The coordinator itself never attacks and
never confirms — it organizes.

Flow:
  1. DISCOVERY   crawl as victim -> API surface catalog (endpoints + object ids)
  2. OBJECTIVES  one narrow objective per endpoint with object references
                 (+ write objectives where object creation is possible)
  3. SOLVE       fresh Solver per objective, bounded iterations, least-
                 privilege safety checker (read solvers can't write)
  4. VALIDATE    automatic inside the solver loop — only validator-CONFIRMED
                 evidence can surface here
  5. REPORT      verified findings + replayable PoC + audit trail

Usage:
  python lab_app.py   # terminal 1
  python coordinator.py --target http://localhost:5050 \
      --user-a wiener:peter --user-b carlos:hunter2
"""

import argparse
import json
import time
from urllib.parse import urlparse

import requests

import evidence as ev_contract
from hunter import login_and_crawl, id_positions, NUM_RE
from llm_client import LLMClient
from safety import SafetyChecker
from solver import Solver

SWEEP_PAD = 4          # ids around the observed one
SWEEP_FLOOR_MAX = 8    # always include 1..N low range


def build_objectives(catalog, victim, attacker):
    """Decompose the catalog into narrow solver objectives."""
    read_objectives = {}
    write_candidates = {}

    for rec in catalog:
        path = urlparse(rec.url).path
        positions = id_positions(path)

        if rec.method == "GET" and positions:
            segs = path.split("/")
            idx = positions[-1]
            observed = segs[idx]
            if not NUM_RE.match(observed):
                continue
            template = "/".join(segs[:idx] + ["{id}"] + segs[idx + 1:])
            base = int(observed)
            ids = sorted({*range(1, SWEEP_FLOOR_MAX + 1),
                          *range(max(1, base - SWEEP_PAD), base + SWEEP_PAD + 1)})
            read_objectives[template] = {
                "kind": "read_idor", "endpoint": template, "ids": ids,
                "observed_id": base, "victim": victim, "attacker": attacker,
            }

        elif rec.method == "POST" and rec.status in (200, 201):
            # object-creation endpoint? response carries a fresh id
            try:
                rid = json.loads(rec.body or "{}").get("id")
            except Exception:
                rid = None
            if rid is not None:
                write_candidates[path] = True

    return list(read_objectives.values()), sorted(write_candidates)


def mint_and_build_write_objective(create_path, victim_session, target,
                                   victim, attacker, count=2):
    """Victim mints sacrificial objects; derive the write objective.
    Mutating disposable objects — never real data."""
    created_ids, field_hints = [], []
    r = victim_session.post(target + create_path,
                            json={"title": "probe-note", "body": "original-content"},
                            timeout=8)
    # first mint also reveals which fields the object accepts
    for _ in range(count):
        try:
            rr = victim_session.post(target + create_path,
                                     json={"title": "probe-note", "body": "original-content"},
                                     timeout=8)
            nid = rr.json().get("id")
            if nid is not None:
                created_ids.append(nid)
                field_hints = ["body", "title"]
        except Exception:
            pass
    if not created_ids:
        return None
    return {
        "kind": "write_idor", "endpoint": create_path.rstrip("/") + "/{id}",
        "sacrificial_ids": created_ids, "field_hints": field_hints,
        "victim": victim, "attacker": attacker,
    }


def solve_objective(obj, llm, sa, sv, target, victim_safety_cfg):
    """Spawn one fresh solver, run it, retire it. Least privilege:
    read solvers physically cannot write."""
    allow_write = obj["kind"] == "write_idor"
    safety = SafetyChecker(target, allow_write=allow_write,
                           allow_delete=False, max_requests=60,
                           log_file="safety_log.jsonl")
    solver = Solver(obj, llm, sa, sv, target, safety)
    return solver.run()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--user-a", required=True, help="victim user:pass")
    ap.add_argument("--user-b", required=True, help="attacker user:pass")
    ap.add_argument("--llm-url", default="http://localhost:11434/v1")
    ap.add_argument("--llm-model", default="qwen3:8b")
    ap.add_argument("--max-objectives", type=int, default=6)
    ap.add_argument("--out", default="coordinator_report.json")
    args = ap.parse_args()

    victim, pass_a = args.user_a.split(":", 1)
    attacker, pass_b = args.user_b.split(":", 1)
    target = args.target.rstrip("/")
    started = time.time()

    llm = LLMClient(args.llm_url, args.llm_model)
    if not llm.available():
        print("LLM backend not reachable — solvers need it for judgment calls.")
        return

    print("=" * 72)
    print("COORDINATOR — autonomous IDOR assessment")
    print(f"target={target}  victim={victim}  attacker={attacker}")
    print("=" * 72)

    # ---- Phase 1: discovery (crawl as victim — her objects are the targets)
    print("\n[1/5] DISCOVERY — crawling as victim ...")
    catalog, victim_cookies = login_and_crawl(target, victim, pass_a)
    print(f"      catalog: {len(catalog)} unique endpoint signatures")

    # sessions
    sv = requests.Session(); sv.cookies.update(victim_cookies)
    _, attacker_cookies = login_and_crawl(target, attacker, pass_b, max_clicks=4)
    sa = requests.Session(); sa.cookies.update(attacker_cookies)

    # ---- Phase 2: objectives
    print("\n[2/5] OBJECTIVES — decomposing attack surface ...")
    read_objs, write_create_paths = build_objectives(catalog, victim, attacker)
    objectives = list(read_objs)
    for cp in write_create_paths:
        wobj = mint_and_build_write_objective(cp, sv, target, victim, attacker)
        if wobj:
            print(f"      write objective: {wobj['endpoint']} "
                  f"(sacrificial ids {wobj['sacrificial_ids']})")
            objectives.append(wobj)
    objectives = objectives[:args.max_objectives]
    for o in objectives:
        print(f"      {o['kind']:>10}  {o['endpoint']}")

    # ---- Phase 3+4: solve & validate
    print(f"\n[3/5] SOLVE — spawning {len(objectives)} fresh solvers ...")
    confirmed, solver_stats = [], []
    for i, obj in enumerate(objectives, 1):
        print(f"\n      ── solver {i}/{len(objectives)}: {obj['kind']} {obj['endpoint']}")
        result = solve_objective(obj, llm, sa, sv, target, None)
        solver_stats.append({"objective": obj["endpoint"], "kind": obj["kind"],
                             "status": result.status, "iterations": result.iterations})
        print(f"         status={result.status} after {result.iterations} iteration(s)")
        for c in result.confirmed:
            confirmed.append({"objective": obj["endpoint"], **c})
            print(f"         🚨 CONFIRMED ({c['verdict']['level']}): {c['verdict']['reason']}")

    # victim cleanup of sacrificial objects
    for obj in objectives:
        if obj["kind"] == "write_idor":
            for nid in obj.get("sacrificial_ids", []):
                try:
                    sv.delete(target + obj["endpoint"].replace("{id}", str(nid)), timeout=8)
                except Exception:
                    pass

    # ---- Phase 5: report
    elapsed = round(time.time() - started, 1)
    print("\n" + "=" * 72)
    print(f"[5/5] REPORT — {elapsed}s elapsed")
    print("=" * 72)
    report = {"target": target, "victim": victim, "attacker": attacker,
              "elapsed_s": elapsed, "solvers": solver_stats,
              "confirmed_findings": []}

    if confirmed:
        print(f"\n🚨 {len(confirmed)} VALIDATOR-CONFIRMED finding(s):\n")
        for c in confirmed:
            ev, verdict = c["evidence"], c["verdict"]
            poc = ev_contract.poc_curl(ev, target)
            print(f"   {ev['type']}  {verdict.get('poc_url', obj['endpoint'])}")
            print(f"      proof: {verdict['level']} — {verdict['reason']}")
            print(f"      PoC:   {poc}\n")
            report["confirmed_findings"].append(
                {"endpoint": verdict.get("poc_url"), "type": ev["type"],
                 "proof_level": verdict["level"], "reason": verdict["reason"],
                 "poc": poc})
    else:
        print("\n✅ no validator-confirmed findings.")

    rejected = sum(1 for s in solver_stats if s["status"] != "confirmed")
    print(f"solvers retired: {len(solver_stats)}  "
          f"(confirmed: {sum(1 for s in solver_stats if s['status'] == 'confirmed')}, "
          f"no-confirm: {rejected})")
    print(f"audit trail: safety_log.jsonl")

    with open(args.out, "w") as fh:
        json.dump(report, fh, indent=2)
    print(f"saved: {args.out}")


if __name__ == "__main__":
    main()
