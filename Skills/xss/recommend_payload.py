#!/usr/bin/env python3
"""
recommend_payload.py — Deterministic XSS payload recommendation & R/V verification.

Reads the latest `*-xss_reflection_analysis.json` (and optional
`*-xss_keyword_analysis.json`) and synthesizes context-specific XSS candidates:
  1. Breaker computation (XSStrike htmlParser model)
  2. Character efficiency gating (XSStrike checker model)
  3. Composition grammar & junction/obfuscation bypasses (XSStrike genGen + JSFuck)
  4. Marker-based DOM & JS span verification (Dalfox R/V model + Playwright escalation)
"""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
import re
import sys
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.composer import compose  # noqa: E402
from core.constants import (  # noqa: E402
    CASE_REF,
    CONSUMING_TAGS,
    CONTEXT_MAP,
    DEFAULT_UA as _UA,
    GEN_EV,
    INERT_SCRIPT_SINKS,
    PLACEHOLDER,
    PROBE_CHARS,
    TAG_HANDLERS,
)
from core.context import (  # noqa: E402
    breakers,
    detect_quote,
    normalize_contexts,
)
from core.jsfuck import jsfuck_encode  # noqa: E402
from core.obfuscators import (  # noqa: E402
    _throw_ops,
    avail_funcs,
    bracket_funcs,
    char_scores,
    encoded_funcs,
    entity_fname,
    entity_variants,
    escaped_quotes,
    indirect_call_funcs,
    jsfuck_funcs,
    junction_ok,
    min_eff,
    noparens_funcs,
    required_ok,
    split_str,
    u6_fname,
    u6_funcs,
    u_fname,
    u_funcs,
    usable,
)
from core.transport import get_http_session as _get_verify_session  # noqa: E402
from core.types import RequestSpec, normalize_method  # noqa: E402
from core.verifier import (  # noqa: E402
    MarkerDomCheck,
    _core_payload,
    _locate_anchor,
    _parse_response,
    candidate_tier as tier,
    classify_response,
    run_verification_waves,
    verify_payload,
)
from log_utils import latest_log_path, new_log_path  # noqa: E402

_DOM_SINK_EXTRACT_RE = re.compile(r"dom sink:\s*([\w:.-]+)")
_URL_ATTR_REF_RE = re.compile(
    r"attribute url value \(([\w:.-]+) on <([\w:.-]+)>"
)


def _load_keyword_masks(
    kw_file: str | None,
    target_url: str | None = None,
) -> tuple[dict[int, dict[str, bool]], dict[int, dict[str, tuple[str, str]]]]:
    kw_by_refl: dict[int, dict[str, bool]] = {}
    kwv_by_refl: dict[int, dict[str, tuple[str, str]]] = {}
    if kw_file and os.path.exists(kw_file):
        with open(kw_file, encoding="utf-8") as fh:
            kwdata = json.load(fh)
        kw_url = kwdata.get("url")
        if target_url and kw_url and PLACEHOLDER in target_url:
            prefix, _, suffix = target_url.partition(PLACEHOLDER)
            if not (kw_url.startswith(prefix) and kw_url.endswith(suffix)):
                print(
                    "Keyword mask:     skipped — belongs to a different "
                    f"target ({kw_url})\n"
                )
                kw_file = None
        for r in kwdata.get("results", []) if kw_file else []:
            rid = r["reflection_index"]
            name = r["character_name"]
            kw_by_refl.setdefault(rid, {})[name] = r["passed"]
            kwv_by_refl.setdefault(rid, {})[name] = (
                r.get("expected", ""),
                r.get("got_back", ""),
            )
        if kw_file:
            print(f"Keyword mask:     {kw_file}\n")
    else:
        print(
            "Keyword mask:     none found (run send_payloads.py --probe2 + "
            "check_reflection.py --keywords to enable Layer B/C gating)\n"
        )
    return kw_by_refl, kwv_by_refl


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Recommend XSS payloads from reflection analysis"
    )
    ap.add_argument(
        "--analysis",
        help="path to *-xss_reflection_analysis.json (default: latest in Skills/log/)",
    )
    ap.add_argument(
        "--url",
        help="target URL with {xss_testing} placeholder (required for --verify)",
    )
    ap.add_argument(
        "--keywords",
        help="path to *-xss_keyword_analysis.json (default: latest in Skills/log/, if any)",
    )
    ap.add_argument(
        "--verify",
        action="store_true",
        help="inject top payloads with a marker and grade R/V",
    )
    ap.add_argument(
        "--render",
        action="store_true",
        help="verify via rendered DOM (headless chromium)",
    )
    ap.add_argument(
        "--loop",
        action="store_true",
        help="closed feedback loop — when a wave ends in [R], diff the "
        "reflection, learn the filter transform, and re-compose",
    )
    ap.add_argument(
        "--top",
        type=int,
        default=3,
        help="max payload candidates per reflection (default 3)",
    )
    ap.add_argument(
        "--method",
        help="HTTP method for --verify — any verb: GET/POST/PUT/PATCH/"
        "DELETE/OPTIONS/QUERY (default: GET, or POST when --data is "
        "present)",
    )
    ap.add_argument(
        "--data",
        help=f"request body template containing {PLACEHOLDER} (for --verify "
        "on POST/body surfaces)",
    )
    ap.add_argument(
        "--content-type",
        help="Content-Type for --data (default: "
        "application/x-www-form-urlencoded)",
    )
    ap.add_argument(
        "--data-urlencoded",
        action="store_true",
        help="percent-encode the payload inside --data during --verify "
        "(default: verbatim)",
    )
    ap.add_argument(
        "--json-escape",
        action="store_true",
        help="escape the payload as a JSON string literal inside --data "
        "(default: raw)",
    )
    ap.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="Name: Value",
        help=f"custom request header (repeatable; value may contain "
        f"{PLACEHOLDER})",
    )
    args = ap.parse_args()

    print("=" * 80)
    print(
        "Recommend Payload  (breaker -> char-gate -> grammar -> marker verify)"
    )
    print(f"Date: {datetime.now().isoformat()}")
    print("=" * 80)

    analysis_file = args.analysis or latest_log_path(
        "xss_reflection_analysis", "json"
    )
    if not analysis_file or not os.path.exists(analysis_file):
        print("No reflection analysis found. Run check_reflection.py first.")
        return
    print(f"Reading analysis: {analysis_file}\n")

    with open(analysis_file, encoding="utf-8") as fh:
        analysis = json.load(fh)
    results = analysis.get("results", [])
    source_html = analysis.get("source_html", "")
    letter_stripper = bool(analysis.get("letter_stripper"))
    refl_ids = sorted({r["reflection_index"] for r in results})
    if not refl_ids and (letter_stripper or analysis.get("fmt_gate")):
        refl_ids = [0]

    kw_file = args.keywords or latest_log_path("xss_keyword_analysis", "json")
    kw_by_refl, kwv_by_refl = _load_keyword_masks(kw_file, args.url)

    report: dict[str, Any] = {
        "generated_by": "recommend_payload.py",
        "generated_at": datetime.now().isoformat(),
        "source_analysis": analysis_file,
        "source_keyword_analysis": kw_file if kw_by_refl else None,
        "reflections": [],
    }

    for rid in refl_ids:
        if letter_stripper and not results:
            raw_ctxs = analysis.get("numeric_context") or ["javascript raw"]
            ctxs = [k for c in raw_ctxs for k in normalize_contexts([c])]
            ctx = ctxs[0]
            inert = False
            scores = {ch: 100 for ch in PROBE_CHARS}
            esc_q: set[str] = set()
            kw = kw_by_refl.get(0, {})
            kwv = kwv_by_refl.get(0, {})
            quote_ch = analysis.get("attribution_quote") or ""
            js_brk = ""
            hoist_names: tuple[str, ...] = ()
            attr_tag = ""
            hidden_input = ""
            meta_refresh = False
            in_head = False
            url_attr = url_tag = ""
            dom_url_sink = False
        else:
            raw_ctxs = [
                c
                for r in results
                if r["reflection_index"] == rid
                for c in r["contexts"]
            ]
            ctxs = [k for c in raw_ctxs for k in normalize_contexts([c])]
            ctx = ctxs[0] if ctxs else "html"
            m_sink = next(
                (m for c in raw_ctxs if (m := _DOM_SINK_EXTRACT_RE.search(c))),
                None,
            )
            inert = (
                bool(m_sink)
                and m_sink.group(1).lower() in INERT_SCRIPT_SINKS
            )
            m_url = next(
                (
                    m
                    for c in raw_ctxs
                    if (m := _URL_ATTR_REF_RE.search(c))
                ),
                None,
            )
            url_attr = m_url.group(1) if m_url else ""
            url_tag = m_url.group(2) if m_url else ""
            dom_url_sink = bool(m_sink) and ctx == "attr_url"
            scores = char_scores(results, rid)
            esc_q = escaped_quotes(results, rid)
            kw = (
                kw_by_refl.get(rid)
                or kw_by_refl.get(0)
                or (kw_by_refl.get(1, {}) if rid == 0 else {})
            )
            kwv = (
                kwv_by_refl.get(rid)
                or kwv_by_refl.get(0)
                or (kwv_by_refl.get(1, {}) if rid == 0 else {})
            )
            r_rows = [r for r in results if r["reflection_index"] == rid]
            per_q = next(
                (
                    r["quote"]
                    for r in r_rows
                    if "quote" in r and r["quote"] is not None
                ),
                None,
            )
            js_brk = next(
                (
                    r.get("js_breakout") or ""
                    for r in r_rows
                    if r.get("js_breakout")
                ),
                "",
            )
            hoist_names = next(
                (
                    tuple((r.get("js_hints") or {}).get("hoist", ()))
                    for r in r_rows
                    if (r.get("js_hints") or {}).get("hoist")
                ),
                (),
            )
            attr_tag = next(
                (
                    (r.get("js_hints") or {})["attr_tag"][0]
                    for r in r_rows
                    if (r.get("js_hints") or {}).get("attr_tag")
                ),
                "",
            )
            hidden_input = next(
                (
                    (r.get("js_hints") or {})["hidden_input"][0]
                    for r in r_rows
                    if (r.get("js_hints") or {}).get("hidden_input")
                ),
                "",
            )
            meta_refresh = bool(
                next(
                    (
                        (r.get("js_hints") or {}).get("meta_refresh")
                        for r in r_rows
                        if (r.get("js_hints") or {}).get("meta_refresh")
                    ),
                    None,
                )
            )
            in_head = bool(
                next(
                    (
                        (r.get("js_hints") or {}).get("in_head")
                        for r in r_rows
                        if (r.get("js_hints") or {}).get("in_head")
                    ),
                    None,
                )
            )
            quote_ch = (
                per_q
                if per_q is not None
                else detect_quote(source_html, "testing1")
            )
            if rid == 0 and analysis.get("attribution_quote") is not None:
                quote_ch = analysis["attribution_quote"]

        max_len = analysis.get("max_len")
        # Strict-format flags from --fmtgate: standalone format-shaped
        # values are the only things a FILTER_VALIDATE_* gate lets through —
        # fold them into kw, and when the gated sink hid its context from the
        # combined probe, adopt the format item's reflection context instead.
        fmt_gate = analysis.get("fmt_gate") or {}
        fmt_ctxs: list[str] = []
        fmt_quote: str | None = None
        for _fn, fv in fmt_gate.items():
            if (
                isinstance(fv, dict)
                and fv.get("reflected")
                and fv.get("contexts")
            ):
                fmt_ctxs = fv["contexts"]
                fmt_quote = fv.get("quote")
                if not hoist_names:
                    hoist_names = tuple(
                        (fv.get("js_hints") or {}).get("hoist", ())
                    )
                break
        kw_true = [
            k
            for k, v in fmt_gate.items()
            if not k.startswith("ec_")
            and (v.get("reflected") if isinstance(v, dict) else v)
        ]
        if kw_true:
            kw = dict(kw)
            kw.update({k: True for k in kw_true})
        # Format-gated char probes (`ec_*`/`uc_*` rows) are the only
        # capability measurements that exist when the combined probe was
        # rejected — fold their observed survival into scores/space the
        # way normal probe rows would have.
        if not results and any(
            k.startswith(("ec_", "uc_")) for k in fmt_gate
        ):
            scores = dict(scores)
            for _en, ev in fmt_gate.items():
                if (
                    _en.startswith(("ec_", "uc_"))
                    and isinstance(ev, dict)
                    and ev.get("char")
                ):
                    if ev["char"] == " ":
                        kw["space"] = bool(ev.get("reflected"))
                    elif ev["char"] == "%":
                        kw["percent"] = bool(ev.get("reflected"))
                    elif ev.get("reflected"):
                        scores[ev["char"]] = 100
                    else:
                        scores[ev["char"]] = 0
            # `"` cannot be measured inside a quoted local part (an inner
            # `""` pair invalidates the address) — but a reflected
            # `email_quote` value IS the observation that `"` survives:
            # it is literally part of `"x"@b.co`.
            if (
                isinstance(fmt_gate.get("email_quote"), dict)
                and fmt_gate["email_quote"].get("reflected")
            ):
                scores['"'] = 100
        if ctx == "html" and fmt_ctxs:
            ctx = normalize_contexts(fmt_ctxs)[0]
            if fmt_quote:
                quote_ch = fmt_quote
        # Word-validation gate (`--wordgate`): standalone token probes are
        # the honest measurement when the boundary-indexed probe lost its
        # separators — every combined item reads INDETERMINATE (kw all-
        # False), so the standalone mask *replaces* it rather than merging.
        # `wc_*` char rows likewise supply scores when no real probe row
        # survived. A partially-measured mask keeps its True measurements.
        word_gate = analysis.get("word_gate") or {}
        if word_gate:
            scores = dict(scores)
            wkw = {
                wn: bool(wv.get("reflected"))
                for wn, wv in word_gate.items()
                if isinstance(wv, dict) and not wn.startswith("wc_")
            }
            kw = wkw if not any(kw.values()) else {**kw, **wkw}
            # Char-level structural flags the composer consults directly —
            # `=`/`(`/`` ` ``/`%`/space are not alphabetic tokens, so their
            # standalone survival IS the measurement.
            _wc_flags = {
                " ": "space", "=": "eq", "`": "backtick", "%": "percent",
            }
            _paren_parts: dict[str, bool] = {}
            for wn, wv in word_gate.items():
                if not isinstance(wv, dict) or not wn.startswith("wc_"):
                    continue
                ch = wv.get("char")
                if not ch:
                    continue
                if ch in _wc_flags:
                    kw[_wc_flags[ch]] = bool(wv.get("reflected"))
                elif ch in "()":
                    _paren_parts[ch] = bool(wv.get("reflected"))
                elif scores.get(ch, 0) == 0:
                    scores[ch] = 100 if wv.get("reflected") else 0
            if _paren_parts:
                kw["parentheses"] = all(_paren_parts.values())
        # Strict-format gate: when the combined probe never reached the
        # sink, the input validator drops ANY value that fails its grammar —
        # tell the composer which format shape candidates must keep.
        fmt_gate_kind = ""
        if not results and kw_true:
            if (
                isinstance(fmt_gate.get("email_form"), dict)
                and fmt_gate["email_form"].get("reflected")
            ):
                fmt_gate_kind = "email"
            elif (
                isinstance(fmt_gate.get("url_form"), dict)
                and fmt_gate["url_form"].get("reflected")
            ):
                fmt_gate_kind = "url"
        csp_hdr = analysis.get("csp") or ""
        csp_nonce = analysis.get("csp_nonce") or ""
        csp_rel_script = bool(analysis.get("csp_rel_script"))
        frameworks = tuple(analysis.get("frameworks") or ())
        cand = compose(
            ctx,
            quote_ch,
            scores,
            kw,
            kwv,
            inert=inert,
            escaped_q=esc_q,
            js_breakout=js_brk,
            deny=(rid == 0 and not letter_stripper),
            letter_stripper=letter_stripper,
            url_tag=url_tag,
            url_attr=url_attr,
            dom_url_sink=dom_url_sink,
            hoist_names=hoist_names,
            fmt_gate=fmt_gate_kind,
            attr_tag=attr_tag,
            hidden_input=hidden_input,
            meta_refresh=meta_refresh,
            in_head=in_head,
            max_len=max_len,
            csp=csp_hdr,
            csp_nonce=csp_nonce,
            csp_rel_script=csp_rel_script,
            frameworks=frameworks,
        )
        if max_len:
            fit = [c for c in cand if len(c["payload"]) <= max_len]
            if fit:
                cand = fit
        cand.sort(key=lambda c: (-c["efficiency"], tier(c)))
        cand = cand[: args.top]

        print(
            f"--- Reflection [{rid}]  context={ctx}  quote='{quote_ch or 'unquoted'}'"
        )
        print(
            "    char efficiency: "
            + " ".join(f"{c}={s}" for c, s in scores.items())
        )
        if kw:
            print(
                "    keyword mask:    "
                + " ".join(
                    f"{k}={'OK' if v else 'BLOCKED'}" for k, v in kw.items()
                )
            )
        if not cand:
            print(
                "    [NO CANDIDATE] no payload passes the char gate -> "
                "consult case/ manually or extend grammar"
            )
        for i, c in enumerate(cand):
            print(f"    [{i + 1}] eff={c['efficiency']}%  {c['payload']}")
            print(
                f"        technique: {c['technique']}  |  case: {c['case_ref']}"
            )

        entry: dict[str, Any] = {
            "reflection_index": rid,
            "context": ctx,
            "quote": quote_ch,
            "scores": scores,
            "keyword_mask": kw,
            "candidates": cand,
        }

        if args.verify and cand:
            custom_headers: dict[str, str] = {}
            for h in args.header:
                k, sep, v = h.partition(":")
                if sep and k.strip():
                    custom_headers[k.strip()] = v.strip()
            content_type = (
                args.content_type or "application/x-www-form-urlencoded"
            )
            try:
                req_method = normalize_method(
                    args.method, has_body=args.data is not None
                )
            except ValueError as e:
                print(f"    [!] {e}")
                req_method = "GET"
            if req_method == "HEAD":
                print(
                    "    [!] HEAD responses carry no body — verify grades "
                    "will be meaningless"
                )
            spec = RequestSpec(
                method=req_method,
                url=args.url or "",
                data=args.data,
                content_type=content_type,
                headers=custom_headers,
            )
            has_ph = (
                PLACEHOLDER in spec.url
                or (spec.data is not None and PLACEHOLDER in spec.data)
                or any(PLACEHOLDER in v for v in spec.headers.values())
            )
            if not has_ph:
                print(
                    "    [!] --verify needs {xss_testing} in --url, --data, "
                    "or a -H header"
                )
            else:
                body_encode = (
                    "json"
                    if args.json_escape and "json" in content_type.lower()
                    else "url"
                    if args.data_urlencoded
                    else "raw"
                )
                render = args.render or analysis.get("probe_mode") == "render"
                print(
                    f"    verifying top payloads{render and ' (rendered DOM)' or ''}..."
                )
                verified = run_verification_waves(
                    spec=spec,
                    body_encode=body_encode,
                    initial_candidates=cand,
                    ctx=ctx,
                    quote_ch=quote_ch,
                    scores=scores,
                    kw=kw,
                    kwv=kwv,
                    inert=inert,
                    esc_q=esc_q,
                    js_brk=js_brk,
                    rid=rid,
                    max_len=max_len,
                    top_n=args.top,
                    render=render,
                    dom_hint=bool(analysis.get("dom_hint")),
                    letter_stripper=letter_stripper,
                    loop=args.loop,
                    hoist_names=hoist_names,
                    fmt_gate=fmt_gate_kind,
                    attr_tag=attr_tag,
                    hidden_input=hidden_input,
                    meta_refresh=meta_refresh,
                    in_head=in_head,
                    csp=csp_hdr,
                    csp_nonce=csp_nonce,
                    csp_rel_script=csp_rel_script,
                    frameworks=frameworks,
                )
                entry["verification"] = verified
                for v in verified:
                    print(f"        [{v['confidence']}] {v['payload']}")
                    print(f"            {v['evidence']}")
        print()
        report["reflections"].append(entry)

    out_file = new_log_path("xss_recommendation", "json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"💾 Recommendation saved to: {out_file}")


if __name__ == "__main__":
    main()
