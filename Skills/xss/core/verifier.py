"""
Marker-based DOM & JavaScript verification engine (Dalfox R/V model).

Grades injected candidate payloads:
  - `V`       : Confirmed executable DOM position + surviving live JS call/sink
  - `R`       : Reflected in response, but inert / trapped / stripped
  - `blocked` : Rejected by WAF / server (HTTP >= 400 with no reflection)
  - `none`    : Not reflected in response
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from html import escape as html_escape, unescape as html_unescape
from html.parser import HTMLParser
import base64
import binascii
import re
import secrets
import string
from typing import Any
from urllib.parse import quote, unquote

from .composer import compose
from .constants import DIALOG_FUNCS, INERT_DOM_CONTAINERS, MARKER_TEMPLATE
from . import js_lexer as js_verify
from .obfuscators import removed_string_pairs, usable
from .transport import (
    expand_spec,
    fetch_rendered,
    parse_raw_http_response,
    send_verify_request,
)
from .types import RequestSpec

_EXEC_SCHEME_RE = re.compile(r"\s*(javascript:|data:text|vbscript:)", re.I)
_SRCDOC_EXEC_RE = re.compile(r"(on\w+=|<script|&lt;script|onerror)", re.I)
_CSP_DIRECTIVE_RE = re.compile(r"(?:script-src|default-src)")
_EMPTY_COMMENT_HUSK_RE = re.compile(r"/\*\s*\*/")
_WINDOW_ONERROR_QUAL_RE = re.compile(
    r"(?:self|window|top|parent|globalThis|frames)\s*\.\s*onerror\s*="
)
_SCHEME_PREFIX_STRIP_RE = re.compile(
    r"^\s*(?:javascript|data:text/html[^,]*,)\s*", re.I
)
# URL parsers remove ASCII TAB/LF/CR before scheme parsing, so a reflected
# `java<TAB>script:` executes as `javascript:` — normalize the same way before
# scheme checks (entities like `&Tab;` are unescaped to the literal char).
_URL_WS_RE = re.compile(r"[\t\n\r]")
_DATA_URL_RE = re.compile(r"\s*data:", re.I)
# `data:` executes only as nested content — iframe/object/frame/embed `src`
# (or <object data=>) and <script src>. Top-level `data:` navigation is
# blocked by every current engine, so href/action/location values are dead.
_DATA_EMBED_TAGS = frozenset(
    {"iframe", "object", "frame", "embed", "script"}
)
_DATA_JS_MEDIA = frozenset(
    {
        "text/javascript",
        "application/javascript",
        "text/ecmascript",
        "application/ecmascript",
    }
)


class MarkerDomCheck(HTMLParser):
    """Walk the HTML response and record whether the marker element lands in
    an executable DOM position (`on*` handler, `<script>` body, `javascript:`/`data:`
    URL, or `<iframe srcdoc>`)."""

    _INERT_CONTAINERS = INERT_DOM_CONTAINERS

    def __init__(self, marker: str, script_inert: bool = False) -> None:
        super().__init__(convert_charrefs=False)
        self.marker = marker
        self.script_inert = script_inert
        self.executable = False
        self.evidence = ""
        self._in_script = False
        self._script_nonexec = False
        self._script_buf: str | None = None
        self._inert_tag: str | None = None
        self._script_marker_el = False
        self.script_hits: list[str] = []
        self.marker_scripts: list[str] = []
        self.attr_hits: list[tuple[str, str, str]] = []
        self.url_hits: list[tuple[str, str, str]] = []
        self.base_hijack: str = ""
        self.inert_notes: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        t_low = tag.lower()
        if self._inert_tag is not None:
            return
        d = dict(attrs)
        first_type = next(
            ((v or "").strip().lower() for k, v in attrs if k.lower() == "type"),
            "",
        )
        if t_low == "script":
            self._in_script = True
            self._script_buf = ""
            stype = (d.get("type") or "").strip().lower()
            self._script_nonexec = bool(
                stype
                and stype
                not in (
                    "text/javascript",
                    "application/javascript",
                    "module",
                    "text/ecmascript",
                    "application/ecmascript",
                )
                and "javascript" not in stype
                and "ecmascript" not in stype
            )
        joined = " ".join(str(v or "") for v in d.values())
        has_marker = self.marker in joined or self.marker in "".join(d.keys())
        if t_low == "script":
            self._script_marker_el = has_marker
        if has_marker:
            for k, v in d.items():
                if k.startswith("on"):
                    if t_low == "input" and first_type == "hidden":
                        if (
                            k.lower() == "oncontentvisibilityautostatechange"
                            and "content-visibility"
                            in (d.get("style") or "").lower()
                        ):
                            self.executable = True
                            self.attr_hits.append((tag, k, v or ""))
                            self.evidence = (
                                f"<{tag} type=hidden> marker element carries "
                                f"auto-firing {k}"
                            )
                        else:
                            self.inert_notes.append(
                                f"{k} on <input type=hidden> cannot fire "
                                "(hidden input is not focusable/interactive)"
                            )
                    else:
                        self.executable = True
                        self.attr_hits.append((tag, k, v or ""))
                        self.evidence = (
                            f"<{tag}> marker element carries event handler {k}"
                        )
                if (
                    (
                        k in ("href", "src", "action", "formaction")
                        or (k == "data" and t_low == "object")
                    )
                    and v
                    and _EXEC_SCHEME_RE.match(
                        _URL_WS_RE.sub("", html_unescape(v))
                    )
                ):
                    self.executable = True
                    self.url_hits.append((tag, k, v))
                    self.evidence = (
                        f"<{tag}> marker element has executable {k} URL"
                    )
                if k == "srcdoc" and v and _SRCDOC_EXEC_RE.search(v):
                    self.executable = True
                    self.evidence = (
                        "marker inside <iframe srcdoc> executable HTML"
                    )
            if (
                t_low == "meta"
                and "refresh" in (d.get("http-equiv") or "").lower()
                and d.get("content")
            ):
                m_ref = re.search(
                    r"url\s*=\s*(.+)", d["content"], re.I | re.S
                )
                if m_ref:
                    uval = m_ref.group(1).strip(" '\"")
                    if _EXEC_SCHEME_RE.match(
                        _URL_WS_RE.sub("", html_unescape(uval))
                    ):
                        self.executable = True
                        self.url_hits.append((tag, "content", uval))
                        self.evidence = (
                            "<meta http-equiv=refresh> marker element has "
                            "executable javascript: URL"
                        )
            if (
                t_low == "base"
                and d.get("href")
                and d["href"].strip().startswith(("//", "http://", "https://"))
            ):
                self.base_hijack = d["href"].strip()
            if (
                t_low == "script"
                and not self.script_inert
                and not self._script_nonexec
            ):
                self.executable = True
                self.evidence = "marker inside <script> element"
        if t_low in self._INERT_CONTAINERS:
            self._inert_tag = t_low

    def handle_endtag(self, tag: str) -> None:
        t_low = tag.lower()
        if self._inert_tag == t_low:
            self._inert_tag = None
            return
        if self._inert_tag is not None:
            return
        if t_low == "script":
            if self._script_buf is not None and not self._script_nonexec:
                if self._script_marker_el:
                    self.marker_scripts.append(self._script_buf)
                elif self.marker in self._script_buf:
                    self.script_hits.append(self._script_buf)
            self._script_marker_el = False
            self._in_script = False
            self._script_nonexec = False
            self._script_buf = None

    def handle_data(self, data: str) -> None:
        if self._inert_tag is not None:
            return
        if self._in_script:
            if self._script_buf is not None:
                self._script_buf += data
            if (
                not self.script_inert
                and not self._script_nonexec
                and self.marker in data
            ):
                self.executable = True
                self.evidence = "marker inside <script> body"


def _data_url_live(
    uv: str, needles: list[str]
) -> tuple[bool, str]:
    """Decode a `data:` URL and verify the embedded payload is executable.

    `data:text/html` runs as a nested document (iframe/object/frame src), so
    the decoded markup is re-parsed for `on*` handlers and `<script>` bodies.
    `data:text/javascript` runs as a classic script (`<script src>`). Each
    inner JS fragment is self-checked: the fragment is live only when it
    still forms a surviving call (a filter-stripped husk fails).
    """
    m = re.match(r"\s*data:\s*([^,]*?),(.*)\Z", uv, re.I | re.S)
    if not m:
        return False, ""
    mediatype, data = m.group(1).lower(), m.group(2)
    if ";base64" in mediatype:
        try:
            data = base64.b64decode(data).decode("utf-8", "replace")
        except (ValueError, binascii.Error):
            return False, "malformed base64 data: payload"
    else:
        data = unquote(data)
    media = mediatype.split(";")[0].strip()
    if media in _DATA_JS_MEDIA or "javascript" in media:
        for nd in [data] + needles:
            live, det = js_verify.payload_live_in_js(data, nd, None)
            if live:
                return True, "data: script body live — " + det
        return False, ""
    if "html" in media or not media:
        inner = MarkerDomCheck("")
        try:
            inner.feed(data)
            inner.close()
        except Exception:
            pass
        fragments = [
            (f"<{_tag}> {_attr}", html_unescape(val))
            for _tag, _attr, val in inner.attr_hits
        ] + [("<script> body", b) for b in inner.marker_scripts + inner.script_hits]
        for where, js in fragments:
            for nd in [js] + needles:
                live, det = js_verify.payload_live_in_js(js, nd, None)
                if live:
                    return True, f"data: nested {where} live — {det}"
        return False, ""
    return False, ""


def _core_payload(marked: str, marker: str) -> str:
    """Strip `<!--marker-->` or `/*marker*/` tail and any in-payload `marker`."""
    core = marked.replace(f"<!--{marker}-->", "")
    return core.replace(marker, "")


def _parse_response(raw: str) -> tuple[int, dict[str, str], str]:
    """Alias for `parse_raw_http_response` kept for backward compatibility."""
    return parse_raw_http_response(raw)


def _locate_anchor(
    body: str, marker: str, marked: str
) -> tuple[str | None, str]:
    """Find what reflected in `body`: `marker` first, then `core` fallbacks
    (verbatim -> HTML-escaped -> URL-encoded)."""
    if marker in body:
        return marker, "marker"
    core = _core_payload(marked, marker)
    for variant, style in (
        (core, "core"),
        (html_escape(core), "core html-encoded"),
        (quote(core, safe=""), "core url-encoded"),
    ):
        if variant and variant in body:
            return variant, style
    return None, ""


def _deletion_needles(
    needles: list[str], removed: tuple[str, ...] = ()
) -> list[str]:
    """Deletion-transform needle variants — a single-pass filter that strips
    a dialog name turns `alalertert` back into `alert` (splitter), so each
    needle additionally contributes every form reachable by removing one
    embedded string to match the *filtered* reflection too.

    `removed` is the probe-proved deletion vocabulary (same kwv-derived set
    the composer splitters embed) — applied first, longest-first, so
    `alert(1)` wins over `alert`. The DIALOG_FUNCS name/call-string table is
    the fallback for unobserved shapes (manual verify, tests)."""
    out = list(needles)
    obs = sorted(set(removed), key=len, reverse=True)
    for nd in needles:
        resolved = nd
        for s in obs:
            if s in nd:
                out.append(nd.replace(s, ""))
            if s in resolved:
                resolved = resolved.replace(s, "")
        for name in DIALOG_FUNCS:
            arg = "()" if name == "print" else "(1)"
            for form in (
                name + "/**/" + arg,
                name + "/**/`1`",
                name + arg,
                name + "(1)",
                name + "`1`",
                name,
            ):
                if form in nd:
                    out.append(nd.replace(form, ""))
                    resolved = resolved.replace(form, "")
        if resolved != nd:
            out.append(resolved)
    return [nd for nd in dict.fromkeys(out) if nd]


def classify_response(
    status: int,
    headers: dict[str, str],
    body: str,
    payload: str,
    marker: str,
    marked: str | None = None,
    removed_strings: tuple[str, ...] = (),
) -> dict[str, str]:
    """Pure response classifier:
    `blocked? -> marker/core anchor? -> executable DOM position? -> surviving JS call? -> V / R / none`."""
    if marked is None:
        marked = payload.replace(MARKER_TEMPLATE, marker)
        if "vvm" not in marked:
            marked += f"<!--{marker}-->"
    core = _core_payload(marked, marker)
    csp = headers.get("content-security-policy", "")
    csp_note = ""
    if (
        csp
        and _CSP_DIRECTIVE_RE.search(csp)
        and "unsafe-inline" not in csp
    ):
        if "'nonce-" in csp or re.search(r"nonce-[A-Za-z0-9+/=_-]+", csp):
            csp_note = (
                " | CSP: nonce-based script-src — inline payload needs a "
                "stolen nonce attribute"
            )
        elif "'strict-dynamic'" in csp:
            csp_note = (
                " | CSP: strict-dynamic — injected scripts need a trusted "
                "ancestor; host-src allowlist is ignored"
            )
        else:
            csp_note = (
                " | CSP: script-src lacks 'unsafe-inline' — inline payload likely blocked"
            )

    # CSP-gated inline execution: parse the effective `script-src` (or
    # fallback `default-src`) directive. When inline scripts are restricted
    # (no `'unsafe-inline'`, or overridden by `'nonce-...'` / `'strict-dynamic'`),
    # a newly injected `<script>` (`chk.marker_scripts`) can only run when it
    # carries a matching CSP nonce (or `data:` `src` when `data:` is allowed).
    # Inline `on*` handlers (`chk.attr_hits`) and `javascript:` URLs are ALWAYS
    # blocked when inline scripts are restricted (nonces never authorize `on*`
    # attributes). Marker inside an *existing* authorized page `<script>`
    # (`chk.script_hits`) is unaffected — that script runs.
    m_ss = re.search(r"(?:^|;)\s*script-src\s+([^;]+)", csp, re.I)
    m_ds = re.search(r"(?:^|;)\s*default-src\s+([^;]+)", csp, re.I)
    script_dir = (
        m_ss.group(1) if m_ss else m_ds.group(1) if m_ds else ""
    ).strip()
    script_dir_low = script_dir.lower()
    allowed_nonces = set(
        re.findall(r"'nonce-([A-Za-z0-9+/=_-]+)'", script_dir or csp)
    )
    has_strict_dynamic = "'strict-dynamic'" in script_dir_low
    has_unsafe_inline = "'unsafe-inline'" in script_dir_low
    csp_inline_restricted = bool(script_dir) and (
        not has_unsafe_inline or bool(allowed_nonces) or has_strict_dynamic
    )
    pfx_nonces = set(
        re.findall(r'nonce\s*=\s*["\']?([A-Za-z0-9+/=_-]+)', marked)
    )
    has_valid_nonce = bool(allowed_nonces and (pfx_nonces & allowed_nonces))
    csp_script_block = csp_inline_restricted and not has_valid_nonce
    csp_attr_block = (
        csp_inline_restricted and "'unsafe-hashes'" not in script_dir_low
    )
    csp_data_script_ok = not script_dir or "data:" in script_dir_low

    needle, style = _locate_anchor(body, marker, marked)
    if needle is None:
        if status >= 400:
            return {
                "payload": marked,
                "confidence": "blocked",
                "evidence": f"HTTP {status} — request rejected before reflection",
            }
        return {
            "payload": marked,
            "confidence": "none",
            "evidence": "payload not reflected"
            + (f" (HTTP {status})" if status else ""),
        }

    chk = MarkerDomCheck(needle)
    chk.feed(body)
    if (
        chk.base_hijack
        and (allowed_nonces or has_strict_dynamic)
        and "base-uri" not in csp.lower()
    ):
        return {
            "payload": marked,
            "confidence": "V",
            "evidence": (
                f"<base href={chk.base_hijack!r}> marker element hijacks "
                "relative script base-uri (CSP lacks base-uri restriction)"
            ),
        }
    if not chk.executable:
        if chk.inert_notes:
            ev = "; ".join(chk.inert_notes)
        else:
            ev = (
                f"marker stripped but {style} reflected, not in executable position"
                if style != "marker"
                else "marker reflected but not in executable position"
            )
        return {"payload": marked, "confidence": "R", "evidence": ev}

    # Execution paths are a UNION: any one live path -> V; a category may
    # only contribute a failure note, never an early `R`, so a reflection
    # trapped inside a JS string cannot mask a live element elsewhere.
    failures: list[str] = []

    def _js_needles() -> list[str]:
        intended = js_verify.extract_intended_js(core)
        husk = _EMPTY_COMMENT_HUSK_RE.sub("", intended)
        unesc = html_unescape(intended)
        return _deletion_needles(
            [intended]
            + ([husk] if husk != intended else [])
            + ([unesc] if unesc != intended else []),
            removed_strings,
        )

    # 1. Marker carried by a <script> element itself — check its own body.
    if chk.marker_scripts and csp_script_block:
        failures.append(
            "injected <script> blocked by nonce-based CSP "
            "(no matching nonce attribute)"
            if allowed_nonces
            else "injected <script> blocked by CSP "
            "(script-src lacks 'unsafe-inline')"
        )
    elif chk.marker_scripts:
        inner = re.sub(
            r"(?is)^\s*<script[^>]*>|</script\s*>\s*$", "", core
        ).strip()
        # A payload may carry HTML around the script (`</textarea><script>…`),
        # so stripping only leading/trailing tags leaves markup inside the
        # needle and it can never match the script body. Extract each
        # <script> body from the payload first, then fall back to `inner`.
        frags = [
            b.strip()
            for _tag, b in js_verify.script_blocks(core)
            if b.strip()
        ] + [inner or core]
        needles = _deletion_needles(
            list(
                dict.fromkeys(
                    x
                    for f in frags
                    for x in (f, js_verify.extract_intended_js(f))
                    if x
                )
            ),
            removed_strings,
        )
        for script_text in chk.marker_scripts:
            for nd in needles:
                live, det = js_verify.payload_live_in_js(
                    script_text, nd, None
                )
                if live:
                    return {
                        "payload": marked,
                        "confidence": "V",
                        "evidence": chk.evidence + " — " + det + csp_note,
                    }
        failures.append(
            "marker <script> element created but executable body "
            "stripped or trapped"
        )

    # 2. Inline event-handler attributes (`on*=...`)
    if chk.attr_hits and csp_attr_block:
        failures.append(
            "injected on* handler blocked by nonce-based CSP "
            "(inline handlers need 'unsafe-inline' or matching nonce)"
            if allowed_nonces
            else "injected on* handler blocked by CSP "
            "(script-src lacks 'unsafe-inline')"
        )
    elif chk.attr_hits:
        needles = _js_needles()
        mk = marker if style == "marker" else None
        for _tag, _attr, val in chk.attr_hits:
            uv = html_unescape(val)
            for nd in needles:
                live, det = js_verify.payload_live_in_js(uv, nd, mk)
                if live:
                    if (
                        det.startswith("sink assignment + throw: onerror")
                        and _tag.lower() != "body"
                        and not _WINDOW_ONERROR_QUAL_RE.search(uv)
                    ):
                        continue
                    return {
                        "payload": marked,
                        "confidence": "V",
                        "evidence": chk.evidence + " — " + det + csp_note,
                    }
        failures.append(
            "marker element has on* handler but injected JS did not survive"
        )

    # 3. `javascript:` / `data:` URL attributes
    if chk.url_hits:
        needles = _js_needles()
        mk = marker if style == "marker" else None
        js_checked = False
        for _tag, _attr, val in chk.url_hits:
            uv = _URL_WS_RE.sub("", html_unescape(val))
            if _DATA_URL_RE.match(uv):
                # `data:` executes only inside embed elements — on any other
                # tag it resolves as a (blocked) top-level navigation.
                if _tag.lower() not in _DATA_EMBED_TAGS:
                    failures.append(
                        f"data: URL on non-embed <{_tag}> {_attr} — "
                        "top-level data: navigation is engine-blocked"
                    )
                    continue
                if _tag.lower() == "script" and not (
                    csp_data_script_ok or has_valid_nonce
                ):
                    failures.append(
                        "injected <script src=data:...> blocked by CSP "
                        "(script-src lacks data: or matching nonce)"
                    )
                    continue
                if _tag.lower() != "script" and csp_inline_restricted:
                    failures.append(
                        "injected URL sink blocked by CSP "
                        "(inherited-CSP data: embed)"
                    )
                    continue
                live, det = _data_url_live(uv, needles)
                if live:
                    return {
                        "payload": marked,
                        "confidence": "V",
                        "evidence": chk.evidence + " — " + det + csp_note,
                    }
                failures.append(
                    f"data: URL on <{_tag}> but embedded content "
                    "carries no live call"
                )
                continue
            if csp_inline_restricted:
                failures.append(
                    "injected URL sink blocked by nonce-based CSP "
                    "(javascript: URLs and inherited-CSP data: embeds)"
                    if allowed_nonces
                    else "injected javascript: URL blocked by CSP "
                    "(script-src lacks 'unsafe-inline')"
                )
                continue
            js_checked = True
            body_js = _SCHEME_PREFIX_STRIP_RE.sub("", uv)
            live = False
            det = ""
            for nd in needles:
                live, det = js_verify.payload_live_in_js(body_js, nd, mk)
                if live:
                    break
            if live:
                return {
                    "payload": marked,
                    "confidence": "V",
                    "evidence": (
                        chk.evidence
                        + " — "
                        + det
                        + " (requires click if href)"
                        + csp_note
                    ),
                }
        if js_checked:
            failures.append(
                "executable URL attr but injected JS did not survive"
            )

    # 4. JS contexts: marker inside <script> body text
    if chk.script_hits:
        needles = [marked, core] if style == "marker" else [needle]
        mk = marker if style == "marker" else None
        for script_text in chk.script_hits:
            for nd in needles:
                live, det = js_verify.payload_live_in_js(script_text, nd, mk)
                if live:
                    ev = chk.evidence + " — " + det
                    return {
                        "payload": marked,
                        "confidence": "V",
                        "evidence": ev + csp_note,
                    }
        failures.append(
            "marker in <script> but no surviving call — "
            "executable core stripped or trapped"
        )

    if failures:
        return {
            "payload": marked,
            "confidence": "R",
            "evidence": "; ".join(failures),
        }

    return {
        "payload": marked,
        "confidence": "V",
        "evidence": chk.evidence + csp_note,
    }


def verify_payload(
    spec: RequestSpec,
    payload: str,
    render: bool = False,
    comment_ok: bool = True,
    body_encode: str = "raw",
    want_body: bool = False,
    removed_strings: tuple[str, ...] = (),
) -> dict[str, str]:
    """Inject `payload` with a unique `vvm<6-alpha>` marker and grade `V` or `R`.

    When `want_body` is set the result also carries `body`, `marker`,
    `anchor` and `anchor_style` — the raw material the feedback loop needs
    to mangle-diff a `[R]` response (stripped before the report is saved)."""
    marker = "vvm" + "".join(
        secrets.choice(string.ascii_lowercase) for _ in range(6)
    )
    marked = payload.replace(MARKER_TEMPLATE, marker)
    if "vvm" not in marked:
        marked += f"<!--{marker}-->" if comment_ok else f"/*{marker}*/"
    target, data, req_headers = expand_spec(
        spec, marked, body_encode=body_encode
    )
    if spec.data is not None and data is not None:
        req_headers = dict(req_headers)
        req_headers.setdefault("Content-Type", spec.content_type)

    if render and (spec.method.upper() != "GET" or data is not None):
        render = False

    if render:
        try:
            body, rmeta = fetch_rendered(target)
        except Exception as e:
            return {
                "payload": marked,
                "confidence": "error",
                "evidence": f"render failed: {e}",
            }
        fired = rmeta.get("fired") or []
        sink_hits = [
            n for n, a in rmeta.get("sinks", []) if marker in a
        ]
        if fired:
            return {
                "payload": marked,
                "confidence": "V",
                "evidence": "executed: " + "; ".join(fired[:3]),
            }
        if marker not in body and not sink_hits:
            core = _core_payload(marked, marker)
            if core in body:
                return {
                    "payload": marked,
                    "confidence": "R",
                    "evidence": (
                        "marker stripped but core payload reflected — did not execute"
                    ),
                }
            return {
                "payload": marked,
                "confidence": "none",
                "evidence": "payload not reflected (rendered DOM)",
            }
        chk = MarkerDomCheck(marker, script_inert=True)
        chk.feed(body)
        if chk.executable:
            return {
                "payload": marked,
                "confidence": "R",
                "evidence": chk.evidence + " — position only, did not fire",
            }
        ev = (
            "marker reached sink: " + ", ".join(sorted(set(sink_hits)))
            if sink_hits
            else "marker reflected but not in executable position"
        )
        return {"payload": marked, "confidence": "R", "evidence": ev}

    try:
        status, headers, body = send_verify_request(
            target,
            timeout=15,
            method=spec.method,
            data=data,
            headers=req_headers,
        )
    except Exception as e:
        return {"payload": marked, "confidence": "error", "evidence": str(e)}
    out = classify_response(
        status, headers, body, payload, marker, marked, removed_strings
    )
    if want_body:
        anchor, anchor_style = _locate_anchor(body, marker, marked)
        out["body"] = body
        out["marker"] = marker
        out["anchor"] = anchor
        out["anchor_style"] = anchor_style
    return out


def candidate_tier(cand: dict[str, Any]) -> int:
    """Rank equal-efficiency candidates:
      Tier 0: Direct payloads executing as-is
      Tier 1: Deterministic forms — unicode/indirect-call/bracket/entity
              never contain the blocked literal (filter-order agnostic),
              plus splitter / bypass probes matching observed filter behavior
      Tier 2: Blind mutations (case, dynamic jsfuck, window.name bridge)
    """
    t = cand["technique"]
    if "CSP unsafe-eval" in t or "CSP base-uri" in t:
        return 2
    if (
        "unicode-escaped" in t
        or "indirect-call" in t
        or "bracket-access" in t
        or "entity-encoded" in t
    ):
        # Deterministic needle-free forms — the blocked literal never
        # appears, so they execute as-is regardless of filter internals.
        return 0
    if "splitter" in t or "bypass" in t:
        return 1
    if (
        cand["case_ref"] == "tag_removed"
        or "case-mutated" in t
        or "entity" in t
        or "jsfuck" in t
        or "window.name short bridge" in t
    ):
        return 2
    return 0


def run_verification_waves(
    spec: RequestSpec,
    initial_candidates: list[dict[str, Any]],
    ctx: str,
    quote_ch: str,
    scores: dict[str, int],
    kw: dict[str, bool],
    kwv: dict[str, tuple[str, str]],
    inert: bool,
    esc_q: set[str],
    js_brk: str,
    rid: int,
    max_len: int | None,
    top_n: int,
    render: bool,
    dom_hint: bool,
    letter_stripper: bool = False,
    body_encode: str = "raw",
    loop: bool = False,
    loop_iters: int = 3,
    hoist_names: tuple[str, ...] | list[str] = (),
    fmt_gate: str = "",
    attr_tag: str = "",
    hidden_input: str = "",
    meta_refresh: bool = False,
    in_head: bool = False,
    csp: str = "",
    csp_nonce: str = "",
    csp_rel_script: bool = False,
    frameworks: tuple[str, ...] | list[str] = (),
) -> list[dict[str, str]]:
    """Execute adaptive multi-wave verification (`fn_cap = 2 -> 4 -> 8 -> 16`)
    followed by hybrid static-to-Playwright escalation when static verification
    yields only `[R]` or the page has DOM plumbing."""
    seen: set[str] = set()
    verified: list[dict[str, str]] = []
    cap = 2
    wave = list(initial_candidates)
    # Probe-proved deletion vocabulary — the same kwv-derived strings the
    # composer embeds as splitters, so post-filter needles mirror the exact
    # transform the builder targeted instead of a parallel guess table.
    removed = tuple(s for _, s in removed_string_pairs(kw, kwv))
    comment_ok = (
        not letter_stripper
        and usable("<", scores)
        and usable(">", scores)
    )
    workers = 1 if (render or rid == 0 or letter_stripper) else 4

    while wave:
        found = False
        batch: list[str] = []
        for c in wave:
            if c["payload"] not in seen:
                seen.add(c["payload"])
                batch.append(c["payload"])
        if not batch:
            break
        if workers > 1 and len(batch) > 1:
            with ThreadPoolExecutor(
                max_workers=min(workers, len(batch))
            ) as ex:
                b_vers = list(
                    ex.map(
                        lambda p: verify_payload(
                            spec,
                            p,
                            render=False,
                            comment_ok=comment_ok,
                            body_encode=body_encode,
                            want_body=loop,
                            removed_strings=removed,
                        ),
                        batch,
                    )
                )
            for v in b_vers:
                verified.append(v)
                if v["confidence"] == "V":
                    found = True
                    if cap > 2:
                        break
        else:
            for p in batch:
                v = verify_payload(
                    spec,
                    p,
                    render=render,
                    comment_ok=comment_ok,
                    body_encode=body_encode,
                    want_body=loop,
                    removed_strings=removed,
                )
                verified.append(v)
                if v["confidence"] == "V":
                    found = True
                    if cap > 2:
                        break
        if found or cap >= 16 or letter_stripper:
            break
        cap *= 2
        more = compose(
            ctx,
            quote_ch,
            scores,
            kw,
            kwv,
            inert=inert,
            fn_cap=cap,
            escaped_q=esc_q,
            js_breakout=js_brk,
            deny=(rid == 0),
            letter_stripper=letter_stripper,
            hoist_names=hoist_names,
            fmt_gate=fmt_gate,
            attr_tag=attr_tag,
            hidden_input=hidden_input,
            meta_refresh=meta_refresh,
            in_head=in_head,
            max_len=max_len,
            csp=csp,
            csp_nonce=csp_nonce,
            csp_rel_script=csp_rel_script,
            frameworks=frameworks,
        )
        if max_len:
            more_fit = [c for c in more if len(c["payload"]) <= max_len]
            if more_fit:
                more = more_fit
        more.sort(key=lambda c: (-c["efficiency"], candidate_tier(c)))
        wave = [c for c in more if c["payload"] not in seen][:top_n]

    # Closed feedback loop — when waves end in `[R]`, mangle-diff the
    # reflected responses, fold learned transforms into a probe-mask
    # overlay, hypothesize targeted variants, and recompose. Iterates until
    # fixpoint (no new facts), a `[V]`, or the iteration budget.
    if loop and not any(v["confidence"] == "V" for v in verified):
        from .feedback import (
            hypothesize,
            mangle_diff,
            overlay_from_facts,
        )

        learned: set[tuple] = set()
        lkw, lkwv, lscores, lesc, lmax = kw, kwv, scores, esc_q, max_len
        # CSP nonce reuse — a nonce-based script-src lets an injected
        # <script nonce="X"> run iff it carries a nonce the page already
        # uses. Steal it from any reflected response body.
        csp_nonce = ""
        for v in verified:
            m_nonce = re.search(
                r'<script[^>]*\bnonce\s*=\s*["\']?([A-Za-z0-9+/=_-]{4,})',
                v.get("body") or "",
            )
            if m_nonce:
                csp_nonce = m_nonce.group(1)
                break
        for _it in range(loop_iters):
            facts = []
            for v in verified:
                if v.get("confidence") != "R" or not v.get("body"):
                    continue
                for f in mangle_diff(
                    v["payload"],
                    v.get("marker", ""),
                    v["body"],
                    v.get("anchor"),
                    v.get("anchor_style", ""),
                ):
                    key = (
                        f["type"],
                        f.get("needle"),
                        f.get("chars"),
                        f.get("from"),
                    )
                    if key not in learned:
                        learned.add(key)
                        facts.append(f)
            # No new transform facts normally means fixpoint — but a stolen
            # CSP nonce is response-informed, not diff-informed: an intact
            # reflection still carries the nonce an injected <script> needs.
            if not facts and not csp_nonce:
                break
            lkw, lkwv, lscores, lesc, lmax = overlay_from_facts(
                facts, lkw, lkwv, lscores, lesc, lmax
            )
            wave2: list[dict[str, Any]] = []
            for v in verified:
                if v.get("confidence") != "R":
                    continue
                # `v["payload"]` is the *marked* string — restore it to the
                # unmarked candidate so `seen` dedup works and a fresh marker
                # is stamped on verify (a stale marker silently downgrades
                # every hypothesis to `none`).
                base = v["payload"]
                mk = v.get("marker", "")
                if mk:
                    base = re.sub(
                        r"(?:<!--" + re.escape(mk) + r"-->|/\*"
                        + re.escape(mk) + r"\*/)$",
                        "",
                        base,
                    )
                    base = base.replace(mk, MARKER_TEMPLATE)
                for p in hypothesize(
                    base,
                    "",
                    facts,
                    lkw,
                    ctx,
                    nonce=csp_nonce,
                ):
                    wave2.append(
                        {
                            "payload": p,
                            "efficiency": 100,
                            "technique": "feedback-diff hypothesis",
                            "case_ref": "",
                        }
                    )
            wave2 += compose(
                ctx,
                quote_ch,
                lscores,
                lkw,
                lkwv,
                inert=inert,
                fn_cap=cap,
                escaped_q=lesc,
                js_breakout=js_brk,
                deny=(rid == 0),
                letter_stripper=letter_stripper,
                hoist_names=hoist_names,
                fmt_gate=fmt_gate,
                attr_tag=attr_tag,
                hidden_input=hidden_input,
                meta_refresh=meta_refresh,
                in_head=in_head,
                max_len=lmax,
                csp=csp,
                csp_nonce=csp_nonce,
                csp_rel_script=csp_rel_script,
                frameworks=frameworks,
            )
            batch2 = []
            for c in wave2:
                if c["payload"] not in seen:
                    if lmax and len(c["payload"]) > lmax:
                        continue
                    seen.add(c["payload"])
                    batch2.append(c["payload"])
                if len(batch2) >= top_n * 2:
                    break
            found = False
            for p in batch2:
                v = verify_payload(
                    spec,
                    p,
                    render=False,
                    comment_ok=comment_ok,
                    body_encode=body_encode,
                    want_body=True,
                    removed_strings=removed,
                )
                verified.append(v)
                if v["confidence"] == "V":
                    found = True
                    break
            if found:
                break

    # Hybrid Static -> Render Escalation (C3)
    if not render and not any(v["confidence"] == "V" for v in verified):
        has_r = any(v["confidence"] == "R" for v in verified)
        if has_r or dom_hint:
            for idx, c in enumerate(initial_candidates[:2]):
                rv = verify_payload(
                    spec,
                    c["payload"],
                    render=True,
                    comment_ok=comment_ok,
                    body_encode=body_encode,
                    removed_strings=removed,
                )
                if rv["confidence"] == "V":
                    if idx < len(verified):
                        verified[idx] = rv
                    else:
                        verified.append(rv)
                    break

    # `body`/`anchor*`/`marker` keys are loop-only working data — never
    # persisted into the recommendation report.
    for v in verified:
        v.pop("body", None)
        v.pop("marker", None)
        v.pop("anchor", None)
        v.pop("anchor_style", None)
    return verified
