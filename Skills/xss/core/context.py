"""
HTML & JavaScript context analysis, attack-surface HTML parsing, and
structural breakout computation.
"""
from __future__ import annotations

from html.parser import HTMLParser
import os
import re
import urllib.parse
from typing import Any, Sequence

from .boundary import strip_html_comments
from .constants import (
    CONTEXT_MAP,
    DOM_HASH_RE,
    DOM_PARAM_RE,
    DOM_PATH_RE,
    DOM_SEARCH_RE,
    PLACEHOLDER,
    POSTMSG_RE,
    RAWTEXT_CONTAINERS,
    SURFACE_SINKS,
)

_META_REFRESH_URL_RE = re.compile(r"url\s*=\s*([^;]+)", re.I)
_SCRIPT_ENCLOSING_RE = re.compile(
    r"<script\b[^>]*>(.*?)(?:</script\s*>|$)", re.IGNORECASE | re.DOTALL
)
_OPEN_TAG_NAME_RE = re.compile(r"^<([a-zA-Z][a-zA-Z0-9:-]*)")
_TYPE_ATTR_RE = re.compile(
    r"""\btype\s*=\s*(?:["']([^"']*)["']|([^\s>"'/]+))""", re.I
)
_HTTP_EQUIV_REFRESH_RE = re.compile(
    r"""\bhttp-equiv\s*=\s*["']?refresh\b""", re.I
)
_HEAD_OPEN_RE = re.compile(r"<head\b[^>]*>", re.I)
_HEAD_CLOSE_OR_BODY_RE = re.compile(r"</head\s*>|<body\b", re.I)
_RAWTEXT_RES: dict[str, re.Pattern[str]] = {
    ctag: re.compile(
        rf"<{ctag}\b[^>]*>(.*?)(?:</{ctag}\s*>|$)", re.IGNORECASE | re.DOTALL
    )
    for ctag in RAWTEXT_CONTAINERS
}

_URL_ATTR_NAMES: frozenset[str] = frozenset(
    {"href", "src", "action", "formaction", "data", "xlink:href", "poster"}
)
_DATA_URL_TOKENS: tuple[str, ...] = (
    "url",
    "href",
    "src",
    "link",
    "api",
    "ajax",
    "endpoint",
)
_EMBEDDED_TAGS: frozenset[str] = frozenset(
    {
        "iframe",
        "frame",
        "embed",
        "object",
        "video",
        "audio",
        "source",
        "track",
        "area",
        "base",
    }
)
_IGNORED_INPUT_TYPES: frozenset[str] = frozenset(
    {"hidden", "submit", "button", "image", "reset", "file"}
)


class SurfaceParser(HTMLParser):
    """Collect same-host links with query params, embedded URLs, scripts, and forms."""

    def __init__(self, host: str) -> None:
        super().__init__(convert_charrefs=True)
        self.host = host
        self._base: str = ""
        self.links: list[str] = []
        self.embedded: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.scripts: list[str] = []
        self.script_srcs: list[str] = []
        self._form: dict[str, Any] | None = None
        self._in_script: bool = False
        self._script_buf: list[str] = []

    def _collect_embedded(self, raw: str) -> None:
        u = self._absolute(self._base, raw)
        if (
            u
            and urllib.parse.urlsplit(u).hostname == self.host
            and urllib.parse.urlsplit(u).query
        ):
            self.embedded.append(u)

    def _absolute(self, base: str, href: str) -> str | None:
        try:
            u = urllib.parse.urljoin(base, href)
        except Exception:
            return None
        if urllib.parse.urlsplit(u).scheme not in ("http", "https"):
            return None
        return u

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        d = {k: (v or "") for k, v in attrs}
        if tag == "script":
            self._in_script = True
            self._script_buf = []
            src = d.get("src")
            if src:
                u = self._absolute(self._base, src)
                if u and urllib.parse.urlsplit(u).hostname == self.host:
                    self.script_srcs.append(u)
        elif tag == "a" and d.get("href"):
            u = self._absolute(self._base, d["href"])
            if (
                u
                and urllib.parse.urlsplit(u).hostname == self.host
                and urllib.parse.urlsplit(u).query
            ):
                self.links.append(u)
        elif tag == "form":
            self._form = {
                "action": d.get("action", ""),
                "method": (d.get("method") or "get").lower(),
                "fields": [],
                "all_fields": {},
            }
        elif self._form is not None and tag in ("input", "textarea", "select"):
            name = d.get("name")
            ftype = (d.get("type") or "text").lower()
            if name:
                # Every named field is collected with its default value —
                # hidden/csrf fields complete the form body but are not
                # injection surfaces themselves.
                self._form["all_fields"][name] = d.get("value") or ""
                if ftype not in _IGNORED_INPUT_TYPES:
                    self._form["fields"].append(name)

        if tag == "meta" and "refresh" in (d.get("http-equiv") or "").lower():
            m = _META_REFRESH_URL_RE.search(d.get("content") or "")
            if m:
                self._collect_embedded(m.group(1).strip(" '\""))
        elif tag in _EMBEDDED_TAGS:
            for k in ("src", "data", "href", "poster"):
                if d.get(k):
                    self._collect_embedded(d[k])
        for k, v in d.items():
            if not v:
                continue
            if k == "formaction" or (
                k.startswith("data-")
                and any(t in k for t in _DATA_URL_TOKENS)
            ):
                self._collect_embedded(v)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None
        elif tag == "script" and self._in_script:
            self.scripts.append("".join(self._script_buf))
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)


def param_templates(url: str, host: str) -> list[tuple[str, str]]:
    """Build one `{xss_testing}` URL template per query parameter of a same-host URL."""
    u = urllib.parse.urlsplit(url)
    if (u.hostname or "") != host or not u.query:
        return []
    segs = u.query.split("&")
    out: list[tuple[str, str]] = []
    for i, seg in enumerate(segs):
        key = seg.split("=", 1)[0]
        if not key:
            continue
        q = "&".join(
            s if j != i else f"{key}={PLACEHOLDER}" for j, s in enumerate(segs)
        )
        out.append((urllib.parse.urlunsplit(u._replace(query=q)), key))
    return out


def dom_source_params(
    script_texts: Sequence[str],
) -> tuple[set[str], bool, bool, bool]:
    """Return `(param_names, reads_search, reads_hash, reads_path)` from scripts."""
    names: set[str] = set()
    search = hash_ = path = False
    for src in script_texts:
        names.update(DOM_PARAM_RE.findall(src))
        if DOM_SEARCH_RE.search(src):
            search = True
        if DOM_HASH_RE.search(src):
            hash_ = True
        if DOM_PATH_RE.search(src):
            path = True
    return names, search, hash_, path


def dom_extras(script_texts: Sequence[str]) -> tuple[bool, list[str]]:
    """Return `(postmessage_source_seen, sorted_sink_names)` from scripts."""
    postmsg = any(POSTMSG_RE.search(s) for s in script_texts)
    sinks = sorted(
        n
        for n, rx in SURFACE_SINKS.items()
        if any(rx.search(s) for s in script_texts)
    )
    return postmsg, sinks


def compute_js_breakout(prefix: str) -> tuple[str, str, str]:
    """Scan a `<script>` prefix up to the injection marker and return
    `(js_subctx, enclosing_quote, structural_closer)`.

    Tracks string/template/comment states and unbalanced `( [ { ${` openers so
    nested reflections like `foo({a: ["MARKER"]})` get closer `"]})`.
    """
    state = "code"
    stack: list[str] = []
    i, n = 0, len(prefix)
    while i < n:
        c = prefix[i]
        if state == "code":
            if c == "'":
                state = "squote"
            elif c == '"':
                state = "dquote"
            elif c == "`":
                state = "template"
            elif c == "/" and prefix[i : i + 2] == "//":
                state = "lcomment"
                i += 1
            elif c == "/" and prefix[i : i + 2] == "/*":
                state = "bcomment"
                i += 1
            elif c in "([{":
                stack.append({"{": "}", "(": ")", "[": "]"}[c])
            elif c in ")]}":
                if stack and stack[-1] == c:
                    stack.pop()
                elif c == "}" and stack and stack[-1] == "}`":
                    stack.pop()
                    state = "template"
        elif state == "squote":
            if c == "\\":
                i += 2
                continue
            if c == "'":
                state = "code"
        elif state == "dquote":
            if c == "\\":
                i += 2
                continue
            if c == '"':
                state = "code"
        elif state == "template":
            if c == "\\":
                i += 2
                continue
            if c == "`":
                state = "code"
            elif c == "$" and prefix[i : i + 2] == "${":
                stack.append("}`")
                state = "code"
                i += 2
                continue
        elif state == "lcomment":
            if c == "\n":
                state = "code"
        elif state == "bcomment":
            if c == "*" and prefix[i : i + 2] == "*/":
                state = "code"
                i += 1
        i += 1

    closer_tail = "".join(reversed(stack))
    if state == "bcomment":
        return "javascript block comment", "", "*/" + closer_tail
    if state == "lcomment":
        return "javascript line comment", "", "\n" + closer_tail
    if state == "template":
        return "javascript template literal", "`", "`" + closer_tail
    if state in ("squote", "dquote"):
        q = "'" if state == "squote" else '"'
        return "javascript string", q, q + closer_tail
    return "javascript raw", "", closer_tail


_JS_STRING_BLANK_RE = re.compile(
    r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`"
)
_JS_DECL_RE = re.compile(
    r"\b(?:var|let|const|function|class|import)\s+([A-Za-z_$][\w$]*)"
)
_JS_FUNC_PARAMS_RE = re.compile(
    r"\bfunction\s*[A-Za-z_$][\w$]*\s*\(([^)]*)\)"
)
_JS_IDENT_USE_RE = re.compile(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*(?=[.(\[])")

# Identifiers that are always safe to reference without a declaration —
# language keywords (also captured by `(`-adjacent positions) and the
# DOM/global builtins a page script can rely on.
_JS_KNOWN_IDENTS = frozenset(
    "if else for while do switch catch return typeof instanceof new delete "
    "void in of throw function var let const class extends super true false "
    "null undefined this await async yield case default break continue try "
    "finally import export from get set static with "
    "alert confirm prompt print window document self top parent frames "
    "location navigator history screen console fetch XMLHttpRequest "
    "setTimeout setInterval setImmediate queueMicrotask requestAnimationFrame "
    "Function eval evalScript parseInt parseFloat isNaN isFinite Number "
    "String Boolean Object Array JSON Math Date RegExp Error TypeError "
    "Promise Symbol Map Set WeakMap WeakSet Proxy Reflect Intl BigInt "
    "ArrayBuffer Uint8Array Int8Array Uint16Array Int16Array Uint32Array "
    "Int32Array Float32Array Float64Array BigInt64Array DataView "
    "encodeURIComponent decodeURIComponent encodeURI decodeURI escape "
    "unescape addEventListener removeEventListener dispatchEvent "
    "getElementById getElementsByClassName getElementsByTagName "
    "querySelector querySelectorAll createElement appendChild "
    "localStorage sessionStorage indexedDB caches crypto performance "
    "customElements MutationObserver IntersectionObserver ResizeObserver "
    "requestIdleCallback btoa atob structuredClone postMessage close open "
    "blur focus stop alertify jQuery angular React Vue define require "
    "module exports global globalThis arguments event".split()
)


def detect_js_hoist_names(script_body: str) -> list[str]:
    """Find identifiers *referenced* inside `script_body` that are never
    *declared* — the ReferenceError-fix precondition from Brute Logic's
    hoisting cases (`myObj.prop` with `myObj` undeclared kills the whole
    script block before any injected statement runs).

    A `function <name>(){}` declaration injected anywhere in the block is
    hoisted to the top at parse time, so the earlier reference resolves and
    execution reaches the injected payload.

    String/template literals are blanked first — the reflection marker
    itself lives inside a string, and probe/marker text in it must not
    register as an identifier use.
    """
    code = _JS_STRING_BLANK_RE.sub(lambda m: " " * len(m.group(0)), script_body)
    declared = set(_JS_DECL_RE.findall(code))
    for params in _JS_FUNC_PARAMS_RE.findall(code):
        for p in params.split(","):
            p = p.strip().split("=")[0].strip().lstrip("...")
            if p:
                declared.add(p)
    out: list[str] = []
    for name in _JS_IDENT_USE_RE.findall(code):
        if (
            name not in declared
            and name not in _JS_KNOWN_IDENTS
            and name not in out
        ):
            out.append(name)
        if len(out) >= 3:
            break
    return out


def _parse_open_tag_before(prefix_from_lt: str) -> tuple[str, str, str] | None:
    """If `prefix_from_lt` (`'<tag attr1="v" attr2="...'`) is an unclosed HTML
    start tag (no unquoted `>` before the end), return
    `(tag_name, attr_name, quote_char_or_empty)`, or `None` if closed."""
    m = _OPEN_TAG_NAME_RE.match(prefix_from_lt)
    if not m:
        return None
    tag = m.group(1).lower()
    i, n = m.end(), len(prefix_from_lt)
    in_q: str | None = None
    attr_name = ""
    after_eq = False
    while i < n:
        c = prefix_from_lt[i]
        if in_q:
            if c == in_q:
                in_q = None
                after_eq = False
                attr_name = ""
        else:
            if c == ">":
                return None
            if c in ('"', "'"):
                if after_eq:
                    in_q = c
            elif c == "=":
                after_eq = True
            elif c.isspace() or c == "/":
                if after_eq:
                    after_eq = False
                    attr_name = ""
            else:
                if not after_eq:
                    j = i
                    while (
                        j < n
                        and not prefix_from_lt[j].isspace()
                        and prefix_from_lt[j] not in "=>\"'/"
                    ):
                        j += 1
                    attr_name = prefix_from_lt[i:j].lower()
                    i = j
                    continue
        i += 1
    if in_q:
        return tag, attr_name, in_q
    if after_eq:
        return tag, attr_name, ""
    return tag, "", ""


def inspect_reflection_point(
    content: str, reflected_full: str, pos: int | None = None
) -> tuple[list[str], str, str, dict[str, list[str]]]:
    """Position-aware context, quote, JS-closer, and semantics hints for a
    single reflection occurrence. Returns
    `(contexts_list, quote_char, js_closer, hints)` where `hints` may carry
    `{"hoist": [...]}` — identifiers referenced but never declared in the
    enclosing script (ReferenceError-fix precondition)."""
    raw_pos = content.find(reflected_full) if pos is None else pos
    if raw_pos < 0:
        raw_pos = 0
    # 1. HTML comment check on raw content before stripping comments
    c_open = content.rfind("<!--", 0, raw_pos)
    if c_open >= 0 and content.find("-->", c_open, raw_pos) < 0:
        return ["html comment"], "", "", {}

    body = strip_html_comments(content)
    bpos = body.find(reflected_full)
    if bpos < 0:
        bpos = min(raw_pos, len(body))

    # 2. Enclosing <script> check via prefix lexical scan
    for sm in _SCRIPT_ENCLOSING_RE.finditer(body):
        if sm.start(1) <= bpos < sm.end(1):
            prefix = body[sm.start(1) : bpos]
            js_ctx, q, closer = compute_js_breakout(prefix)
            hints: dict[str, list[str]] = {}
            # Hoisting only rescues plain-script contexts — inside a string
            # the injected `function X(){}` declaration must first break out
            # with the quote, which the compose family handles.
            if js_ctx in (
                "javascript string",
                "javascript raw",
                "javascript template literal",
            ):
                names = detect_js_hoist_names(sm.group(1))
                if names:
                    hints["hoist"] = names
            return [js_ctx], q, closer, hints

    # 3. Enclosing rawtext / consuming tag check
    for ctag, rx in _RAWTEXT_RES.items():
        for tm in rx.finditer(body):
            if tm.start(1) <= bpos < tm.end(1):
                return [f"inside {ctag} tag"], "", "", {}

    # 4. Universal HTML tag / attribute check strictly before bpos
    in_head = False
    m_head = _HEAD_OPEN_RE.search(body, 0, bpos)
    if m_head and not _HEAD_CLOSE_OR_BODY_RE.search(
        body, m_head.end(), bpos
    ):
        in_head = True

    lt = body.rfind("<", 0, bpos)
    if lt >= 0:
        tag_info = _parse_open_tag_before(body[lt:bpos])
        if tag_info is not None:
            _tag, attr, q = tag_info
            if attr.startswith("on"):
                return ["attribute event-handler value"], q, "", {}
            if attr == "srcdoc":
                return ["attribute srcdoc value"], q, "", {}
            if attr in _URL_ATTR_NAMES:
                return [f"attribute url value ({attr} on <{_tag}>)"], q, "", {}
            attr_hints: dict[str, list[str]] = {"attr_tag": [_tag]}
            if in_head or _tag in ("meta", "link", "base"):
                attr_hints["in_head"] = ["1"]
            gt = body.find(">", bpos)
            suffix_tag = body[bpos : gt if gt >= 0 else len(body)]
            if _tag == "input":
                prefix_tag = body[lt:bpos]
                m_pre = _TYPE_ATTR_RE.search(prefix_tag)
                if m_pre:
                    tval = (m_pre.group(1) or m_pre.group(2) or "").lower()
                    if tval == "hidden":
                        attr_hints["hidden_input"] = ["locked"]
                else:
                    m_suf = _TYPE_ATTR_RE.search(suffix_tag)
                    if m_suf:
                        tval = (
                            m_suf.group(1) or m_suf.group(2) or ""
                        ).lower()
                        if tval == "hidden":
                            attr_hints["hidden_input"] = ["overridable"]
            elif _tag == "meta" and attr == "content":
                full_tag = body[lt : gt if gt >= 0 else len(body)]
                if _HTTP_EQUIV_REFRESH_RE.search(full_tag):
                    attr_hints["meta_refresh"] = ["1"]
            has_enc_q = (
                "&#039;" in reflected_full or "&quot;" in reflected_full
            )
            has_raw_q = "'" in reflected_full or '"' in reflected_full
            if has_enc_q and not has_raw_q:
                return (
                    ["attribute value (quotes encoded)"],
                    q,
                    "",
                    attr_hints,
                )
            return (
                ["attribute value (quotes NOT encoded)"],
                q,
                "",
                attr_hints,
            )

    body_hints: dict[str, list[str]] = (
        {"in_head": ["1"]} if in_head else {}
    )
    return ["html body (text content)"], "", "", body_hints


def detect_reflection_context(
    content: str, reflected_full: str, pos: int | None = None
) -> list[str]:
    """Detect where in the HTML the input is reflected."""
    ctxs, _q, _closer, _hints = inspect_reflection_point(
        content, reflected_full, pos=pos
    )
    return ctxs


def normalize_contexts(contexts: Sequence[str]) -> list[str]:
    """Map human-readable context labels to internal grammar keys."""
    keys: list[str] = []
    for c in contexts:
        c_low = c.lower()
        for frag, key in CONTEXT_MAP:
            if frag in c_low:
                keys.append(key)
                break
    return keys or ["html"]


def detect_quote(source_html: str, marker_full: str) -> str:
    """Fallback quote detector: inspect saved response HTML around `marker_full`."""
    if not source_html or not os.path.exists(source_html):
        return '"'
    with open(source_html, encoding="utf-8", errors="replace") as fh:
        body = fh.read()
    esc = re.escape(marker_full)
    for q in ('"', "'", "`"):
        rq = re.escape(q)
        if re.search(rf"[=(\s]{rq}[^{rq}]*{esc}", body, re.DOTALL):
            return q
    if re.search(rf"=[^\s\"'>]*{esc}", body):
        return ""
    return '"'


def breakers(ctx: str, quote: str) -> list[str]:
    """Minimal string needed to escape the context (XSStrike 'breaker')."""
    if ctx == "html":
        return [""]
    if ctx == "attr":
        if quote == "":
            return [">", " autofocus onfocus="]
        return [quote + ">", f"{quote} autofocus onfocus={quote}"]
    if ctx == "js_string":
        return ["</script>", quote + "-"]
    if ctx in (
        "attr_handler",
        "attr_url",
        "attr_srcdoc",
        "js_raw",
        "js_template",
    ):
        return [""]
    if ctx == "js_lcomment":
        return ["\n"]
    if ctx == "js_bcomment":
        return ["*/"]
    if ctx.startswith("consuming:"):
        tag = ctx.split(":", 1)[1]
        return [f"</{tag}>"]
    if ctx == "comment":
        return ["-->"]
    return [""]


# ---------------------------------------------------------------------------
# DOM-walk context detection (consumed from `send_payloads.py --ctxprobe`)
# ---------------------------------------------------------------------------

_LEADING_META_RE = re.compile(r"(?:\s*<!--.*?-->)+\s*", re.DOTALL)

# HTML void elements — they never open a content region, so they are checked
# for attribute markers but never pushed on the element stack.
_VOID_TAGS: frozenset[str] = frozenset(
    {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }
)

# Elements whose contents are rawtext in a real browser but NOT in
# html.parser (which gives CDATA treatment only to <script>/<style>). While
# one of these is on the stack, nested tag events are literal text — they are
# swallowed so a fake `<img alt="MARKER">` inside <title> still reports the
# rawtext container, exactly like the lexical region scan does.
_RAWTEXT_SWALLOW: frozenset[str] = frozenset(
    {"title", "textarea", "xmp", "noembed", "noframes", "noscript", "iframe"}
)

# Enclosing elements that make marker contents non-executable (mapped to the
# lexical "inside <tag> tag" label). <template> keeps normal parsing (its
# contents are a real, inert DOM fragment) but still reports consuming.
_CONSUMING_DOM: frozenset[str] = frozenset(
    {
        "title", "textarea", "xmp", "noembed", "noframes", "noscript",
        "iframe", "template",
    }
)

# <script type> values that execute. Anything else (application/ld+json,
# application/json, importmap, speculationrules, text/template, ...) is a
# data block — a marker inside it needs a `</script>` breakout, so it maps
# to "inside script tag" (consuming) instead of a javascript sub-context.
_EXEC_SCRIPT_TYPES: frozenset[str] = frozenset(
    {
        "", "module",
        "text/javascript", "application/javascript",
        "text/ecmascript", "application/ecmascript",
        "text/jscript", "text/livescript", "text/babel",
    }
)

_SCRIPT_CLOSE_RE = re.compile(r"</script\b", re.I)


def strip_log_header(content: str) -> str:
    """Strip the leading `<!-- key: value -->` metadata block that
    send_payloads.py prepends to saved response logs, preserving the raw
    response body — including the page's own HTML comments, which the DOM
    detector needs for "html comment" contexts."""
    m = _LEADING_META_RE.match(content)
    return content[m.end() :] if m else content


class _ReflectionDomParser(HTMLParser):
    """Walk the DOM of a saved ctx-probe response and classify each
    `marker` occurrence into the same label vocabulary that
    `inspect_reflection_point` emits, so `normalize_contexts` and the
    composer consume identical context keys."""

    def __init__(self, source: str, marker: str) -> None:
        super().__init__(convert_charrefs=False)
        self.src = source
        self.marker = marker
        self.occs: list[dict[str, Any]] = []
        self.stack: list[dict[str, Any]] = []
        self.rawtext: str | None = None
        self.in_head = False
        self._lines = [0]
        self._lines.extend(m.end() for m in re.finditer(r"\n", source))

    # -- helpers ----------------------------------------------------------

    def _off(self) -> int:
        line, col = self.getpos()
        return (
            self._lines[line - 1] + col if 1 <= line <= len(self._lines) else 0
        )

    def _record(
        self,
        ctx: str,
        quote: str,
        closer: str,
        hints: dict[str, list[str]],
        pos: int,
    ) -> None:
        self.occs.append(
            {
                "contexts": [ctx],
                "quote": quote,
                "js_closer": closer,
                "hints": hints,
                "pos": pos,
            }
        )

    @staticmethod
    def _attr_quote(tagtext: str, name: str) -> str:
        m = re.search(
            r"(?<![\w:-])" + re.escape(name) + r"""\s*=\s*("|')""",
            tagtext,
            re.I,
        )
        return m.group(1) if m else ""

    def _attr_occs(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
        tagtext: str,
        tag_off: int,
    ) -> None:
        for ai, (name, val) in enumerate(attrs):
            if not val or self.marker not in val:
                continue
            name = name.lower()
            q = self._attr_quote(tagtext, name)
            if name.startswith("on"):
                self._record(
                    "attribute event-handler value", q, "", {}, tag_off
                )
                continue
            if name == "srcdoc":
                self._record(
                    "attribute srcdoc value", q, "", {}, tag_off
                )
                continue
            if name in _URL_ATTR_NAMES:
                self._record(
                    f"attribute url value ({name} on <{tag}>)",
                    q,
                    "",
                    {},
                    tag_off,
                )
                continue
            hints: dict[str, list[str]] = {"attr_tag": [tag]}
            if self.in_head or tag in ("meta", "link", "base"):
                hints["in_head"] = ["1"]
            if tag == "input":
                for j, (k2, v2) in enumerate(attrs):
                    if (
                        k2.lower() == "type"
                        and (v2 or "").strip().lower() == "hidden"
                    ):
                        hints["hidden_input"] = [
                            "locked" if j < ai else "overridable"
                        ]
                        break
            elif (
                tag == "meta"
                and name == "content"
                and _HTTP_EQUIV_REFRESH_RE.search(tagtext)
            ):
                hints["meta_refresh"] = ["1"]
            self._record("attribute value", q, "", hints, tag_off)

    def _record_text(self, pos: int) -> None:
        # Nearest enclosing element decides context — mirrors the lexical
        # order (script first, then consuming containers, then body).
        for el in reversed(self.stack):
            t = el["tag"]
            if t == "script":
                if el["script_exec"]:
                    prefix = self.src[el["content_off"] : pos]
                    js_ctx, q, closer = compute_js_breakout(prefix)
                    hints: dict[str, list[str]] = {}
                    if js_ctx in (
                        "javascript string",
                        "javascript raw",
                        "javascript template literal",
                    ):
                        m_end = _SCRIPT_CLOSE_RE.search(
                            self.src, el["content_off"]
                        )
                        body = self.src[
                            el["content_off"] : (
                                m_end.start() if m_end else len(self.src)
                            )
                        ]
                        names = detect_js_hoist_names(body)
                        if names:
                            hints["hoist"] = names
                    self._record(js_ctx, q, closer, hints, pos)
                else:
                    self._record("inside script tag", "", "", {}, pos)
                return
            if t in _CONSUMING_DOM:
                self._record(f"inside {t} tag", "", "", {}, pos)
                return
        hints = {"in_head": ["1"]} if self.in_head else {}
        self._record("html body (text content)", "", "", hints, pos)

    # -- parser events ----------------------------------------------------

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        tag = tag.lower()
        tag_off = self._off()
        if self.rawtext:
            raw = self.get_starttag_text() or ""
            if self.marker in raw:
                self._record(
                    f"inside {self.rawtext} tag", "", "", {}, tag_off
                )
            return
        self._attr_occs(tag, attrs, self.get_starttag_text() or "", tag_off)
        if tag in _VOID_TAGS:
            return
        el: dict[str, Any] = {
            "tag": tag,
            "content_off": tag_off + len(self.get_starttag_text() or ""),
            "script_exec": False,
        }
        if tag == "script":
            stype = (dict(attrs).get("type") or "").strip().lower()
            el["script_exec"] = stype in _EXEC_SCRIPT_TYPES
        self.stack.append(el)
        if tag in _RAWTEXT_SWALLOW:
            self.rawtext = tag
        if tag == "head":
            self.in_head = True
        elif tag == "body":
            self.in_head = False

    def handle_startendtag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        tag = tag.lower()
        if self.rawtext:
            raw = self.get_starttag_text() or ""
            if self.marker in raw:
                self._record(
                    f"inside {self.rawtext} tag", "", "", {}, self._off()
                )
            return
        self._attr_occs(
            tag, attrs, self.get_starttag_text() or "", self._off()
        )

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if self.rawtext:
            if tag == self.rawtext:
                self.rawtext = None
            return
        if tag == "head":
            self.in_head = False
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i]["tag"] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data: str) -> None:
        start = self._off()
        idx = 0
        while True:
            i = data.find(self.marker, idx)
            if i < 0:
                return
            pos = start + i
            if self.rawtext:
                self._record(
                    f"inside {self.rawtext} tag", "", "", {}, pos
                )
            else:
                self._record_text(pos)
            idx = i + len(self.marker)

    def handle_comment(self, data: str) -> None:
        if self.marker in data:
            self._record("html comment", "", "", {}, self._off())

    def handle_decl(self, decl: str) -> None:
        if self.marker in decl:
            self._record(
                "html body (text content)", "", "", {}, self._off()
            )

    def handle_pi(self, data: str) -> None:
        if self.marker in data:
            self._record(
                "html body (text content)", "", "", {}, self._off()
            )


def detect_contexts_dom(
    source: str, marker: str
) -> list[dict[str, Any]]:
    """DOM-parse `source` and return one context record per `marker`
    occurrence, in document order:

        {"contexts": [...], "quote": q, "js_closer": closer,
         "hints": {...}, "pos": absolute_offset}

    Labels use the identical vocabulary as `inspect_reflection_point`, so
    records can replace lexical output downstream without touching
    `normalize_contexts` or the composer. An empty list means the parser
    found no confident occurrences — callers should keep lexical results.
    """
    if not source or not marker:
        return []
    parser = _ReflectionDomParser(source, marker)
    try:
        parser.feed(source)
        parser.close()
    except Exception:
        return []
    return parser.occs
