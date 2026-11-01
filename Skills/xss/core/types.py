"""
Type definitions and zero-overhead data structures for the XSS pipeline.

Uses `TypedDict` for JSON-serialized dictionaries (zero runtime instantiation
or serialization overhead) and `@dataclass(slots=True)` for per-reflection
composition state.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, TypedDict


class SurfaceTarget(TypedDict):
    type: str
    template: str
    param: str


class PostForm(TypedDict):
    action: str
    fields: list[str]


class DomExtras(TypedDict):
    postmessage: bool
    sinks: list[str]


class ReflectionPosition(TypedDict, total=False):
    index: int
    start: int
    end: int
    sink: str


class ReflectionItemResult(TypedDict, total=False):
    reflection_index: int
    position: int
    character_index: int
    character_name: str
    character: str
    expected: str
    got_back: str | None
    passed: bool | None
    needs_bypass: bool | None
    verdict: str
    contexts: list[str]
    quote: str | None
    js_breakout: str


class PayloadCandidate(TypedDict):
    payload: str
    technique: str
    case_ref: str
    efficiency: int


@dataclass(slots=True)
class RequestSpec:
    """Describes *how* a payload reaches the target — not just the URL.

    `url`, `data`, and `headers` values may each contain the `{xss_testing}`
    placeholder; `core.transport.expand_spec` substitutes it with the correct
    encoding for each location (URL -> percent-encoded, body/headers ->
    verbatim by default).
    """

    method: str = "GET"
    url: str = ""
    data: str | None = None
    content_type: str = "application/x-www-form-urlencoded"
    headers: dict[str, str] = field(default_factory=dict)


_METHOD_TOKEN_RE = re.compile(r"^[A-Z][A-Z0-9_-]{0,19}$")


def normalize_method(raw: str | None, *, has_body: bool = False) -> str:
    """Normalize a `--method` value into a valid HTTP token.

    Defaults to POST when a request body is present, else GET. Arbitrary
    verbs (PUT, PATCH, DELETE, OPTIONS, QUERY, ...) are allowed — only the
    token grammar is validated so transport never receives a malformed
    request line.
    """
    if not raw:
        return "POST" if has_body else "GET"
    m = raw.strip().upper()
    if not _METHOD_TOKEN_RE.fullmatch(m):
        raise ValueError(f"invalid HTTP method token: {raw!r}")
    return m


class VerificationResult(TypedDict):
    payload: str
    confidence: str
    evidence: str


class LexSpans(TypedDict):
    strings: list[tuple[int, int]]
    calls: list[tuple[int, int]]
    assigns: list[tuple[int, int]]
    throws: list[tuple[int, int]]
    sink_assigns: list[tuple[int, int]]


@dataclass(slots=True)
class ComposeState:
    """Pre-computed grammar state for a single reflection point.

    Instantiated once per `compose()` invocation so individual context
    strategy functions share pre-filtered function lists, splitters, and
    capability flags without recreating nested closures.
    """

    ctx: str
    quote: str
    scores: dict[str, int]
    kw: dict[str, bool]
    kwv: dict[str, tuple[str, str]]
    inert: bool = False
    fn_cap: int = 2
    escaped_q: set[str] = field(default_factory=set)
    js_breakout: str = ""
    deny: bool = False
    letter_stripper: bool = False
    marker: str = "vvm{id}"
    # URL-attribute refinement for `attr_url` contexts — parsed from the
    # detection description `attribute url value (<attr> on <<tag>>)`. Empty
    # when unknown (e.g. DOM URL sinks), in which case scheme families emit
    # all variants and let the verifier grade per-element.
    url_tag: str = ""
    url_attr: str = ""
    # True when the URL value lands in a DOM navigation sink
    # (`location.assign`/`location=`/`window.open`) — top-level `data:`
    # navigation is engine-blocked, so `data:` variants must not emit.
    dom_url_sink: bool = False
    # ReferenceError-fix names — identifiers referenced but never declared in
    # the enclosing <script>. An injected `function <name>(){}` hoists to the
    # top at parse time, so the earlier reference resolves and execution
    # reaches the payload (Brute Logic object-hoisting cases).
    hoist_names: tuple[str, ...] = ()
    # Strict-format gate detected by --fmtgate: "email" requires every
    # candidate to keep an RFC-valid `"..."@x.y` shape, "url" requires a
    # `scheme://ref` shape — non-conforming values are dropped by the
    # input validator before they ever reach the sink.
    fmt_gate: str = ""
    # Enclosing HTML tag metadata for `attr` / `html` contexts:
    # - `attr_tag`: lowercase tag name enclosing the attribute reflection
    # - `hidden_input`: "locked" if `type=hidden` precedes the reflection on
    #   `<input>`, "overridable" if `type=hidden` follows it, else ""
    # - `meta_refresh`: True if inside `<meta http-equiv="refresh" content="...">`
    # - `in_head`: True if reflection sits inside `<head>...</head>`
    attr_tag: str = ""
    hidden_input: str = ""
    meta_refresh: bool = False
    in_head: bool = False
    # Optional strict-length cap and CSP / framework metadata observed on page
    max_len: int | None = None
    csp: str = ""
    csp_nonce: str = ""
    csp_rel_script: bool = False
    frameworks: tuple[str, ...] = ()

    # Derived state populated during initialization
    rsplit: list[str] = field(default_factory=list)
    hfuncs: list[str] = field(default_factory=list)
    jfuncs: list[str] = field(default_factory=list)
    tags_ok: bool = False
    slash_ok: bool = False
    space_ok: bool = False
    # Attribute separators proven deliverable: "/" when the slash char
    # survived, plus TAB/FF/LF when their keyword probes passed — emitted
    # as alternates only where the space-separated form is unavailable.
    seps: list[str] = field(default_factory=list)
    q_ok: bool = False
    script_ok: bool = False
    out: list[dict[str, Any]] = field(default_factory=list)
