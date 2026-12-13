# IDOR Testing Workflow

## Why this document exists

This skill guides an AI agent through testing a target for IDOR
(Insecure Direct Object Reference / BOLA) vulnerabilities. The workflow:

- **`case/skill.md`** — the technique library: 22 concrete IDOR cases
  (direct substitution, HPP, array/JSON wrapping, encoding bypasses,
  parameter location shifting, version downgrade, GraphQL, ...). Consult
  it to SELECT mutations; do not limit testing to plain ID incrementing.
- **Reference implementation** — the working pipeline + local lab lives in
  this directory (see `process.md`):
  `lab_app.py` (vulnerable lab :5050), `hunter.py` (deterministic),
  `hunter_llm.py` (LLM-augmented), `idor_classify.py` (read-IDOR verdict
  primitive), `idor_write_verify.py` (write-IDOR canary ladder).

**All output is persisted to `Skills/log/`** — never rely on terminal
text alone. Copy or write the report JSON into `Skills/log/` as the
Single Source of Truth.

## Directory layout

```
Skills/broken_access_control/idor/
├── skill.md               ← this file
├── case/
│   └── skill.md           ← 22 technique cases (the mutation library)
├── lab_app.py             ← local vulnerable lab (port 5050)
├── hunter.py              ← deterministic pipeline + shared helpers
├── hunter_llm.py          ← LLM-augmented pipeline (tier-0 → tier-1)
├── idor_classify.py       ← read-IDOR verdict-table primitive
├── idor_write_verify.py   ← write-IDOR canary + verification ladder
├── llm_client.py          ← Ollama/vLLM dual-backend client
├── safety.py              ← pre-execution safety checker (XBOW layer)
├── evidence.py            ← strict evidence contract for solver claims
├── validator.py           ← independent non-AI replay validators
├── solver.py              ← short-lived fresh-context attack solver
├── coordinator.py         ← orchestrator: discovery → solvers → validators
└── process.md             ← full process documentation + diagrams
```

## Step-by-step workflow

### Step 0: Classify the user's input

- Local lab → start `lab_app.py` and target `http://localhost:5050`
- Real target → confirm authorization scope **before any replay or
  mutation**. Ask for a second test account if only one exists —
  IDOR testing is always two-account (victim A + attacker B).

### Step 1: Build the API surface (crawl)

Explore the app as BOTH users like a real user would. Use Playwright
(`hunter_llm.py` uses an LLM planner; `hunter.py` clicks exhaustively)
or drive it manually. Capture every XHR/fetch request + response.

Normalize into catalog signatures: `METHOD /path/{N}` where numeric
segments → `{N}`, UUIDs → `{UUID}`. Dedup.

### Step 2: Identify object references

Two passes:

- **Deterministic**: numeric/UUID path segments, `*_id` query/body
  fields, GraphQL `id:`/`node(id:)` args.
- **Semantic**: usernames, slugs, emails, composite keys
  (`/api/users/wiener` IS an object reference), IDs leaked inside
  response bodies of OTHER endpoints — mine them for the mutation pool.

### Step 3: Normal IDOR first — then escalate to `case/skill.md`

**Tier 0 — normal IDOR, no bypass (always run first).**
Plain substitution on the observed reference, exactly as case #1:

```
GET /api/transcripts/101  (own)      → as attacker: GET /api/transcripts/102
POST {"user_id": 101}                 → as attacker: {"user_id": 102}
```

No encoding, no wrapping, no extra parameters, no headers. Sequential
sweep (±1, small range, observed offsets) is STILL normal IDOR — the
mutation only changes the ID value, nothing else. Most real-world IDOR
findings are this case; a clean 403 here is what justifies escalation.

**Tier 1 — bypass techniques (only if Tier 0 is blocked).**
Read `case/skill.md` and pick the cases that fit the endpoint's shape:

| Endpoint shape | Cases to try first |
|---|---|
| Numeric path ID | #1 direct substitution, #8 version downgrade, #11–13 encoding |
| Query param ID | #2 parameter injection, #3 HPP |
| JSON body ID | #4 array wrap, #5 object wrap, #6 JSON pollution, #9 wildcard, #10 null |
| Extension-aware framework | #7 file extension |
| Strict method filtering | #15 method override |
| Param in one location only | #16–17 location shifting |
| GraphQL | #18 query manipulation |

Non-object-specific cases (#19–22) are prompt ideas for discovering
IDOR-prone endpoint types (password change, financial records, device
control, participant actions) — use them when mapping the app's API
surface, not as blanket payloads.

Rule of order: **never skip Tier 0.** If normal substitution already
returns foreign data, report it — bypass techniques are for endpoints
where the plain swap returned 401/403, and they must still be followed
by the same differential verification in Step 5.

### Step 4: Mutate + differential replay

Send every mutation with **attacker B's session** against object IDs
belonging to **victim A** (and vice versa for coverage). Deterministic
rules first:

- `401/403` → PROTECTED
- `404` → skip
- `200` + owner/identity field ≠ attacker → FINDING (verified)
- `200` + no identity field → read the CONTENT for foreign PII
  (names, emails, addresses, payment data) → FINDING (content triage)

### Step 5: Verification gate — non-negotiable

Every candidate finding MUST be independently re-requested and the
foreign-ownership evidence re-confirmed before it enters the report.
An unverified claim is a rejected claim — this is what keeps small-model
or high-throughput runs honest.

**Read compare rule:** always diff `response(foreign_id)` against
`response(my_own_id)` — never two foreign IDs against each other
(both-denied and both-200-different-owners are both possible).

**WRITE-IDOR "identical 200" trap:** a generic `{"status":"updated"}`
proves nothing — writes on own id and foreign id can return identical
bodies. Confirm ONLY via state read-back:

1. Inject a canary (`idorprobe_<rand>@domain`) — deterministic detection.
2. L1: attacker re-reads the foreign object.
3. L2: victim re-reads THEIR OWN object — definitive even when
   attacker-read is 403.
4. L3: canary surfaces via list/search endpoints.
5. None → UNVERIFIED, not reportable.
6. Always restore the victim's original value afterwards.

### Step 6: Report

Per finding: endpoint, technique case number (from `case/skill.md`),
verdict (read-IDOR / write-IDOR + which ladder level confirmed it),
evidence (who owns the data vs who fetched it), replayable PoC curl.
No LLM severity estimates — the verdict classification IS the output;
impact assessment is the human report-writer's job.
Save JSON to `Skills/log/` + keep a transcript.

## Tools

All in this directory:

| Tool | Role |
|---|---|
| `lab_app.py` | local vulnerable target (port 5050: wiener/peter, carlos/hunter2, admin/sup3rs3cret) |
| `hunter.py` | deterministic pipeline: crawl → catalog → enumerate → diff |
| `hunter_llm.py` | LLM-augmented: planner / semantic classifier / content triage, tier-0 → tier-1 escalation |
| `idor_classify.py` | per-ID verdict table: FOREIGN_DATA / OWN_DATA / ACCESS_DENIED / NOT_FOUND / ERROR / SAME_AS_OWN |
| `idor_write_verify.py` | write-IDOR: canary injection + L1/L2/L3 ladder + sacrificial objects + cleanup |
| `llm_client.py` | Ollama native (`think:false`) + OpenAI-compatible dual backend |
| `coordinator.py` | **XBOW-style autonomous run**: discovery → narrow objectives → fresh solver per objective → non-AI validators → report |
| `safety.py` | pre-execution vetting of every action: host scope, method policy, rate limit, bounded sequence, audit log |
| `evidence.py` | strict claim schema — solvers can't "say vuln", they must submit testable evidence |
| `validator.py` | zero-LLM independent replay: read-replay diff + write canary ladder |
| `solver.py` | one narrow objective, fresh context, max ~20 iterations, then retired |

## Quality bar

- Report only replayable, evidence-backed findings.
- Prove the negative controls too (protected endpoints 403 correctly).
- If responses lack an owner field, escalate scrutiny — that's where
  content-based triage earns its keep.
