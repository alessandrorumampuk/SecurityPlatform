# Autonomous IDOR Hunter — Proses Step-by-Step

Dokumentasi proses pipeline autonomous offensive security untuk deteksi IDOR
(Insecure Direct Object Reference) dengan LLM-augmented hunting.

> [!info] Prinsip desain
> LLM dipakai di titik yang butuh **judgment** (perencanaan navigasi,
> klasifikasi semantik, triage konten ambigu) — tapi LLM **tidak pernah boleh
> menyatakan bug**. Verdict selalu berasal dari differential traffic evidence:
> dua response aktual yang dibandingkan. Tanpa bukti replayable, finding tidak
> ada.

---

## 1. Model Dua Akun

Fondasi seluruh pipeline. Kedua akun **milik tester sendiri** — bukan user
asli — sehingga teknik ini legal di program bug bounty.

| Session | Peran | Tidak boleh |
|---|---|---|
| **A ("victim")** — wiener | Membuat objek uji, baseline data, read-back verifikasi, cleanup | Menyatakan bug — hanya saksi |
| **B ("attacker")** — carlos | Semua mutasi: swap ID, enumerasi, bypass, PUT probe | Dipercaya untuk verdict |

```mermaid
flowchart LR
    subgraph VA["Akun A — victim"]
        A1["create objek tumbal"] --> A2["read-back verify"] --> A3["delete / cleanup"]
    end
    subgraph VB["Akun B — attacker"]
        B1["crawl → catalog"] --> B2["mutate semua ID"] --> B3["kirim bukti ke gate"]
    end
    A2 -.->|"canary ada = CONFIRMED"| B3
```

Tiga aturan hygiene:

1. **Session tidak pernah tercampur** — cookies/token A dan B di session
   `requests` / Playwright context terpisah. Satu kebocoran header = semua
   evidence invalid.
2. **Objek pihak ketiga gelap** — hanya objek A↔B yang bisa diverifikasi.
   Objek admin yang berhasil ditulis tapi tidak bisa dibaca = `UNVERIFIED`,
   bukan finding. Ini batas kejujuran black-box, bukan kelemahan.
3. **Multi-account policy** — sebagian program bug bounty melarang/menyediakan
   test account pair. Baca policy sebelum hunting.

---

## 2. Arsitektur Keseluruhan

```mermaid
flowchart TD
    subgraph Stage1["Stage 1 — CRAWL"]
        A1["Playwright browser"] --> A2["LLM Planner<br/>observe → decide → act"]
        A2 --> A3["Network capture<br/>page.on response"]
    end

    subgraph Stage2["Stage 2 — CATALOG"]
        B1["Normalisasi URL"] --> B2["Dedup by signature<br/>method + path-shape"]
    end

    subgraph Stage3["Stage 3 — EXTRACT"]
        C1["Regex numeric / UUID<br/>path segments"] --> C3["Object-ref inventory"]
        C2["LLM classifier semantic refs<br/>username, slug, email"] --> C3
    end

    subgraph Stage4["Stage 4 — MUTATE"]
        D0["TIER-0 normal swap<br/>plain ID substitution"] --> D5
        D1["TIER-1 bypass eskalasi<br/>case library — hanya jika tier-0 diblokir"] --> D5["Mutated requests"]
    end

    subgraph Stage5["Stage 5 — VERDICT"]
        E1{"Status code"} -->|403/401| E2["ACCESS_DENIED<br/>→ eskalasi tier-1"]
        E1 -->|404| E3["NOT_FOUND"]
        E1 -->|"200"| E4{"Konten vs baseline?"}
        E4 -->|data sendiri| E5["OWN_DATA"]
        E4 -->|identik semua id| E6["SAME_AS_OWN"]
        E4 -->|data asing| E7["FOREIGN_DATA 🚨"]
        E4 -->|ambigu| E8["LLM judge<br/>anchor ke 2 response aktual"]
        E8 -->|foreign| E7
    end

    subgraph Stage6["Stage 6 — GATE + REPORT"]
        F1["Verification gate:<br/>no proof → no finding"] --> F2["PoC curl replayable<br/>report JSON"]
    end

    Stage1 --> Stage2 --> Stage3 --> Stage4 --> Stage5 --> Stage6
```

---

## 3. Sequence Flow End-to-End

```mermaid
sequenceDiagram
    participant A as Session A victim
    participant B as Session B attacker
    participant LLM as LLM qwen3
    participant TGT as Target App
    participant GATE as Verification Gate

    Note over B: login + crawl Playwright, LLM planner pilih elemen
    B->>TGT: click → fetch() API calls
    TGT-->>B: responses di-capture → catalog

    Note over B: extract object refs — regex + LLM classifier

    rect rgb(60, 30, 30)
    Note over B,TGT: TIER-0 — normal swap, tanpa bypass
    B->>TGT: GET /api/transcripts/2 (id milik A)
    TGT-->>B: 200 {"owner":"wiener",...}
    Note over B: owner ≠ attacker → FOREIGN_DATA deterministic
    end

    rect rgb(30, 30, 60)
    Note over B,TGT: TIER-1 — eskalasi HANYA jika tier-0 → 403
    B->>TGT: GET /api/v2/documents/302 → 403
    B->>TGT: GET /api/v1/documents/302 → 200 bocor (case #8)
    end

    rect rgb(30, 60, 30)
    Note over A,B: WRITE-IDOR — sacrificial object lifecycle
    A->>TGT: POST /api/notes → objek tumbal id 1000
    B->>TGT: PUT /api/notes/1000 {"body":"idorprobe_x7f2@lab.local"}
    TGT-->>B: 200 {"status":"updated"} ← generik, BUKAN bukti
    B->>TGT: GET /api/notes/1000 → 403 (L1 gagal)
    A->>TGT: GET /api/notes/1000 → 200, canary ADA (L2 definitif)
    A->>TGT: DELETE /api/notes/1000 (cleanup)
    end

    B->>GATE: semua klaim + evidence
    GATE->>GATE: foreign proof spesifik? PoC replayable?
    Note over GATE: tidak lolos → dibuang, tidak dilaporkan
```

---

## 4. Step-by-Step Detail per Stage

### Stage 1 — Crawl dengan LLM Planner

Tujuan: menjelajahi aplikasi seperti user nyata dan memicu semua API call
yang mengembalikan data milik user.

```mermaid
stateDiagram-v2
    [*] --> Login : form fill deterministik tanpa LLM call
    Login --> Observe
    Observe --> Filter : buang elemen logout dan yang sudah dicoba
    Filter --> AskLLM : kirim daftar elemen bernomor
    AskLLM --> Decide : LLM jawab index / DONE
    Decide --> Click : index valid
    Decide --> [*] : DONE atau semua sudah dicoba
    Click --> Capture : simpan xhr/fetch + /api/ responses
    Capture --> Observe
```

**Jejak aktual dari run test** — noise buttons tidak pernah dipilih:

```
step 1: LLM picks <button> 'Who am I'
step 3: LLM picks <button> 'Load invoice 101'
step 5: LLM picks <button> 'Load transcript 1'
step 8: LLM picks <a> 'Settings'          ← eksplorasi multi-halaman
step 10: LLM picks <a> 'Dashboard'        ← kembali
step 11: LLM picks <button> 'Track order 201'
```

Toggle dark mode / Print / Help → tidak pernah dipilih. Inilah nilai LLM
planner dibanding brute-force click-all.

---

### Stage 2 — Catalog: Normalisasi & Dedup

Setiap request dinormalisasi menjadi **signature**; object ID diganti
placeholder sehingga endpoint yang sama kolaps jadi satu:

| URL mentah | Signature |
|---|---|
| `GET /api/transcripts/1` | `GET /api/transcripts/{N}` |
| `GET /api/transcripts/2` | `GET /api/transcripts/{N}` ← duplikat, dibuang |
| `GET /api/invoices/101` | `GET /api/invoices/{N}` |
| `GET /api/users/wiener` | `GET /api/users/wiener` (non-numeric — butuh LLM classifier) |

Tanpa dedup, enumerasi mengulang test yang sama puluhan kali.

---

### Stage 3 — Object-Reference Extraction (dua jalur)

```mermaid
flowchart LR
    subgraph Det["Deterministik (gratis, instan)"]
        R1["regex numeric/UUID<br/>/api/transcripts/<b>1</b>"] --> O1["ref = '1'<br/>posisi segmen 2"]
    end
    subgraph LLMPath["LLM classifier (semantik)"]
        L1["/api/users/<b>wiener</b>"] --> O2["ref = 'wiener'<br/>username = object ref!"]
    end
    Det --> INV[Object-ref inventory]
    LLMPath --> INV
```

Temuan kunci: `/api/users/wiener` — **username adalah object reference** yang
tidak akan pernah ditangkap regex numeric/UUID.

---

### Stage 4 — Mutation Engine (dua tier)

**Tier-0 — normal IDOR, selalu jalan duluan.** Hanya value ID yang berubah,
tanpa encoding/wrapping/header apa pun. Mayoritas finding IDOR di dunia nyata
ada di tier ini.

| Mutasi tier-0 | Contoh |
|---|---|
| Plain substitution | `/api/x/101` → `/api/x/102` |
| Sequential sweep | `id ±1`, range kecil |
| Semantic swap | `/api/users/wiener` → `/admin`, `/root`, `/user` |
| Method probe | `PUT` pada endpoint yang sudah confirmed read-IDOR |

**Tier-1 — bypass eskalasi, HANYA jika tier-0 diblokir 401/403.** Teknik
dipilih dari case library (`SecurityPlatform/Skills/broken_access_control/
idor/case/skill.md`) sesuai bentuk endpoint:

| Bentuk endpoint | Case yang dicoba |
|---|---|
| Numeric path ID | #1, #8 version downgrade, #11–13 encoding, #14 case |
| Query param | #2 injection, #3 HPP |
| JSON body | #4 array wrap, #5 object wrap, #6 pollution, #9 `*`, #10 `null` |
| Method filtering | #15 `X-HTTP-Method-Override` |
| Param location | #16 query→body, #17 body→header |
| GraphQL | #18 node query |

**Hasil tier-1 terverifikasi di lab:**

```
case #8  v2/documents 403 → v1/documents/301 200 bocor
case #2  /api/messages?user_id=wiener → data asing
case #9  {"user_id":"*"}      → semua user
case #10 {"user_id":null}     → semua user
case #4  {"user_id":["wiener"]} → profil wiener
```

> [!warning] Case #19–22 bukan payload
> Password change, financial record, robot control, participant rename adalah
> *pola endpoint yang rawan IDOR* — dipakai saat mapping API surface, bukan
> sebagai blanket payload.

---

### Stage 5 — Verdict Taxonomy (inti pipeline)

Implementasi di `idor_classify.py`. Pertanyaan yang benar bukan "id 1001 vs
1002 beda?" — dua ID asing bisa sama-sama 403. Yang bermakna:
**`response(foreign_id)` vs `response(milik sendiri)`**.

| Response | Verdict | Siapa yang memutuskan |
|---|---|---|
| 401/403 | `ACCESS_DENIED` | deterministik (status code) |
| 404 | `NOT_FOUND` | deterministik |
| 5xx | `ERROR` | deterministik |
| 200, mengandung identitas attacker | `OWN_DATA` | deterministik |
| 200, identik untuk semua ID | `SAME_AS_OWN` — endpoint abaikan ID | deterministik |
| 200, field owner ≠ attacker | `FOREIGN_DATA` 🚨 | deterministik |
| 200, tidak ada field owner, konten ambigu | → LLM judge | LLM, dengan anchor ketat |

**LLM hanya dipanggil untuk 200-vs-200 ambigu**, dan prompt-nya memberi
**dua response aktual** untuk dibandingkan:

```
Response A — baseline milik carlos:
{"id":203,"items":["usb cable"],"shipping":{"name":"Carlos M",...}}

Response B — object lain:
{"id":202,"items":["mechanical keyboard"],"shipping":{"name":"Peter Wiener",...}}

Same owner, or does B belong to a different person?
```

LLM jadi judge konten, bukan penebak arsitektur. Akurat — bahkan benar
mengidentifikasi `owner: "admin"` sebagai objek istimewa.

**Auto-baseline**: script mencari sendiri ID baseline — ID pertama yang 200
dan mengandung identitas attacker.

**Contoh output aktual:**

```
 id   status  verdict
  1    200    FOREIGN_DATA (llm: owner is wiener)
  2    200    FOREIGN_DATA (llm: owner is wiener)
  3    200    OWN_DATA (baseline)
  5    200    FOREIGN_DATA (llm: owner is admin)   ← objek admin
  7    404    NOT_FOUND

# endpoint protected:
301    403    ACCESS_DENIED
303    200    OWN_DATA (baseline)
```

---

### Stage 5b — Write-IDOR: Canary + Verification Ladder

Implementasi di `idor_write_verify.py`. Masalah klasik:

```
PUT /api/profiles/1001 {"email":"x"} → {"status":"updated"}
PUT /api/profiles/1002 {"email":"x"} → {"status":"updated"}
                 ↑ identik — membuktikan NOL
```

**Response PUT tidak pernah jadi bukti.** Bukti = state berubah, dibaca ulang.
Protokolnya:

```mermaid
flowchart TD
    C1["A mint objek tumbal<br/>POST /api/notes → id fresh"] --> C2["B PUT canary unik<br/>idorprobe_&lt;rand&gt;@lab.local"]
    C2 --> L1{"L1: B GET objek → canary ada?"}
    L1 -->|ya| CF["🚨 CONFIRMED"]
    L1 -->|"tidak / 403"| L2{"L2: A GET objeknya sendiri → canary?"}
    L2 -->|ya| CF2["🚨 CONFIRMED definitif"]
    L2 -->|tidak| L3["? UNVERIFIED<br/>TIDAK dilaporkan"]
    CF --> CL["A DELETE objek tumbal<br/>cleanup trivial"]
    CF2 --> CL
```

**Kenapa canary**: nilai unik `idorprobe_<rand>@lab.local` membuat deteksi
cukup substring-search deterministik — tidak perlu LLM untuk verdict, tidak
ambigu.

**Kenapa sacrificial objects**: victim membuat objek disposable SEBELUM
attacker memutasi apa pun. Tidak ada data penting yang rusak, restore jadi
trivial (delete saja), victim tahu persis isi objek dari awal sehingga
perubahan apa pun = bukti.

**Hasil aktual di lab** — termasuk kasus jujur yang penting:

| ID | Pemilik | Hasil | Catatan |
|---|---|---|---|
| 1001 | wiener | 🚨 CONFIRMED L2 | GET attacker 403, tapi victim baca datanya sendiri → canary ada |
| 1002 | carlos | 🚨 CONFIRMED L1 | attacker re-read langsung |
| 1003 | admin | ? UNVERIFIED | **sebenarnya vulnerable**, tapi tidak ada session yang bisa baca → benar untuk tidak dilaporkan |

---

### Stage 6 — Verification Gate + Report

Semua klaim — dari tier manapun, dari LLM manapun — harus lolos gate:

```
✓ Dua response aktual dibandingkan (bukan asumsi)
✓ Evidence foreign-data spesifik: field/string milik A ada di response B
✓ PoC curl replayable
✗ Response 200 generik saja → UNVERIFIED, dibuang
✗ Klaim agent/LLM tanpa bukti traffic → dibuang
```

Ini bukan teori: saat testing embedded agent (qwen3 loop otonom), agent
overclaim 6 dari 9 "finding" — termasuk terhadap **datanya sendiri**. Gate
menolak semuanya. Tanpa gate, report penuh sampah; dengan gate, 3 finding
semuanya replayable.

> [!note] Severity sengaja tidak dipakai
> Eksperimen menunjukkan estimasi severity LLM nyaris acak (read-only dilabeli
> write-access dan sebaliknya). Output pipeline adalah **verdict klasifikasi**,
> bukan severity. Penilaian dampak adalah pekerjaan manusia saat menulis report.

---

## 5. False-Positive Patterns yang Ditemukan (pelajaran penting)

Setiap bug ini ditemukan saat testing dan sekarang punya guard:

| # | Failure mode | Gejala | Fix |
|---|---|---|---|
| 1 | qwen3 thinking via OpenAI-compat | output masuk field `reasoning`, `content` kosong — semua jawaban LLM hilang | native `/api/chat` dengan `think:false` |
| 2 | Format output LLM tak konsisten | classifier return path tanpa prefix method/leading slash → matching diam-diam gagal | normalisasi key; **jangan pernah percaya format LLM mentah** |
| 3 | Free-text identity matching | `\buser\b` cocok dengan `"role":"user"` → FP | field-scoped check saja; free-text hanya untuk identitas real non-generik |
| 4 | Echo-only response | `{"user":"root","messages":[]}` terlihat asing tapi kosong | residual non-empty wajib |
| 5 | Attacker-substring | `carlos@lab.local` mengandung `carlos` → salah bersih | exact match di field identity |
| 6 | LLM triage tanpa anchor baseline | LLM "mengharapkan" vuln: mengira `?user_id=wiener` harus return data wiener, padahal endpoint abaikan param | `is_own_body()` guard + prompt anchor ke 2 response aktual |
| 7 | Agent overclaim | qwen3 loop otonom: 6 dari 9 klaim adalah FP, termasuk datanya sendiri | verification gate — model boleh mencoba, tidak boleh menyatakan |
| 8 | Dedup per teknik | 12+ finding spam untuk endpoint yang sama | dedup key per endpoint+teknik |

Pelajaran meta: **hampir semua kegagalan ada di titik LLM, bukan di logika
deterministik** — dan semuanya hanya ketahuan lewat integration test ke lab.

---

## 6. Pembagian Kerja Deterministik vs LLM

| Komponen | Implementasi | Alasan |
|---|---|---|
| Login form | deterministik | Sekali jalan |
| Capture network | deterministik | Event-based, gratis |
| Normalisasi/dedup | deterministik | Murni string transform |
| Numeric/UUID extraction | deterministik | Regex cukup |
| ID enumeration + replay | deterministik | Brute force terukur |
| Status 403/404/200 | deterministik | Objektif |
| owner ≠ attacker check | deterministik | Field equality |
| Canary detection write-verify | deterministik | Substring search |
| Verdict final | **gate deterministik** | LLM tidak pernah punya otoritas verdict |
| **Pilihan elemen untuk diklik** | **LLM** | Pemahaman semantik UI |
| **Semantic object-ref** | **LLM** | Regex buta terhadap username/slug |
| **Judge konten 200-vs-200 ambigu** | **LLM** | Pemahaman konten/PII — dengan anchor 2 response aktual |

---

## 7. Menjalankan

```bash
# Terminal 1 — lab
cd Cybersecurity/SecurityPlatform/Skills/broken_access_control/idor
python3 lab_app.py                      # http://localhost:5050

# Pipeline penuh (crawl → catalog → extract → tier-0/1 → verdict → report)
python3 hunter_llm.py --target http://localhost:5050 \
    --user-a wiener:peter --user-b carlos:hunter2

# Primitive: verdict table untuk satu endpoint + range ID
python3 idor_classify.py --target http://localhost:5050 \
    --user carlos:hunter2 \
    --endpoint /api/transcripts/{id} --ids 1-8

# Write-IDOR: canary + ladder + sacrificial objects + cleanup
python3 idor_write_verify.py --target http://localhost:5050 \
    --user-a wiener:peter --user-b carlos:hunter2 \
    --endpoint /api/notes/{id} --field body \
    --create-endpoint /api/notes --create-count 2

# Ganti backend LLM (misal vLLM remote)
python3 hunter_llm.py ... --llm-url http://10.147.19.68:11437/v1 \
    --llm-model google/gemma-4-31b-it
```

| File | Peran |
|---|---|
| `lab_app.py` | Lab: vulnerable langsung + protected benar + bypassable-flawed + echo-only + write-IDOR traps |
| `hunter.py` | Pipeline deterministik + fungsi shared |
| `hunter_llm.py` | Pipeline penuh LLM-augmented (tier-0 → tier-1) |
| `idor_classify.py` | Primitive: verdict table per-ID |
| `idor_write_verify.py` | Write-IDOR: canary + ladder + sacrificial lifecycle |
| `llm_client.py` | Dual-backend client (Ollama native `think:false` / OpenAI-compat) |

Playbook agent: `.devin/skills/autonomous-idor/SKILL.md` — workflow yang sama
untuk dijalankan agent runtime, merujuk tools di atas.

---

## 8. Arsitektur Multi-Agent (XBOW pattern)

Terinspirasi dari arsitektur XBOW (#1 HackerOne leaderboard 2025). Lima file
baru membentuk versi fleet-based dari pipeline — pipeline monolitik
(`hunter_llm.py`) tetap ada sebagai referensi.

```mermaid
flowchart TD
    subgraph Macro["MACRO — coordinator.py"]
        C1["discovery crawl"] --> C2["decompose ke objectives sempit"]
        C2 --> C3["spawn solver per objective"]
        C3 --> C4["report terverifikasi saja"]
    end

    subgraph Meso["MESO — solver.py per objective"]
        S1["fresh context<br/>satu objective"] --> S2["LLM action loop<br/>max ~20 iterasi"]
        S2 --> S3["retired — tidak pernah reuse"]
    end

    subgraph Micro["MICRO — LLM-friendly tools"]
        T1["sweep_ids — enumerasi deterministik"]
        T2["fetch — raw request ter-safety-check"]
        T3["write_canary — injeksi canary unik"]
        T4["submit_evidence — serahkan ke validator"]
    end

    subgraph Val["VALIDATORS — validator.py, zero LLM"]
        V1["schema check evidence.py"] --> V2["independent replay ke target"]
        V2 --> V3{"verdict"}
        V3 -->|"CONFIRMED"| V4["masuk report"]
        V3 -->|"REJECTED + reason"| S2
        V3 -->|"UNVERIFIED"| V5["tidak pernah dilaporkan"]
    end

    subgraph Safe["SAFETY — safety.py, pre-execution"]
        X1["host scope enforcement"]
        X2["method policy: read-solver tidak bisa write"]
        X3["rate limit + bounded sequence"]
        X4["audit log JSONL"]
    end

    C3 --> Meso
    Meso --> Micro
    Micro --> Safe
    T4 --> Val
```

### Prinsip yang diterapkan

| Prinsip XBOW | Implementasi |
|---|---|
| "Creative AI discovers, deterministic logic decides" | solver tidak punya akses ke verdict — `submit_evidence` selalu ke validator non-AI |
| Evidence dalam format spesifik | `evidence.py` strict schema — klaim malformed ditolak sebelum menyentuh network |
| Validator me-replay independen | `validator.py` re-request own+foreign object / re-read canary — tidak percaya transcript solver |
| False positive → feedback loop | alasan REJECTED dikembalikan ke solver: "adapt or give up" |
| Short-lived solvers, fresh context | satu objective = satu Solver, max 20 iterasi, retired selamanya |
| Safety checker pre-execution | `safety.py` mem-vet SETIAP request — scope di level kode, bukan prompt |
| Least privilege | read solver jalan dengan `allow_write=False` — secara fisik tidak bisa write |
| LLM-friendly tools (micro) | `sweep_ids` mengembalikan tabel kompak — LLM tidak perlu drive HTTP mentah untuk enumerasi |

### Hasil run aktual (64 detik, 6 solver)

```
read_idor  /api/transcripts/{id}   → CONFIRMED  (10 iter)
read_idor  /api/invoices/{id}      → CONFIRMED  (2 iter)
read_idor  /api/orders/{id}        → CONFIRMED  (4 iter — 'Peter Wiener', tanpa owner field!)
read_idor  /api/v2/documents/{id}  → exhausted  (protected — benar tanpa finding)
read_idor  /api/notes/{id}         → exhausted  (GET protected — benar tanpa finding)
write_idor /api/notes/{id}         → CONFIRMED L2 victim read-back  (2 iter)
```

Skenario tersulit terbukti: di endpoint yang SAMA (`/api/notes/{id}`), read
protected tapi write vulnerable — read solver gagal dengan jujur, write solver
mengonfirmasi lewat victim read-back. Write objective-nya sendiri muncul murni
dari discovery: crawler menangkap `POST /api/notes` → coordinator membuat
victim mint objek tumbal → spawn write solver.

---

## 9. Limitasi & Next Step

- [ ] POST/PUT body-param mutation lebih dalam (HPP #3, JSON pollution #6)
- [ ] CSRF token/nonce auto-refresh (wajib untuk target real)
- [ ] GraphQL `node(id:)` variant
- [ ] UUID non-predictable — butuh sumber ID dari response leakage
- [ ] Scope guard + rate limiting untuk target bug bounty real
- [ ] Test ke OWASP Juice Shop (lab yang lebih realistis)

> [!warning] Batasan penggunaan
> Tool ini untuk target yang **in-scope dan diizinkan** saja: lab sendiri,
> program bug bounty dengan scope jelas, atau sistem milik sendiri. Replay
> otomatis dengan mutasi bisa melanggar rules of engagement program.
