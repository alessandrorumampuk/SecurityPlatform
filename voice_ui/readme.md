# AI Voice Chat

AI chatbot berbahasa Indonesia yang dibangun dengan Next.js (App Router) dan model
DeepSeek V4.1 Flash. Terintegrasi dengan SecurityPlatform — menyediakan bot persona
security analyst yang memahami skills offensive security di repository ini. Dilengkapi dengan voice input/output, web search, split screen bilingual,
dan integrasi Piper TTS neural. Desain minimalis dua warna: putih dan hitam.

---

## Fitur

### AI & LLM

- **DeepSeek V4.1 Flash streaming** (reasoning model — reasoning_tokens ikut terkonsumsi) - respons di-stream token-by-token termasuk reasoning (proses berpikir) yang bisa dilihat/di sembunyikan
- **Web search** - pencarian informasi terbaru via Google News RSS + Wikipedia API (tanpa API key)
- **last30days filter** - untuk query time-sensitive (berita, "terbaru", "latest", "hari ini", dll), Google News otomatis difilter ke 30 hari terakhir via operator `when:30d` + safety-net filter `pubDate`. Crawling data jauh lebih akurat karena hasil stale otomatis dibuang sebelum dikirim ke LLM
- **Sumber otomatis** - daftar sumber ditampilkan otomatis di bawah jawaban ("Sumber Informasi:")
- **Draf pidato bilingual** - generate pidato dalam Bahasa Indonesia, lalu auto-translate ke Bahasa Inggris di panel split terpisah (2x LLM call terpisah dengan system prompt berbeda)
- **Durasi pidato** - default 5 menit, dengan tombol selector (5/10/15 menit + custom text input)

### Voice Input (STT)

- **Speech-to-Text** - transkripsi suara ke teks menggunakan Web Speech API browser
- **Bahasa Indonesia** - STT di-set ke `id-ID` untuk pengenalan bahasa Indonesia
- **Auto-submit** - pesan otomatis terkirim 1.5 detik setelah pengguna berhenti berbicara
- **Shortcut keyboard** - tekan tombol **Option (⌥)** untuk toggle voice on/off

### Voice Output (TTS)

- **Piper TTS neural** - suara neural berkualitas tinggi dari B200 NVIDIA server
- **Bilingual** - voice Indonesian (`id_ID-news_tts-medium`) + English (`en_US-amy-medium`)
- **Speed 0.92x** - kecepatan bicara yang natural
- **Streaming chunks** - audio dipecah per kalimat, chunk pertama diputar ~1 detik
- **Auto-play** - TTS otomatis diputar saat AI selesai menjawab
- **Fallback** - browser speechSynthesis (English only) jika Piper tidak tersedia

### Split Screen

- **Panel ganda** - buka panel kedua di kanan untuk chat paralel independen
- **Auto-open untuk pidato** - panel split otomatis terbuka saat generate draf pidato
- **Independent state** - tiap panel punya riwayat percakapan tersendiri (localStorage terpisah)
- **Translation mode** - panel split menampilkan terjemahan English, bukan welcome screen

### UI/UX

- **Conversation history** - riwayat percakapan tersimpan di browser (localStorage)
- **Sidebar** - daftar percakapan dengan tombol hapus, "Tambah Percakapan Baru"
- **Animated search status** - indikator pulsing saat AI sedang mencari ("Mencari di dokumen...")
- **Reasoning panel** - proses berpikir AI bisa di-toggle (lihat/sembunyikan)
- **Overflow-safe markdown** - URL panjang dan streaming parsial terbungkus rapi
- **Font scaling** - root font-size 20px (125%) untuk keterbacaan optimal

---

## Arsitektur

```
ai_voice/
├── src/
│   ├── app/
│   │   ├── api/
│   │   │   ├── chat/route.ts        GLM streaming + web search tool loop
│   │   │   ├── tts/route.ts         Piper TTS streaming (chunk per kalimat)
│   │   │   └── translate/route.ts   LLM translate ID→EN (pidato English version)
│   │   ├── globals.css              Styles + animations (pulse, blink, dots)
│   │   ├── layout.tsx               Root layout (ChatProvider)
│   │   └── page.tsx                 Entry → ChatLayout
│   ├── components/
│   │   ├── ChatLayout.tsx           Split screen state + toggle button
│   │   ├── ChatArea.tsx             Chat panel + TTS button + auto-play
│   │   ├── ChatMessage.tsx          Message render + pidato duration selector
│   │   ├── ChatInput.tsx            Input + voice button + Option shortcut
│   │   ├── Sidebar.tsx              Conversation list + new conversation
│   │   └── Markdown.tsx             Markdown renderer (overflow-safe)
│   ├── context/
│   │   └── ChatContext.tsx          Conversation + streaming + pidato translate
│   ├── hooks/
│   │   ├── useSpeechRecognition.ts  STT wrapper (Web Speech API, id-ID)
│   │   └── useTTS.ts                TTS streaming + queue + 3-tier fallback
│   ├── lib/
│   │   ├── bots.ts                  Bot config + system prompts
│   │   ├── glm.ts                   GLM 5.2 OpenAI-compatible client
│   │   ├── webSearch.ts             Google News RSS + Wikipedia API + last30days filter
│   │   ├── storage.ts               localStorage persistence
│   │   └── utils.ts                 Utilities (cn, uid)
│   └── types/
│       └── index.ts                 Shared TypeScript types
├── RAG_sources/                     (Optional) Markdown documents for RAG
├── .env.local                      Environment variables (GLM + Ollama)
└── .env.example                     Template
```

### Alur Pidato Bilingual

```
User: "Buatkan draf pidato..."
         │
         ▼
   ┌─ Panel Kiri ──────────────────────┐
   │ LLM Call #1 (/api/chat)           │
   │ System prompt: Bahasa Indonesia   │
   │ Output: Pidato dalam Indonesia    │
   │ + TTS: Piper voice id_ID          │
   └───────────┬───────────────────────┘
               │ window.__pidatoTranslation
               │ dispatchEvent("open-split")
               ▼
   ┌─ Panel Kanan (auto-open) ─────────┐
   │ LLM Call #2 (/api/translate)       │
   │ System prompt: English translator  │
   │ Output: Pidato dalam English       │
   │ + TTS: Piper voice en_US           │
   └────────────────────────────────────┘
```

---

## Setup

### 1. Install dependencies

```bash
npm install
```

### 2. Konfigurasi environment

Copy `.env.example` ke `.env.local` dan isi nilai:

```bash
cp .env.example .env.local
```

| Variable | Deskripsi | Default |
|---|---|---|
| `GLM_BASE_URL` | OpenAI-compatible endpoint | `https://glm.pkc.pub/v1` |
| `GLM_API_KEY` | API key virtual (`sk-...`) | **Required** |
| `GLM_MODEL` | Nama model | `GLM-5.2-FP8` |

### 3. (Opsional) Piper TTS Server di B200

Piper TTS berjalan di mesin B200 NVIDIA (10.147.19.68:5008). Jika tidak tersedia,
sistem otomatis fallback ke browser speechSynthesis (English only).

Voice models di B200 (`~/piper_voices/`):
- `id_ID-news_tts-medium.onnx` (Indonesia, 60MB)
- `en_US-amy-medium.onnx` (English, 63MB)

### 4. Jalankan

```bash
npm run dev
```

Buka http://localhost:3000

---

## Keyboard Shortcuts

| Aksi | Shortcut |
|---|---|
| Toggle voice input | **Option (⌥)** |
| Kirim pesan | **Enter** |
| Baris baru di input | **Shift+Enter** |

---

## Catatan

- **Voice (STT)** memerlukan browser Chromium (Chrome/Edge) dengan Web Speech API
- **TTS** memerlukan Piper TTS server (B200) untuk kualitas terbaik, atau browser speechSynthesis sebagai fallback (English only)
- **Web search** menggunakan Google News RSS + Wikipedia API, tanpa API key
- **last30days** otomatis aktif untuk query time-sensitive (keyword: "terbaru", "latest", "hari ini", dll) — filter Google News `when:30d` + safety-net `pubDate` filter
- **Pidato** selalu generate dalam Bahasa Indonesia di panel utama, lalu di-translate terpisah ke English di panel split
- Endpoint GLM (`https://glm.pkc.pub`) dapat dikonfigurasi; lihat `docs/glm5.2_guide.md` untuk LiteLLM gateway
