import { NextRequest } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const PIPER_TTS_URL = "http://10.40.14.68:5008/tts";
const PIPER_HEALTH_URL = "http://10.40.14.68:5008/health";
const PIPER_TIMEOUT_MS = 15000;

let piperHealthCache: { ok: boolean; checkedAt: number } | null = null;
const PIPER_HEALTH_CACHE_MS = 30000;

interface TTSRequestBody {
  text: string;
  lang?: string;
}

async function checkPiperHealth(): Promise<boolean> {
  if (piperHealthCache && Date.now() - piperHealthCache.checkedAt < PIPER_HEALTH_CACHE_MS) {
    return piperHealthCache.ok;
  }
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 2000);
    const res = await fetch(PIPER_HEALTH_URL, { signal: controller.signal });
    clearTimeout(timeout);
    piperHealthCache = { ok: res.ok, checkedAt: Date.now() };
    return res.ok;
  } catch {
    piperHealthCache = { ok: false, checkedAt: Date.now() };
    return false;
  }
}

async function synthesizeWithPiper(text: string, lang?: string): Promise<{ audio: string; format: string }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), PIPER_TIMEOUT_MS);
  try {
    const pipLang = lang ? piperLang(lang) : undefined;
    const res = await fetch(PIPER_TTS_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text, speed: 0.92, lang: pipLang }),
      signal: controller.signal,
    });
    clearTimeout(timeout);
    if (!res.ok) throw new Error(`Piper error ${res.status}`);
    const data = (await res.json()) as { audio: string; format?: string };
    return { audio: data.audio, format: data.format ?? "wav" };
  } catch {
    clearTimeout(timeout);
    throw new Error("Piper TTS unavailable");
  }
}

/**
 * Splits text into sentence-sized chunks for streaming TTS. Each chunk is
 * short enough (~200-300 chars) that Piper synthesizes it in ~1s, so the
 * first audio chunk starts playing almost immediately.
 */
function splitIntoChunks(text: string, maxLen = 250): string[] {
  const sentences: string[] = [];
  let current = "";
  const parts = text.split(/(?<=[.!?])\s+|\n+/);
  for (const part of parts) {
    if ((current + " " + part).trim().length > maxLen && current) {
      sentences.push(current.trim());
      current = part;
    } else {
      current = current ? current + " " + part : part;
    }
  }
  if (current.trim()) sentences.push(current.trim());
  return sentences;
}

function encodeEvent(obj: unknown): Uint8Array {
  return new TextEncoder().encode(`${JSON.stringify(obj)}\n`);
}

/** Maps the client-side lang code ("id-ID" / "en-US") to Piper's lang code. */
function piperLang(lang: string): "id" | "en" {
  return lang.startsWith("en") ? "en" : "id";
}

export async function POST(req: NextRequest) {
  let body: TTSRequestBody;
  try {
    body = (await req.json()) as TTSRequestBody;
  } catch {
    return new Response(JSON.stringify({ error: "Invalid JSON body" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const text = body.text?.trim();
  if (!text) {
    return new Response(JSON.stringify({ error: "Text is required" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const lang = body.lang ?? "id-ID";
  const chunks = splitIntoChunks(text);
  const usePiper = await checkPiperHealth();

  // If Piper is down:
  // - Indonesian: no fallback, return error (Piper is the only TTS for ID)
  // - English: fall back to browser TTS
  if (!usePiper) {
    if (lang.startsWith("id")) {
      return new Response(
        JSON.stringify({ error: "Piper TTS server tidak tersedia", engine: "piper" }),
        { status: 503, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response(
      JSON.stringify({ audio: null, format: null, engine: "browser", lang }),
      { headers: { "Content-Type": "application/json" } }
    );
  }

  // Streaming mode: synthesize each chunk and send it immediately.
  // Uses a pipelined approach: the next chunk starts synthesizing while the
  // current one is being sent, reducing first-audio latency.
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      controller.enqueue(
        encodeEvent({ type: "start", total: chunks.length, engine: "piper", format: "wav" })
      );

      const pipLang = piperLang(lang);

      let pendingNext: Promise<{ audio: string; format: string; index: number } | null> | null = null;

      for (let i = 0; i < chunks.length; i++) {
        let result: { audio: string; format: string } | null = null;

        if (pendingNext) {
          // This chunk was pre-fetched in the previous iteration.
          result = await pendingNext;
          pendingNext = null;
        } else {
          // First chunk — no pre-fetched result, synthesize now.
          try {
            result = await synthesizeWithPiper(chunks[i], pipLang);
          } catch {
            controller.enqueue(
              encodeEvent({ type: "error", index: i, message: "Synthesis failed for chunk" })
            );
          }
        }

        if (result) {
          controller.enqueue(
            encodeEvent({
              type: "chunk",
              index: i,
              total: chunks.length,
              audio: result.audio,
              format: result.format,
            })
          );
        }

        // Pre-fetch the next chunk while the current one is being sent.
        if (i + 1 < chunks.length) {
          const nextIndex = i + 1;
          pendingNext = synthesizeWithPiper(chunks[nextIndex], pipLang)
            .then((r) => ({ ...r, index: nextIndex }))
            .catch(() => null);
        }
      }

      controller.enqueue(encodeEvent({ type: "done" }));
      controller.close();
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    },
  });
}
