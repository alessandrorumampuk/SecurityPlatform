import { NextRequest } from "next/server";
import { chatCompletion, type GlmMessage, type ToolCall } from "@/lib/glm";
import { ollamaChatCompletion, type OllamaMessage } from "@/lib/ollama";
import { webSearch, isTimeSensitiveQuery } from "@/lib/webSearch";
import { SECURITY_TOOL_DEFS, ScopeGuard, isSecurityTool, runSecurityTool } from "@/lib/securityTools";
import { getBot } from "@/lib/bots";
import { embedText, retrieveChunks } from "@/lib/rag";
import { getDocument } from "@/lib/documentStore";
import type { ApiMessage, Citation, DocumentContext } from "@/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_TOOL_ROUNDS = 3;

const WEB_SEARCH_TOOL = {
  type: "function",
  function: {
    name: "web_search",
    description:
      "Search the public web for current or factual information. Returns a list of results with title, url and snippet. Use this whenever the user asks about recent events, facts, documentation, or anything you are unsure about. " +
      "PENTING soal tanggal: JANGAN menyertakan tahun atau tanggal spesifik apa pun di dalam query (misalnya jangan tambahkan '2024' atau '2025') kecuali pengguna secara EKSPLISIT menyebutkan tahun/tanggal tersebut dalam pertanyaannya.",
    parameters: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description:
            "The search query. Do NOT include a specific year/date unless the user explicitly mentioned one.",
        },
        recency: {
          type: "string",
          enum: ["latest", "any"],
          description:
            "Your own judgment of the user's intent, based on the natural meaning and tone of their request — not a keyword lookup. " +
            "Set to 'latest' whenever the user seems to want the freshest, most up-to-date information available right now — " +
            "however they phrased it (e.g. 'terbaru', 'terkini', 'akhir-akhir ini', 'kabar hari ini', 'apa yang sedang terjadi', 'latest', 'recent', or any other wording with that same intent, in any language). " +
            "When 'latest' is set, results are ranked by actual publish date instead of relevance, so the newest thing that truly exists right now is surfaced — with no fixed day/week/month cutoff. " +
            "Set to 'any' for general, historical, factual, or encyclopedic queries where recency doesn't matter.",
        },
      },
      required: ["query", "recency"],
    },
  },
};

/** Strips a bare 4-digit year token (e.g. "2024", "2025") from a search query. */
function stripYearToken(text: string): string {
  return text.replace(/\b(19|20)\d{2}\b/g, "").replace(/\s{2,}/g, " ").trim();
}

/** Extracts all 4-digit year tokens present in a piece of text. */
function extractYears(text: string): Set<string> {
  return new Set(text.match(/\b(19|20)\d{2}\b/g) ?? []);
}

interface ChatRequestBody {
  botId: string;
  messages: ApiMessage[];
  documentContext?: DocumentContext | null;
  /** Which LLM backend to use: "glm" (default) or "qwen" (local Ollama). */
  modelBackend?: "glm" | "qwen";
}

const B200_LABEL = "B200 (Perlu Internet)";
const MACBOOK_LABEL = "Macbook (Tanpa Internet)";

function encodeEvent(obj: unknown): Uint8Array {
  return new TextEncoder().encode(`${JSON.stringify(obj)}\n`);
}

export async function POST(req: NextRequest) {
  let body: ChatRequestBody;
  try {
    body = (await req.json()) as ChatRequestBody;
  } catch {
    return new Response(JSON.stringify({ error: "Invalid JSON body" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const bot = getBot(body.botId);
  const tools = [
    ...(bot.webSearch ? [WEB_SEARCH_TOOL] : []),
    ...(bot.securityTools ? SECURITY_TOOL_DEFS : []),
  ];
  const hasTools = tools.length > 0;

  // Deterministic scope: only domains the user named (plus related
  // subdomains discovered in tool output) may be tested.
  const scope = ScopeGuard.fromUserText(
    body.messages
      .filter((m) => m.role === "user")
      .map((m) => m.content)
      .join("\n")
  );

  // `backend` is mutable: if the user selected B200 (GLM) but it's currently
  // unreachable/erroring, we automatically switch to the local Macbook
  // (Qwen) backend for the rest of this request — and report the switch to
  // the client so its persisted selection follows suit. If B200 is working
  // fine, this never triggers and `backend` stays as selected.
  let backend: "glm" | "qwen" = body.modelBackend === "qwen" ? "qwen" : "glm";
  let fellBackToQwen = false;

  /**
   * Dispatches a chat completion request, automatically falling back from
   * B200 (GLM) to the local Macbook (Qwen via Ollama) if GLM errors out or
   * is unreachable. Never falls back the other way (Qwen was explicitly
   * chosen or is already a fallback, so there's nothing "more local" to try).
   */
  async function robustChatCompletion(opts: {
    messages: GlmMessage[];
    tools?: unknown[];
    stream?: boolean;
    signal?: AbortSignal;
    maxTokens?: number;
    reasoningEffort?: "low" | "medium" | "high";
  }): Promise<Response> {
    if (backend === "glm") {
      try {
        const res = await chatCompletion({
          ...opts,
          reasoningEffort: opts.reasoningEffort,
        });
        if (res.ok) return res;
        // Non-2xx from the LiteLLM gateway (e.g. upstream B200 server down) — fall back below.
      } catch {
        // Network/connection failure reaching the gateway — fall back below.
      }
      backend = "qwen";
      fellBackToQwen = true;
    }
    return ollamaChatCompletion({
      messages: opts.messages as unknown as OllamaMessage[],
      tools: opts.tools,
      stream: opts.stream,
      signal: opts.signal,
      maxTokens: opts.maxTokens,
    });
  }

  let systemPrompt = bot.systemPrompt;

  // Inject the real current date/time so the model never relies on its
  // training-data cutoff to guess "what year it is now" — this was the root
  // cause of the model appending stale years (e.g. "2024"/"2025") to its own
  // web_search queries, which biased Google News results away from truly
  // current news.
  const now = new Date();
  const todayStr = now.toLocaleDateString("id-ID", {
    weekday: "long",
    year: "numeric",
    month: "long",
    day: "numeric",
  });
  systemPrompt += `\n\nKONTEKS WAKTU SAAT INI: Hari ini adalah ${todayStr} (tahun ${now.getFullYear()}). Gunakan tanggal ini sebagai acuan waktu SEKARANG dalam percakapan ini. JANGAN berasumsi tahun saat ini adalah tahun sebelum ${now.getFullYear()} hanya karena data pelatihan Anda berhenti di tahun tertentu. Saat pengguna meminta informasi 'terbaru', 'terkini', atau 'akhir-akhir ini', pahami itu relatif terhadap tanggal SEKARANG di atas, bukan tanggal pelatihan Anda.`;

  // Inject document context into system prompt.
  if (body.documentContext) {
    const docRef = body.documentContext;
    const doc = getDocument(docRef.documentId);
    if (doc) {
      if (doc.mode === "lc") {
        // Long Context: inject full document text.
        systemPrompt += `\n\nAnda memiliki akses ke dokumen berikut. Gunakan sebagai referensi utama untuk menjawab pertanyaan, tetapi tetap pertahankan ingatan percakapan sebelumnya. Jika pertanyaan tidak terkait dokumen, jawab berdasarkan pengetahuan umum.\n\n--- DOKUMEN: ${doc.fileName} ---\n${doc.text}\n--- AKHIR DOKUMEN ---`;
      } else if (doc.mode === "rag" && doc.chunks && doc.chunks.length > 0) {
        // RAG mode: embed the latest user query and retrieve relevant chunks.
        const lastUserMsg = [...body.messages].reverse().find((m) => m.role === "user");
        if (lastUserMsg) {
          try {
            const queryEmbedding = await embedText(lastUserMsg.content);
            const retrieved = retrieveChunks(queryEmbedding, doc.chunks, 5);
            const context = retrieved.map((r) => r.text).join("\n\n");
            systemPrompt += `\n\nAnda memiliki akses ke potongan-potongan relevan dari dokumen berikut. Gunakan sebagai referensi untuk menjawab pertanyaan, tetapi tetap pertahankan ingatan percakapan sebelumnya. Jika pertanyaan tidak terkait dokumen, jawab berdasarkan pengetahuan umum.\n\n--- POTONGAN DOKUMEN RELEVAN: ${doc.fileName} ---\n${context}\n--- AKHIR POTONGAN DOKUMEN ---`;
          } catch {
            // If embedding fails, fall back to first few chunks.
            const context = doc.chunks.slice(0, 5).map((c) => c.text).join("\n\n");
            systemPrompt += `\n\nAnda memiliki akses ke potongan-potongan dari dokumen berikut. Gunakan sebagai referensi untuk menjawab pertanyaan.\n\n--- POTONGAN DOKUMEN: ${doc.fileName} ---\n${context}\n--- AKHIR POTONGAN DOKUMEN ---`;
          }
        }
      }
    }
  }

  const messages: GlmMessage[] = [
    { role: "system", content: systemPrompt },
    ...body.messages.map((m) => ({ role: m.role, content: m.content })),
  ];

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const collectedCitations: Citation[] = [];
      let fallbackReported = false;

      /** Emits the fallback notice to the client exactly once, as soon as it happens. */
      function reportFallbackIfNeeded() {
        if (fellBackToQwen && !fallbackReported) {
          fallbackReported = true;
          controller.enqueue(
            encodeEvent({
              type: "model_fallback",
              backend: "qwen",
              message: `${B200_LABEL} tidak tersedia saat ini. Otomatis beralih ke ${MACBOOK_LABEL}.`,
            })
          );
        }
      }

      try {
        // Deterministic scan-intent routing: when the user explicitly asks to
        // scan/test a URL for a known vuln class, do not leave the choice to
        // the model — instruct it to call the matching tool first.
        if (bot.securityTools) {
          const lastUser = [...body.messages].reverse().find((m) => m.role === "user")?.content ?? "";
          const urlM = lastUser.match(/https?:\/\/[^\s"'<>]+|localhost(?::\d+)?(?:\/[^\s"'<>]*)?/i);
          const intent: [RegExp, string][] = [
            [/idor|bola|broken.?access/i, "idor_scan"],
            [/xss|cross.?site/i, "xss_scan"],
            [/csrf/i, "csrf_scan"],
            [/info.?leak|information.?disclosure|kebocoran/i, "infoleak_scan"],
            [/directory.?listing|dir.?listing/i, "dir_listing"],
            [/subdomain/i, "find_subdomains"],
          ];
          const scanVerbs = /scan|cari|deteksi|tes|test|check|cek|temukan/i;
          if (urlM && scanVerbs.test(lastUser)) {
            for (const [re, tool] of intent) {
              if (re.test(lastUser)) {
                messages.push({
                  role: "user",
                  content: `PERINTAH SISTEM: Permintaan ini adalah scan keamanan. Panggil tool ${tool} SEKARANG dengan target "${urlM[0]}". DILARANG memakai web_search, DILARANG menjawab dengan panduan manual, DILARANG mengklaim tidak bisa mengakses target — tool berjalan di mesin pengguna.`,
                });
                break;
              }
            }
          }
        }

        // Tool-calling loop (streamed) to resolve any web searches first.
        // We stream the tool-decision round so the user sees the model's
        // reasoning process in real-time instead of a blank screen during
        // the 2+ minutes that GLM 5.3 Flash spends thinking on complex prompts.
        if (hasTools) {
          const maxRounds = bot.securityTools ? MAX_TOOL_ROUNDS + 2 : MAX_TOOL_ROUNDS;
          for (let round = 0; round < maxRounds; round++) {
            const res = await robustChatCompletion({ messages, tools, stream: true, maxTokens: 2048, reasoningEffort: "low" });
            reportFallbackIfNeeded();
            if (!res.ok || !res.body) {
              throw new Error(`LLM backend error (${res.status}): ${await res.text()}`);
            }

            // Parse the SSE stream: forward reasoning to client, collect
            // tool_calls from stream deltas, and accumulate content.
            const toolReader = res.body.getReader();
            const toolDecoder = new TextDecoder();
            let toolBuffer = "";
            const accumulatedToolCalls: Record<number, { id: string; type: "function"; function: { name: string; arguments: string } }> = {};
            let assistantContent = "";

            while (true) {
              const { done, value } = await toolReader.read();
              if (done) break;
              toolBuffer += toolDecoder.decode(value, { stream: true });

              const lines = toolBuffer.split("\n");
              toolBuffer = lines.pop() ?? "";

              for (const line of lines) {
                const trimmed = line.trim();
                if (!trimmed.startsWith("data:")) continue;
                const payload = trimmed.slice(5).trim();
                if (payload === "[DONE]") continue;
                try {
                  const json = JSON.parse(payload);
                  const delta = json.choices?.[0]?.delta;
                  const reasoningDelta = delta?.reasoning_content ?? delta?.reasoning;
                  if (reasoningDelta) {
                    controller.enqueue(
                      encodeEvent({ type: "reasoning", delta: reasoningDelta })
                    );
                  }
                  if (delta?.content) {
                    assistantContent += delta.content;
                  }
                  // Accumulate tool_calls from stream fragments.
                  if (delta?.tool_calls && Array.isArray(delta.tool_calls)) {
                    for (const tc of delta.tool_calls) {
                      const idx = tc.index ?? 0;
                      if (!accumulatedToolCalls[idx]) {
                        accumulatedToolCalls[idx] = {
                          id: tc.id ?? `call_${idx}`,
                          type: "function",
                          function: { name: "", arguments: "" },
                        };
                      }
                      if (tc.id) accumulatedToolCalls[idx].id = tc.id;
                      if (tc.function?.name) accumulatedToolCalls[idx].function.name += tc.function.name;
                      if (tc.function?.arguments) accumulatedToolCalls[idx].function.arguments += tc.function.arguments;
                    }
                  }
                } catch {
                  // Ignore malformed SSE fragments.
                }
              }
            }

            const toolCalls: ToolCall[] = Object.keys(accumulatedToolCalls)
              .sort((a, b) => Number(a) - Number(b))
              .map((k) => accumulatedToolCalls[Number(k)])
              .filter((tc) => tc.function.name);

            if (toolCalls.length === 0) {
              // No more tools needed — break out and let the streamed answer
              // section below generate the final response.
              break;
            }

            // Register the assistant's tool-call turn.
            messages.push({
              role: "assistant",
              content: assistantContent || null,
              tool_calls: toolCalls,
            });

            // Execute each requested tool call.
            for (const call of toolCalls) {
              if (isSecurityTool(call.function.name)) {
                controller.enqueue(
                  encodeEvent({ type: "status", message: `Menjalankan tool keamanan: ${call.function.name}` })
                );
                const result = await runSecurityTool(
                  call.function.name,
                  call.function.arguments,
                  scope,
                  (msg) => controller.enqueue(encodeEvent({ type: "status", message: msg }))
                );
                const related = scope.absorbOutput(result.raw);
                if (related.length > 0) {
                  controller.enqueue(
                    encodeEvent({
                      type: "status",
                      message: `Subdomain terkait dalam scope ditemukan: ${related.join(", ")}`,
                    })
                  );
                }
                messages.push({
                  role: "tool",
                  tool_call_id: call.id,
                  name: call.function.name,
                  content: result.text,
                });
                continue;
              }

              if (call.function.name !== "web_search") {
                messages.push({
                  role: "tool",
                  tool_call_id: call.id,
                  name: call.function.name,
                  content: "Unsupported tool.",
                });
                continue;
              }

              let query = "";
              let recency: "latest" | "any" | undefined;
              try {
                const args = JSON.parse(call.function.arguments || "{}");
                query = args.query ?? "";
                recency = args.recency === "latest" ? "latest" : args.recency === "any" ? "any" : undefined;
              } catch {
                query = "";
              }

              // Safety net: the model sometimes hallucinates a stale year
              // (e.g. appending "2024"/"2025" from its training cutoff) into
              // the query even when instructed not to. If the user's own
              // message doesn't mention that year, strip it so the search
              // isn't biased toward old results.
              const lastUserText =
                [...body.messages].reverse().find((m) => m.role === "user")?.content ?? "";
              const userYears = extractYears(lastUserText);
              const queryYears = extractYears(query);
              for (const year of queryYears) {
                if (!userYears.has(year)) {
                  query = stripYearToken(query);
                  break;
                }
              }

              // Primary signal: the model's own semantic judgment of intent
              // (passed via the `recency` tool argument), based on the full
              // meaning of the user's request rather than rigid keyword
              // matching. Falls back to keyword detection only if the model
              // didn't provide the field (e.g. a backend that ignores it).
              const wantsRecency =
                recency === "latest" ||
                (recency === undefined &&
                  (isTimeSensitiveQuery(lastUserText) || isTimeSensitiveQuery(query)));

              controller.enqueue(encodeEvent({ type: "status", message: `Mencari di internet: "${query}"` }));

              let results: Citation[] = [];
              try {
                results = await webSearch(query, 3, { sortByRecency: wantsRecency });
              } catch (err) {
                results = [];
              }
              collectedCitations.push(...results);

              messages.push({
                role: "tool",
                tool_call_id: call.id,
                name: "web_search",
                content: JSON.stringify(
                  results.map((r) => ({ title: r.title, url: r.url, snippet: r.snippet }))
                ),
              });
            }
          }
        }

        // Final streamed answer.
        // After the tool-calling loop, the messages array may end with a tool
        // role message. Without an explicit instruction, the model can stay in
        // "tool-calling mode" and emit only reasoning with no content. We add a
        // user message that forces the model to synthesize a final answer from
        // the gathered search results.
        if (hasTools) {
          messages.push({
            role: "user",
            content:
              "Berdasarkan hasil tool di atas (pencarian web dan/atau hasil security scan), berikan jawaban lengkap dan terstruktur untuk pertanyaan saya. Jangan memanggil tool lagi — gunakan hasil yang sudah ada atau pengetahuan Anda sendiri jika hasil tidak lengkap. Jika ada temuan keamanan, jelaskan temuan, severity, dan buktinya. JANGAN sertakan daftar sumber di akhir jawaban karena sistem akan menampilkannya secara otomatis.",
          });
        }

        if (collectedCitations.length > 0) {
          controller.enqueue(encodeEvent({ type: "citations", data: collectedCitations }));
        }

        const streamRes = await robustChatCompletion({ messages, stream: true, maxTokens: 32768 });
        reportFallbackIfNeeded();
        if (!streamRes.ok || !streamRes.body) {
          throw new Error(
            `LLM backend error (${streamRes.status}): ${await streamRes.text()}`
          );
        }

        const reader = streamRes.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed.startsWith("data:")) continue;
            const payload = trimmed.slice(5).trim();
            if (payload === "[DONE]") continue;
            try {
              const json = JSON.parse(payload);
              const delta = json.choices?.[0]?.delta;
              const reasoningDelta = delta?.reasoning_content ?? delta?.reasoning;
              if (reasoningDelta) {
                controller.enqueue(
                  encodeEvent({ type: "reasoning", delta: reasoningDelta })
                );
              }
              if (delta?.content) {
                controller.enqueue(encodeEvent({ type: "text", delta: delta.content }));
              }
            } catch {
              // Ignore malformed SSE fragments.
            }
          }
        }

        controller.enqueue(encodeEvent({ type: "done" }));
        controller.close();
      } catch (err) {
        const message = err instanceof Error ? err.message : "Unknown server error";
        controller.enqueue(encodeEvent({ type: "error", message }));
        controller.close();
      }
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
