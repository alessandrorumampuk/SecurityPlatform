import { NextRequest } from "next/server";
import { chatCompletion, type GlmMessage } from "@/lib/glm";
import { ollamaChatCompletion, type OllamaMessage } from "@/lib/ollama";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const B200_LABEL = "B200 (Perlu Internet)";
const MACBOOK_LABEL = "Macbook (Tanpa Internet)";

function encodeEvent(obj: unknown): Uint8Array {
  return new TextEncoder().encode(`${JSON.stringify(obj)}\n`);
}

export async function POST(req: NextRequest) {
  let body: { text: string; modelBackend?: "glm" | "qwen" };
  try {
    body = (await req.json()) as { text: string; modelBackend?: "glm" | "qwen" };
  } catch {
    return new Response(JSON.stringify({ error: "Invalid JSON body" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const text = body.text?.trim();
  // Mutable: falls back from B200 (GLM) to the local Macbook (Qwen) if GLM
  // errors out, mirroring the same auto-fallback behavior as /api/chat.
  let backend: "glm" | "qwen" = body.modelBackend === "qwen" ? "qwen" : "glm";
  if (!text) {
    return new Response(JSON.stringify({ error: "Text is required" }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const messages: GlmMessage[] = [
    {
      role: "system",
      content:
        "You are a professional English translator. Your ONLY task is to translate the given Indonesian text into proper, natural English. RULES: (1) Output ONLY in English. (2) Do NOT include any Indonesian words, phrases, or sentences in your output. (3) Preserve ALL Markdown formatting exactly: headings, bold, italic, lists, tables, horizontal rules, paragraph structure. (4) Do NOT add titles, headers, commentary, or notes. (5) Do NOT add 'Translation:' or any prefix. (6) Output ONLY the translated English text, nothing else. (7) NEVER use emojis, icons, or pictogram symbols of any kind in your output. Write only plain text and Markdown formatting without smileys, checkmarks, arrows, or any other symbol characters.",
    },
    { role: "user", content: text },
  ];

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        let streamRes: Response;
        if (backend === "qwen") {
          streamRes = await ollamaChatCompletion({ messages: messages as unknown as OllamaMessage[], stream: true });
        } else {
          let fellBack = false;
          try {
            streamRes = await chatCompletion({ messages, stream: true });
            if (!streamRes.ok) fellBack = true;
          } catch {
            fellBack = true;
            streamRes = undefined as unknown as Response;
          }
          if (fellBack) {
            backend = "qwen";
            controller.enqueue(
              encodeEvent({
                type: "model_fallback",
                backend: "qwen",
                message: `${B200_LABEL} tidak tersedia saat ini. Otomatis beralih ke ${MACBOOK_LABEL}.`,
              })
            );
            streamRes = await ollamaChatCompletion({
              messages: messages as unknown as OllamaMessage[],
              stream: true,
            });
          }
        }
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
