/**
 * Minimal server-side client for a local Ollama instance.
 *
 * Uses Ollama's native /api/chat endpoint (not the OpenAI-compatible one)
 * because the native endpoint supports `think: false` to disable Qwen3's
 * thinking mode — the OpenAI-compatible endpoint ignores this parameter in
 * streaming mode, causing all tokens to go to reasoning with empty content.
 *
 * The streaming response is transformed on-the-fly into OpenAI SSE format
 * (data: lines) so the existing chat/translate route parsers work unchanged.
 */

function resolveBaseUrl(): string {
  const raw = (process.env.OLLAMA_CHAT_URL ?? "http://localhost:11434").replace(/\/$/, "");
  return raw;
}

export const OLLAMA_CONFIG = {
  get baseUrl() {
    return resolveBaseUrl();
  },
  get model() {
    return process.env.OLLAMA_CHAT_MODEL ?? "qwen3:8b";
  },
};

export interface OllamaMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | null;
  tool_calls?: unknown[];
  tool_call_id?: string;
  name?: string;
}

export interface OllamaChatCompletionOptions {
  messages: OllamaMessage[];
  tools?: unknown[];
  stream?: boolean;
  signal?: AbortSignal;
  maxTokens?: number;
}

/**
 * Converts OpenAI-format messages to Ollama native format.
 * Key differences:
 * - Tool call arguments: OpenAI uses string (JSON-encoded), Ollama uses object.
 * - Tool response messages: OpenAI uses {role, tool_call_id, name, content},
 *   Ollama uses {role: "tool", content}.
 */
function convertMessagesToOllama(messages: OllamaMessage[]): unknown[] {
  return messages.map((msg) => {
    if (msg.role === "assistant" && msg.tool_calls) {
      return {
        role: "assistant",
        content: msg.content ?? "",
        tool_calls: (msg.tool_calls as Array<{ id?: string; type?: string; function?: { name?: string; arguments?: string } }>).map((tc) => ({
          function: {
            name: tc.function?.name ?? "",
            arguments: (() => {
              try {
                return JSON.parse(tc.function?.arguments ?? "{}");
              } catch {
                return {};
              }
            })(),
          },
        })),
      };
    }
    if (msg.role === "tool") {
      return {
        role: "tool",
        content: msg.content ?? "",
      };
    }
    return msg;
  });
}

/**
 * Calls Ollama's native /api/chat endpoint and returns a Response whose body
 * is an OpenAI-compatible SSE stream (data: lines + [DONE]). This lets the
 * chat/translate route parsers work without modification.
 */
export async function ollamaChatCompletion(
  opts: OllamaChatCompletionOptions
): Promise<Response> {
  const { baseUrl, model } = OLLAMA_CONFIG;
  const stream = opts.stream ?? false;

  const ollamaRes = await fetch(`${baseUrl}/api/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model,
      messages: convertMessagesToOllama(opts.messages),
      tools: opts.tools,
      stream,
      think: false, // Disable Qwen3 thinking mode for fast interactive chat.
      options: {
        num_predict: opts.maxTokens ?? 4096,
      },
    }),
    signal: opts.signal,
    cache: "no-store",
  });

  if (!ollamaRes.ok || !ollamaRes.body) {
    // Pass through the error response with body text so the caller can
    // extract the error message.
    const text = await ollamaRes.text();
    return new Response(text, {
      status: ollamaRes.status,
      headers: { "Content-Type": "text/plain" },
    });
  }

  if (!stream) {
    // Non-streaming: parse the single JSON response and convert to OpenAI
    // chat completion format.
    const data = await ollamaRes.json();
    const message = data?.message ?? {};
    const toolCalls = message.tool_calls;

    // If there are tool calls, return them in OpenAI format.
    const openaiMessage: Record<string, unknown> = {
      role: "assistant",
      content: message.content ?? null,
    };
    if (toolCalls && Array.isArray(toolCalls) && toolCalls.length > 0) {
      openaiMessage.tool_calls = toolCalls.map((tc: { function?: { name?: string; arguments?: string } }, i: number) => ({
        id: `call_${i}`,
        type: "function",
        function: {
          name: tc.function?.name ?? "",
          arguments: typeof tc.function?.arguments === "string"
            ? tc.function.arguments
            : JSON.stringify(tc.function?.arguments ?? {}),
        },
      }));
    }

    const openaiResponse = {
      choices: [
        {
          index: 0,
          message: openaiMessage,
          finish_reason: data?.done ? "stop" : "length",
        },
      ],
      usage: {
        prompt_tokens: data?.prompt_eval_count ?? 0,
        completion_tokens: data?.eval_count ?? 0,
        total_tokens: (data?.prompt_eval_count ?? 0) + (data?.eval_count ?? 0),
      },
    };

    return new Response(JSON.stringify(openaiResponse), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }

  // Streaming: transform Ollama's NDJSON stream into OpenAI SSE format.
  const encoder = new TextEncoder();
  const transformedStream = new ReadableStream<Uint8Array>({
    async start(controller) {
      const reader = ollamaRes.body!.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let chunkIndex = 0;

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            try {
              const json = JSON.parse(trimmed);
              const message = json?.message ?? {};
              const content = message.content ?? "";
              const thinking = message.thinking ?? "";
              const toolCalls = message.tool_calls;

              const delta: Record<string, unknown> = {};
              if (thinking) delta.reasoning = thinking;
              if (content) delta.content = content;
              if (toolCalls && Array.isArray(toolCalls) && toolCalls.length > 0) {
                delta.tool_calls = toolCalls.map((tc: { function?: { name?: string; arguments?: string } }, i: number) => ({
                  id: `call_${chunkIndex}_${i}`,
                  type: "function",
                  function: {
                    name: tc.function?.name ?? "",
                    arguments: typeof tc.function?.arguments === "string"
                      ? tc.function.arguments
                      : JSON.stringify(tc.function?.arguments ?? {}),
                  },
                }));
              }

              const sseChunk = {
                id: `chatcmpl-ollama`,
                object: "chat.completion.chunk",
                created: Math.floor(Date.now() / 1000),
                model,
                choices: [
                  {
                    index: 0,
                    delta,
                    finish_reason: json?.done ? "stop" : null,
                  },
                ],
              };
              controller.enqueue(encoder.encode(`data: ${JSON.stringify(sseChunk)}\n\n`));
              chunkIndex++;
            } catch {
              // Ignore malformed JSON fragments.
            }
          }
        }
        controller.enqueue(encoder.encode("data: [DONE]\n\n"));
      } catch (err) {
        // If the stream is aborted, just close.
      } finally {
        controller.close();
      }
    },
  });

  return new Response(transformedStream, {
    status: 200,
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
    },
  });
}
