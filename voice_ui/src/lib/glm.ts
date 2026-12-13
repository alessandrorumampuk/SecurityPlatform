/**
 * Minimal server-side client for the GLM 5.2 Vision OpenAI-compatible gateway.
 * Configuration is read from environment variables so that no secret is ever
 * shipped to the browser.
 */

function resolveBaseUrl(): string {
  // LLM_* takes precedence; GLM_* kept for backward compatibility.
  const raw = (
    process.env.LLM_BASE_URL ??
    process.env.GLM_BASE_URL ??
    "http://10.40.14.68:30400/v1"
  ).replace(/\/$/, "");
  // Ensure the OpenAI-compatible /v1 suffix is present.
  return /\/v\d+$/.test(raw) ? raw : `${raw}/v1`;
}

export const GLM_CONFIG = {
  get baseUrl() {
    return resolveBaseUrl();
  },
  get apiKey() {
    return process.env.LLM_API_KEY ?? process.env.GLM_API_KEY ?? "";
  },
  get model() {
    return process.env.LLM_MODEL ?? process.env.GLM_MODEL ?? "deepseek-v4.1-flash";
  },
};

export interface ToolCall {
  id: string;
  type: "function";
  function: { name: string; arguments: string };
}

export interface GlmMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | null;
  tool_calls?: ToolCall[];
  tool_call_id?: string;
  name?: string;
}

export interface ChatCompletionOptions {
  messages: GlmMessage[];
  tools?: unknown[];
  stream?: boolean;
  signal?: AbortSignal;
  maxTokens?: number;
  reasoningEffort?: "low" | "medium" | "high";
}

export async function chatCompletion(opts: ChatCompletionOptions): Promise<Response> {
  const { baseUrl, apiKey, model } = GLM_CONFIG;
  if (!apiKey) {
    throw new Error("LLM_API_KEY (or GLM_API_KEY) is not configured on the server.");
  }

  return fetch(`${baseUrl}/chat/completions`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      messages: opts.messages,
      tools: opts.tools,
      tool_choice: opts.tools ? "auto" : undefined,
      stream: opts.stream ?? false,
      max_tokens: opts.maxTokens ?? 4096,
      reasoning_effort: opts.reasoningEffort,
    }),
    signal: opts.signal,
    cache: "no-store",
  });
}
