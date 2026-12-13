/**
 * Hybrid RAG library: Long Context for small documents, RAG for large ones.
 * Embeddings via Ollama qwen3-embedding:4b at localhost:11434.
 */

const OLLAMA_EMBED_URL = process.env.OLLAMA_EMBED_URL ?? "http://localhost:11434";
const EMBED_MODEL = process.env.OLLAMA_EMBED_MODEL ?? "qwen3-embedding:4b";

/** Rough token estimate: ~4 chars per token for mixed text. */
export function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

/** Threshold: documents under this many tokens use Long Context (direct injection). */
const LC_TOKEN_THRESHOLD = 80000; // ~320K chars, well within GLM 5.2 Vision's 262K context

export type DocumentMode = "lc" | "rag";

export interface DocumentChunk {
  index: number;
  text: string;
  embedding?: number[];
}

export interface ProcessedDocument {
  fileName: string;
  text: string;
  tokenCount: number;
  mode: DocumentMode;
  chunks?: DocumentChunk[];
}

/**
 * Splits text into overlapping chunks for RAG retrieval.
 * Each chunk is ~1000 chars with ~200 char overlap.
 */
export function chunkText(text: string, chunkSize = 1000, overlap = 200): string[] {
  const chunks: string[] = [];
  let start = 0;
  let prevStart = -1;
  while (start < text.length) {
    // Guard against infinite loop: if start didn't advance, break.
    if (start === prevStart) break;
    prevStart = start;

    const end = Math.min(start + chunkSize, text.length);
    // Try to break at a sentence or word boundary.
    let boundary = end;
    if (end < text.length) {
      const slice = text.slice(start, end);
      const lastSentence = Math.max(
        slice.lastIndexOf(". "),
        slice.lastIndexOf("! "),
        slice.lastIndexOf("? "),
        slice.lastIndexOf("\n"),
      );
      if (lastSentence > chunkSize * 0.5) {
        boundary = start + lastSentence + 1;
      }
    }
    chunks.push(text.slice(start, boundary).trim());
    // If we've reached the end, stop.
    if (boundary >= text.length) break;
    start = boundary - overlap;
    if (start < 0) start = 0;
  }
  return chunks.filter((c) => c.length > 0);
}

/** Embeds a single text via Ollama embeddings API. */
export async function embedText(text: string): Promise<number[]> {
  const res = await fetch(`${OLLAMA_EMBED_URL}/api/embed`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: EMBED_MODEL, input: text }),
  });
  if (!res.ok) {
    throw new Error(`Ollama embed error (${res.status}): ${await res.text()}`);
  }
  const data = (await res.json()) as { embeddings: number[][] };
  if (!data.embeddings || data.embeddings.length === 0) {
    throw new Error("Ollama returned no embeddings");
  }
  return data.embeddings[0];
}

/** Embeds multiple texts in batches via Ollama embeddings API. */
export async function embedBatch(texts: string[], batchSize = 50): Promise<number[][]> {
  const results: number[][] = [];
  for (let i = 0; i < texts.length; i += batchSize) {
    const batch = texts.slice(i, i + batchSize);
    const res = await fetch(`${OLLAMA_EMBED_URL}/api/embed`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model: EMBED_MODEL, input: batch }),
    });
    if (!res.ok) {
      throw new Error(`Ollama embed batch error (${res.status}): ${await res.text()}`);
    }
    const data = (await res.json()) as { embeddings: number[][] };
    if (!data.embeddings) {
      throw new Error("Ollama returned no embeddings");
    }
    results.push(...data.embeddings);
  }
  return results;
}

/** Cosine similarity between two vectors. */
function cosineSimilarity(a: number[], b: number[]): number {
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

/** Retrieves top-k most relevant chunks for a query. */
export function retrieveChunks(
  queryEmbedding: number[],
  chunks: DocumentChunk[],
  topK = 5,
): { text: string; score: number; index: number }[] {
  const scored = chunks
    .filter((c) => c.embedding)
    .map((c) => ({
      text: c.text,
      score: cosineSimilarity(queryEmbedding, c.embedding!),
      index: c.index,
    }));
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, topK);
}

/** Processes extracted text into a ProcessedDocument (LC or RAG mode). */
export async function processDocument(
  fileName: string,
  text: string,
): Promise<ProcessedDocument> {
  const tokenCount = estimateTokens(text);

  if (tokenCount <= LC_TOKEN_THRESHOLD) {
    return { fileName, text, tokenCount, mode: "lc" };
  }

  // RAG mode: chunk and embed.
  const chunkTexts = chunkText(text);
  const embeddings = await embedBatch(chunkTexts);
  const chunks: DocumentChunk[] = chunkTexts.map((t, i) => ({
    index: i,
    text: t,
    embedding: embeddings[i],
  }));

  return { fileName, text, tokenCount, mode: "rag", chunks };
}

/** Builds the system prompt context for a document.
 *  LC mode: injects full document text.
 *  RAG mode: retrieves and injects relevant chunks. */
export async function buildDocumentContext(
  doc: ProcessedDocument,
  query: string,
): Promise<string> {
  if (doc.mode === "lc") {
    return `\n\n--- KONTEKS DOKUMEN (${doc.fileName}) ---\n${doc.text}\n--- AKHIR KONTEKS DOKUMEN ---\n\n`;
  }

  // RAG mode: embed query and retrieve relevant chunks.
  const queryEmbedding = await embedText(query);
  const retrieved = retrieveChunks(queryEmbedding, doc.chunks ?? [], 5);
  const context = retrieved.map((r) => r.text).join("\n\n");
  return `\n\n--- KONTEKS DOKUMEN RELEVAN (${doc.fileName}) ---\n${context}\n--- AKHIR KONTEKS DOKUMEN ---\n\n`;
}
