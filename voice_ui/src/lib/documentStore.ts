import type { ProcessedDocument } from "./rag";

/**
 * In-memory document store. Documents are kept server-side so that
 * large RAG documents (with thousands of embedding vectors) don't need
 * to be serialized to the client and back.
 *
 * Uses globalThis to ensure the store is shared across API routes
 * even in Next.js dev mode where modules may be re-instantiated.
 */

interface StoreEntry {
  doc: ProcessedDocument;
  createdAt: number;
}

interface GlobalStore {
  __docStore?: Map<string, StoreEntry>;
  __docStoreCleanup?: ReturnType<typeof setInterval>;
}

function getGlobal(): GlobalStore {
  return globalThis as unknown as GlobalStore;
}

function getStore(): Map<string, StoreEntry> {
  const g = getGlobal();
  if (!g.__docStore) {
    g.__docStore = new Map();
    // Clean up documents older than 1 hour.
    const TTL_MS = 60 * 60 * 1000;
    g.__docStoreCleanup = setInterval(() => {
      const now = Date.now();
      for (const [id, entry] of g.__docStore!) {
        if (now - entry.createdAt > TTL_MS) {
          g.__docStore!.delete(id);
        }
      }
    }, 10 * 60 * 1000);
  }
  return g.__docStore;
}

export function storeDocument(doc: ProcessedDocument): string {
  const id = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  getStore().set(id, { doc, createdAt: Date.now() });
  return id;
}

export function getDocument(id: string): ProcessedDocument | null {
  const entry = getStore().get(id);
  if (!entry) return null;
  // Refresh TTL on access.
  entry.createdAt = Date.now();
  return entry.doc;
}

export function deleteDocument(id: string): void {
  getStore().delete(id);
}
