import type { Conversation } from "@/types";

const DEFAULT_STORAGE_KEY = "ai-voice-conversations";

/**
 * Conversation persistence layer.
 *
 * Primary storage: server-side JSON files via /api/conversations (survives
 * browser data clearing, no size limit).
 * Fallback: localStorage (used if server is unreachable, e.g. during SSR or
 * network issues).
 *
 * Load flow: try server first → fall back to localStorage.
 * Save flow: save to server (fire-and-forget) AND localStorage (synchronous
 * cache so the UI updates immediately).
 */

export function loadConversations(storageKey: string = DEFAULT_STORAGE_KEY): Conversation[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Conversation[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveConversations(
  conversations: Conversation[],
  storageKey: string = DEFAULT_STORAGE_KEY
): void {
  if (typeof window === "undefined") return;
  // 1. Save to localStorage synchronously (instant cache for UI).
  try {
    window.localStorage.setItem(storageKey, JSON.stringify(conversations));
  } catch {
    // localStorage quota exceeded or unavailable — ignore, server has the data.
  }
  // 2. Fire-and-forget save to server (durable persistence).
  saveConversationsServer(storageKey, conversations);
}

/** Load conversations from server. Returns empty array on failure. */
export async function loadConversationsServer(
  storageKey: string = DEFAULT_STORAGE_KEY
): Promise<Conversation[]> {
  if (typeof window === "undefined") return [];
  try {
    const res = await fetch(
      `/api/conversations?storageKey=${encodeURIComponent(storageKey)}`,
      { cache: "no-store" }
    );
    if (!res.ok) return [];
    const data = (await res.json()) as { conversations: Conversation[] };
    return Array.isArray(data.conversations) ? data.conversations : [];
  } catch {
    return [];
  }
}

/** Save conversations to server-side file storage. */
export async function saveConversationsServer(
  storageKey: string,
  conversations: Conversation[]
): Promise<void> {
  if (typeof window === "undefined") return;
  try {
    await fetch("/api/conversations", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ storageKey, conversations }),
    });
  } catch {
    // Server unreachable — localStorage still has the data as fallback.
  }
}
