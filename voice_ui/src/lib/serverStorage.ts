import { promises as fs } from "fs";
import path from "path";
import type { Conversation } from "@/types";

/**
 * Server-side file-based conversation storage.
 *
 * Conversations are persisted as JSON files under /data/conversations/ in the
 * project root. This survives browser data clearing, service restarts, and
 * has no practical size limit (unlike localStorage's ~5MB quota).
 *
 * Files are keyed by storageKey so the main panel and split panel maintain
 * separate histories, mirroring the old localStorage keys.
 */

const DATA_DIR = path.join(process.cwd(), "data", "conversations");

function filePath(storageKey: string): string {
  // Sanitize: only allow alphanumerics, dashes, underscores.
  const safe = storageKey.replace(/[^a-zA-Z0-9_-]/g, "_");
  return path.join(DATA_DIR, `${safe}.json`);
}

async function ensureDir(): Promise<void> {
  await fs.mkdir(DATA_DIR, { recursive: true });
}

export async function loadConversationsServer(
  storageKey: string
): Promise<Conversation[]> {
  try {
    const raw = await fs.readFile(filePath(storageKey), "utf-8");
    const parsed = JSON.parse(raw) as Conversation[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    // File doesn't exist or is corrupted — return empty.
    return [];
  }
}

export async function saveConversationsServer(
  storageKey: string,
  conversations: Conversation[]
): Promise<void> {
  try {
    await ensureDir();
    await fs.writeFile(
      filePath(storageKey),
      JSON.stringify(conversations),
      "utf-8"
    );
  } catch (err) {
    console.error("[serverStorage] Failed to save conversations:", err);
  }
}
