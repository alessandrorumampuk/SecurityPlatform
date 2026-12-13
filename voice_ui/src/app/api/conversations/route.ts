import { NextRequest } from "next/server";
import {
  loadConversationsServer,
  saveConversationsServer,
} from "@/lib/serverStorage";
import type { Conversation } from "@/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * GET /api/conversations?storageKey=<key>
 * Returns the conversation list for the given storage key.
 */
export async function GET(req: NextRequest) {
  const storageKey = req.nextUrl.searchParams.get("storageKey");
  if (!storageKey) {
    return Response.json(
      { error: "storageKey is required" },
      { status: 400 }
    );
  }

  const conversations = await loadConversationsServer(storageKey);
  return Response.json({ conversations });
}

/**
 * POST /api/conversations
 * Body: { storageKey: string, conversations: Conversation[] }
 * Persists the conversation list server-side.
 */
export async function POST(req: NextRequest) {
  let body: { storageKey?: string; conversations?: Conversation[] };
  try {
    body = (await req.json()) as typeof body;
  } catch {
    return Response.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  if (!body.storageKey || !Array.isArray(body.conversations)) {
    return Response.json(
      { error: "storageKey and conversations are required" },
      { status: 400 }
    );
  }

  await saveConversationsServer(body.storageKey, body.conversations);
  return Response.json({ ok: true });
}
