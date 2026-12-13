import { NextRequest } from "next/server";
import { embedText } from "@/lib/rag";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  try {
    const { text } = (await req.json()) as { text?: string };
    if (!text?.trim()) {
      return Response.json({ error: "Text is required" }, { status: 400 });
    }
    const embedding = await embedText(text);
    return Response.json({ embedding });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return Response.json({ error: message }, { status: 500 });
  }
}
