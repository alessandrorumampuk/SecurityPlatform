import { NextRequest } from "next/server";
import { processDocument } from "@/lib/rag";
import { storeDocument } from "@/lib/documentStore";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_FILE_SIZE = 50 * 1024 * 1024; // 50MB

async function extractPdfText(buffer: Buffer): Promise<string> {
  const { PDFParse } = await import("pdf-parse");
  const pdf = new PDFParse({ data: new Uint8Array(buffer) });
  const result = await pdf.getText();
  await pdf.destroy();
  return result.text;
}

export async function POST(req: NextRequest) {
  try {
    const formData = await req.formData();
    const file = formData.get("file") as File | null;

    if (!file) {
      return Response.json({ error: "No file provided" }, { status: 400 });
    }

    if (file.size > MAX_FILE_SIZE) {
      return Response.json(
        { error: "File terlalu besar (maks 50MB)" },
        { status: 413 },
      );
    }

    const fileName = file.name.toLowerCase();
    const arrayBuffer = await file.arrayBuffer();
    const buffer = Buffer.from(arrayBuffer);

    let text = "";

    if (fileName.endsWith(".pdf")) {
      text = await extractPdfText(buffer);
    } else if (fileName.endsWith(".md") || fileName.endsWith(".txt")) {
      text = buffer.toString("utf-8");
    } else {
      return Response.json(
        { error: "Format tidak didukung. Gunakan PDF, Markdown, atau TXT." },
        { status: 415 },
      );
    }

    // Clean up excessive whitespace.
    text = text.replace(/\r\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();

    if (!text) {
      return Response.json(
        { error: "Tidak ada teks yang bisa diekstrak dari file ini." },
        { status: 422 },
      );
    }

    const processed = await processDocument(file.name, text);

    // Store server-side; return only a reference ID + metadata.
    const documentId = storeDocument(processed);

    return Response.json({
      documentId,
      fileName: processed.fileName,
      mode: processed.mode,
      tokenCount: processed.tokenCount,
      chunkCount: processed.chunks?.length ?? 0,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unknown error";
    return Response.json({ error: message }, { status: 500 });
  }
}
