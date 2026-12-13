"use client";

import { useState, useRef, useEffect } from "react";
import { ChevronDown, ExternalLink, Clock, Volume2, Square, Loader2, Info } from "lucide-react";
import type { ChatMessage as ChatMessageType } from "@/types";
import { cn } from "@/lib/utils";
import { Markdown } from "@/components/Markdown";

/** Detects if a user message is asking for a pidato (speech draft). */
function isPidatoResponse(content: string): boolean {
  const lower = content.toLowerCase();
  return (
    (lower.includes("pidato") || lower.includes("sambutan") || lower.includes("ceramah")) &&
    (lower.includes("judul") || lower.includes("hadirin") || lower.includes("assalam") || lower.includes("terhormat"))
  );
}

const DURATION_OPTIONS = [
  { label: "5 Menit", instruction: "durasi 5 menit" },
  { label: "10 Menit", instruction: "durasi 10 menit" },
  { label: "15 Menit", instruction: "durasi 15 menit" },
];

const FALLBACK_BOLD_LABELS = ["B200 (Perlu Internet)", "Macbook (Tanpa Internet)"];

/** Renders the fallback notice with the model labels bolded. */
function renderFallbackNote(note: string) {
  const parts: Array<string> = [note];
  for (const label of FALLBACK_BOLD_LABELS) {
    const next: Array<string> = [];
    for (const part of parts) {
      if (typeof part !== "string") {
        next.push(part);
        continue;
      }
      const idx = part.indexOf(label);
      if (idx === -1) {
        next.push(part);
        continue;
      }
      if (idx > 0) next.push(part.slice(0, idx));
      next.push(label);
      const rest = part.slice(idx + label.length);
      if (rest) next.push(rest);
    }
    parts.splice(0, parts.length, ...next);
  }
  return parts.map((p, i) =>
    FALLBACK_BOLD_LABELS.includes(p as string) ? (
      <strong key={i} className="font-semibold">{p}</strong>
    ) : (
      <span key={i}>{p}</span>
    )
  );
}

export function ChatMessage({
  message,
  isTranslation,
  onRegeneratePidato,
  ttsState,
  onSpeak,
  onStop,
}: {
  message: ChatMessageType;
  isTranslation?: boolean;
  onRegeneratePidato?: (instruction: string) => void;
  ttsState?: { isSpeaking: boolean; isLoading: boolean; isPlayingThis: boolean; isSupported: boolean };
  onSpeak?: () => void;
  onStop?: () => void;
}) {
  const isUser = message.role === "user";
  const [showReasoning, setShowReasoning] = useState(true);
  const [customInput, setCustomInput] = useState("");
  const showCursor = message.pending && !message.content && !message.status;
  const showStatus = message.pending && !!message.status;

  // Auto-collapse reasoning when the message finishes streaming.
  const wasPendingRef = useRef(message.pending);
  useEffect(() => {
    if (wasPendingRef.current && !message.pending) {
      setShowReasoning(false);
    }
    wasPendingRef.current = message.pending;
  }, [message.pending]);

  // Show duration selector only for completed pidato responses (not translations).
  const showDurationSelector =
    !isUser &&
    !isTranslation &&
    !message.pending &&
    !!message.content.trim() &&
    isPidatoResponse(message.content) &&
    !!onRegeneratePidato;

  const canPlayTTS =
    !isUser &&
    !message.pending &&
    !!message.content.trim() &&
    !!ttsState?.isSupported;

  if (isUser) {
    // In the translation panel, hide the auto-generated translation prompt
    // so the user only sees the AI-generated English speech draft.
    if (isTranslation && message.content.startsWith("Terjemahkan draf pidato")) {
      return null;
    }
    return (
      <div className="flex w-full justify-end">
        <div className="max-w-[85%] rounded-2xl rounded-br-sm bg-black px-4 py-3 text-[15px] leading-relaxed text-white">
          <p className="whitespace-pre-wrap">{message.content}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex w-full justify-start">
      <div className="w-full max-w-full rounded-2xl rounded-bl-sm border border-black/15 bg-white px-4 py-3">
        {message.fallbackNote && (
          <div className="mb-3 flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs leading-relaxed text-amber-800">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-600" strokeWidth={2} />
            <span>
              {renderFallbackNote(message.fallbackNote)}
            </span>
          </div>
        )}
        {message.reasoning && (
          <div className="mb-2">
            <button
              type="button"
              onClick={() => setShowReasoning((v) => !v)}
              className="flex items-center gap-1 text-xs font-medium text-black/50 hover:text-black"
            >
              {showReasoning ? "Sembunyikan proses berpikir" : "Lihat proses berpikir"}
              <ChevronDown
                className={cn("h-3.5 w-3.5 transition-transform", showReasoning && "rotate-180")}
                strokeWidth={2}
              />
            </button>
            {showReasoning && (
              <pre className="mt-1.5 max-h-32 overflow-y-auto whitespace-pre-wrap rounded-md bg-black/5 px-2.5 py-2 text-[11px] leading-relaxed text-black/50">
                {message.reasoning}
              </pre>
            )}
          </div>
        )}

        {showStatus ? (
          <div className="flex items-center gap-2 py-1">
            <span className="inline-flex items-center gap-1">
              <span className="status-dot inline-block h-1.5 w-1.5 rounded-full bg-black" />
              <span className="status-dot inline-block h-1.5 w-1.5 rounded-full bg-black" />
              <span className="status-dot inline-block h-1.5 w-1.5 rounded-full bg-black" />
            </span>
            <p className="status-pulse text-[15px] font-medium text-black">
              {message.status}
              <span className="cursor-blink" aria-hidden />
            </p>
          </div>
        ) : showCursor ? (
          <p className="text-[15px] text-black/50">
            {isTranslation ? "Versi bahasa Inggris sedang dalam proses" : "Sedang memproses jawaban"}
            <span className="cursor-blink" aria-hidden />
          </p>
        ) : (
          <>
            {message.content && (
              <Markdown content={message.content} />
            )}
          </>
        )}

        {showDurationSelector && (
          <div className="mt-4 border-t border-black/15 pt-3">
            <div className="mb-2 flex items-center gap-1.5 text-sm font-bold">
              <Clock className="h-4 w-4" strokeWidth={2} />
              Ubah Durasi Pidato
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {DURATION_OPTIONS.map((opt) => (
                <button
                  key={opt.label}
                  type="button"
                  onClick={() => onRegeneratePidato?.(opt.instruction)}
                  className="rounded-lg border border-black/20 px-3 py-1.5 text-xs font-medium text-black transition-colors hover:bg-black hover:text-white"
                >
                  {opt.label}
                </button>
              ))}
              <div className="flex items-center gap-1">
                <input
                  type="text"
                  value={customInput}
                  onChange={(e) => setCustomInput(e.target.value)}
                  placeholder="Contoh: 30 menit"
                  className="w-40 rounded-lg border border-black/20 px-2 py-1.5 text-xs text-black outline-none focus:border-black"
                />
                <button
                  type="button"
                  disabled={!customInput.trim()}
                  onClick={() => {
                    const text = customInput.trim();
                    if (text) onRegeneratePidato?.(text);
                  }}
                  className="rounded-lg border border-black/20 px-3 py-1.5 text-xs font-medium text-black transition-colors hover:bg-black hover:text-white disabled:cursor-not-allowed disabled:opacity-30"
                >
                  Kirim
                </button>
              </div>
            </div>
          </div>
        )}

        {message.citations && message.citations.length > 0 && (
          <div className="mt-4 border-t border-black/15 pt-3">
            <p className="mb-2 text-sm font-bold">Sumber Informasi:</p>
            <ul className="space-y-1.5">
              {message.citations.map((c, i) => (
                <li key={`${c.url}-${i}`}>
                  <a
                    href={c.url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex items-start gap-1.5 text-sm underline underline-offset-2 hover:no-underline"
                  >
                    <ExternalLink className="mt-1 h-3.5 w-3.5 shrink-0" strokeWidth={2} />
                    <span>{c.title || c.url}</span>
                  </a>
                </li>
              ))}
            </ul>
          </div>
        )}

        {canPlayTTS && ttsState && onSpeak && (
          <div className="mt-3 border-t border-black/10 pt-2">
            <button
              type="button"
              onClick={() => {
                if (ttsState.isPlayingThis || ttsState.isLoading) {
                  onStop?.();
                } else {
                  onSpeak();
                }
              }}
              className="flex items-center gap-1.5 rounded-lg border border-black/20 bg-white px-3 py-1.5 text-xs font-medium text-black transition-colors hover:bg-black hover:text-white"
              aria-label={ttsState.isPlayingThis ? "Hentikan suara" : "Putar suara"}
            >
              {ttsState.isLoading && ttsState.isPlayingThis ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={2} />
                  Memuat...
                </>
              ) : ttsState.isPlayingThis ? (
                <>
                  <Square className="h-3.5 w-3.5" strokeWidth={2} />
                  Berhenti
                </>
              ) : (
                <>
                  <Volume2 className="h-3.5 w-3.5" strokeWidth={2} />
                  Putar Suara
                </>
              )}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
