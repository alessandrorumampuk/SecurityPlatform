"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Send, Mic, MicOff, Square, Upload, FileText, X, Loader2 } from "lucide-react";
import { useChat } from "@/context/ChatContext";
import { useSpeechRecognition } from "@/hooks/useSpeechRecognition";
import { cn } from "@/lib/utils";

interface ChatInputProps {
  /** Whether this panel's mic should currently be listening (orchestrated by ChatLayout). */
  active?: boolean;
  /** Advances the shared left/right voice cycle. */
  onMicClick?: () => void;
}

export function ChatInput({ active = false, onMicClick }: ChatInputProps) {
  const { sendMessage, isStreaming, stopStreaming, documentContext, uploadDocument, clearDocument, isUploading } = useChat();
  const [value, setValue] = useState("");
  const baseRef = useRef("");
  const valueRef = useRef("");
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const autoSubmitTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    valueRef.current = value;
  }, [value]);

  const handleSpeechResult = useCallback((transcript: string, isFinal: boolean) => {
    // Interim results replace the tail; final results are committed to the base.
    const separator = baseRef.current && !baseRef.current.endsWith(" ") ? " " : "";
    const next = `${baseRef.current}${separator}${transcript}`;
    setValue(next);
    if (isFinal) baseRef.current = next;
  }, []);

  const submit = useCallback(() => {
    if (!value.trim() || isStreaming) return;
    void sendMessage(value);
    setValue("");
    baseRef.current = "";
  }, [value, isStreaming, sendMessage]);

  // Submit triggered by voice auto-submit.
  const voiceSubmit = useCallback(() => {
    if (!value.trim() || isStreaming) return;
    void sendMessage(value);
    setValue("");
    baseRef.current = "";
  }, [value, isStreaming, sendMessage]);

  const handleFileSelect = useCallback(async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    await uploadDocument(file);
    // Reset input so the same file can be selected again.
    if (fileInputRef.current) fileInputRef.current.value = "";
  }, [uploadDocument]);

  // Keep a ref to the latest submit so the auto-submit timer always calls the
  // version with the most up-to-date `value`.
  const submitRef = useRef(submit);
  submitRef.current = submit;

  const clearAutoSubmitTimer = useCallback(() => {
    if (autoSubmitTimerRef.current) {
      clearTimeout(autoSubmitTimerRef.current);
      autoSubmitTimerRef.current = null;
    }
  }, []);

  const voiceSubmitRef = useRef(voiceSubmit);
  voiceSubmitRef.current = voiceSubmit;

  const { isListening, isSupported, start, stop } = useSpeechRecognition({
    lang: "id-ID",
    onResult: handleSpeechResult,
    onEnd: () => {
      clearAutoSubmitTimer();
      autoSubmitTimerRef.current = setTimeout(() => {
        voiceSubmitRef.current();
      }, 1000);
    },
  });

  // Notify other components when voice input starts/stops.
  useEffect(() => {
    if (isListening) {
      window.dispatchEvent(new CustomEvent("ai-voice:voice-started"));
    } else {
      window.dispatchEvent(new CustomEvent("ai-voice:voice-ended"));
    }
  }, [isListening]);

  // Clean up any pending timer on unmount.
  useEffect(() => clearAutoSubmitTimer, [clearAutoSubmitTimer]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      clearAutoSubmitTimer();
      submit();
    }
  };

  // React to the shared voice cycle (driven by the Option key or either
  // panel's mic button, orchestrated in ChatLayout): start listening when
  // this panel becomes the active target, stop when it's no longer active.
  const prevActiveRef = useRef(false);
  useEffect(() => {
    if (active === prevActiveRef.current) return;
    prevActiveRef.current = active;
    if (active) {
      clearAutoSubmitTimer();
      baseRef.current = valueRef.current;
      start();
    } else {
      stop();
    }
  }, [active, start, stop, clearAutoSubmitTimer]);

  return (
    <div className="border-t border-black/15 bg-white p-3 sm:p-4">
      {documentContext && (
        <div className="mx-auto mb-2 flex max-w-3xl items-center gap-2 rounded-xl border border-black/20 bg-black/[0.02] px-3 py-2">
          <FileText className="h-4 w-4 shrink-0 text-black/70" strokeWidth={2} />
          <span className="flex-1 truncate text-sm text-black/80">
            {documentContext.fileName}
            <span className="ml-2 rounded bg-black/10 px-1.5 py-0.5 text-[10px] font-bold uppercase text-black/60">
              {documentContext.mode === "lc" ? "Full Context" : "RAG"}
            </span>
            <span className="ml-1 text-xs text-black/40">
              {documentContext.mode === "rag" ? `${documentContext.chunkCount} chunks` : `${documentContext.tokenCount.toLocaleString()} tokens`}
            </span>
          </span>
          <button
            type="button"
            onClick={clearDocument}
            className="rounded-lg p-1 text-black/50 transition-colors hover:bg-black/10 hover:text-black"
            aria-label="Hapus dokumen"
          >
            <X className="h-4 w-4" strokeWidth={2} />
          </button>
        </div>
      )}
      <div className="mx-auto flex max-w-3xl items-end gap-2 rounded-2xl border-2 border-black p-2">
        <button
          type="button"
          onClick={onMicClick}
          disabled={!isSupported}
          title={
            !isSupported
              ? "Fitur suara hanya tersedia di browser Chrome atau Edge"
              : isListening
              ? "Berhenti merekam"
              : "Bicara"
          }
          className={cn(
            "flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-black/20 transition-colors",
            isListening
              ? "animate-pulse bg-black text-white"
              : "bg-white text-black hover:bg-black hover:text-white",
            !isSupported && "cursor-not-allowed opacity-40 hover:bg-white hover:text-black"
          )}
          aria-label="Tombol suara"
        >
          {isSupported ? (
            <Mic className="h-5 w-5" strokeWidth={2} />
          ) : (
            <MicOff className="h-5 w-5" strokeWidth={2} />
          )}
        </button>

        <input
          ref={fileInputRef}
          type="file"
          accept=".pdf,.md,.txt"
          onChange={handleFileSelect}
          className="hidden"
        />
        <button
          type="button"
          onClick={() => fileInputRef.current?.click()}
          disabled={isUploading}
          title="Upload dokumen (PDF, Markdown, TXT)"
          className={cn(
            "flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-black/20 transition-colors",
            documentContext
              ? "bg-black text-white"
              : "bg-white text-black hover:bg-black hover:text-white",
            isUploading && "cursor-not-allowed opacity-40"
          )}
          aria-label="Upload dokumen"
        >
          {isUploading ? (
            <Loader2 className="h-5 w-5 animate-spin" strokeWidth={2} />
          ) : (
            <Upload className="h-5 w-5" strokeWidth={2} />
          )}
        </button>

        <textarea
          ref={textareaRef}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          onKeyDown={handleKeyDown}
          rows={1}
          placeholder={isListening ? "Silakan berbicara..." : "Tulis pertanyaan Anda di sini..."}
          className="max-h-40 min-h-[48px] flex-1 resize-none bg-white px-2 py-3 text-base text-black outline-none placeholder:text-black/40"
        />

        {isStreaming ? (
          <button
            type="button"
            onClick={stopStreaming}
            className="flex h-12 shrink-0 items-center gap-2 rounded-xl border border-black/20 bg-black px-4 text-sm font-semibold text-white transition-colors hover:bg-black/80"
            aria-label="Hentikan"
          >
            <Square className="h-4 w-4" strokeWidth={2} />
            Berhenti
          </button>
        ) : (
          <button
            type="button"
            onClick={submit}
            disabled={!value.trim()}
            className="flex h-12 shrink-0 items-center gap-2 rounded-xl border border-black/20 bg-black px-4 text-sm font-semibold text-white transition-colors hover:bg-black/80 disabled:cursor-not-allowed disabled:opacity-30"
            aria-label="Kirim pesan"
          >
            <Send className="h-4 w-4" strokeWidth={2} />
            Kirim
          </button>
        )}
      </div>
      {isListening && null}
    </div>
  );
}
