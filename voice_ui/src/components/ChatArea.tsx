"use client";

import { useEffect, useRef, useState } from "react";
import { useChat } from "@/context/ChatContext";
import { ChatMessage } from "@/components/ChatMessage";
import { ChatInput } from "@/components/ChatInput";
import { useTTS } from "@/hooks/useTTS";

const EXAMPLE_PROMPTS = [
  "Cari berita terbaru tentang ekonomi Indonesia",
];

interface ChatAreaProps {
  autoTTS?: boolean;
  /** Whether this panel's mic should currently be listening (orchestrated by ChatLayout). */
  voiceActive?: boolean;
  /** Advances the shared left/right voice cycle. Called by this panel's mic button. */
  onVoiceToggle?: () => void;
}

export function ChatArea({ autoTTS = true, voiceActive = false, onVoiceToggle }: ChatAreaProps) {
  const { activeConversation, sendMessage, isStreaming } = useChat();
  const bottomRef = useRef<HTMLDivElement>(null);
  const prevMessageCountRef = useRef(0);
  const tts = useTTS();
  const prevLastPendingRef = useRef(false);
  const [playingMessageId, setPlayingMessageId] = useState<string | null>(null);
  const voiceActiveRef = useRef(false);
  const pendingTtsRef = useRef<{ text: string; lang: "id-ID" | "en-US"; messageId: string } | null>(null);

  const messages = activeConversation?.messages ?? [];
  const messageCount = messages.length;

  // Find the original user question that triggered the pidato (for regeneration).
  const pidatoUserMessage = messages.find(
    (m) => m.role === "user" &&
    (/pidato|sambutan|ceramah/i.test(m.content))
  );

  const handleRegeneratePidato = (instruction: string) => {
    if (isStreaming || !pidatoUserMessage) return;
    void sendMessage(`${pidatoUserMessage.content} (${instruction})`);
  };

  // Detect if this panel is in pidato translation mode (English version).
  // True when the active conversation was created by the auto-translation flow.
  const isTranslationMode = activeConversation?.title === "English Translation";

  // Find the last assistant message (for TTS playback).
  const lastAssistant = [...messages].reverse().find((m) => m.role === "assistant");
  const showTTS =
    !!lastAssistant &&
    !lastAssistant.pending &&
    !!lastAssistant.content.trim();

  // Keep a stable ref to tts.speak so event handlers don't need to re-bind.
  const ttsRef = useRef(tts);
  ttsRef.current = tts;

  // --- TTS Sequencing: Indonesian first, then English ---
  // Left panel (ID): dispatch start/end events so the right panel can wait.
  const wasSpeakingRef = useRef(false);
  useEffect(() => {
    if (isTranslationMode) return;
    if (tts.isSpeaking && !wasSpeakingRef.current) {
      wasSpeakingRef.current = true;
      window.dispatchEvent(new CustomEvent("ai-voice:id-tts-started"));
    } else if (!tts.isSpeaking && wasSpeakingRef.current) {
      wasSpeakingRef.current = false;
      window.dispatchEvent(new CustomEvent("ai-voice:id-tts-ended"));
    }
  }, [tts.isSpeaking, isTranslationMode]);

  // Right panel (EN): track ID TTS state; wait for ID to finish before playing EN.
  const idTtsEndedRef = useRef(false);
  const idTtsPlayingRef = useRef(false);
  const pendingEnTextRef = useRef<string | null>(null);

  useEffect(() => {
    if (!isTranslationMode) {
      idTtsEndedRef.current = false;
      idTtsPlayingRef.current = false;
      pendingEnTextRef.current = null;
      return;
    }

    const onStart = () => {
      idTtsPlayingRef.current = true;
      idTtsEndedRef.current = false;
    };
    const onEnd = () => {
      idTtsPlayingRef.current = false;
      idTtsEndedRef.current = true;
      if (pendingEnTextRef.current) {
        void ttsRef.current.speak(pendingEnTextRef.current, "en-US");
        pendingEnTextRef.current = null;
      }
    };
    const onNewPidato = () => {
      idTtsEndedRef.current = false;
      idTtsPlayingRef.current = false;
      pendingEnTextRef.current = null;
    };

    window.addEventListener("ai-voice:id-tts-started", onStart);
    window.addEventListener("ai-voice:id-tts-ended", onEnd);
    window.addEventListener("ai-voice:open-split", onNewPidato);
    return () => {
      window.removeEventListener("ai-voice:id-tts-started", onStart);
      window.removeEventListener("ai-voice:id-tts-ended", onEnd);
      window.removeEventListener("ai-voice:open-split", onNewPidato);
    };
  }, [isTranslationMode]);

  // Track voice input state — delay TTS while voice is active.
  useEffect(() => {
    const onVoiceStarted = () => {
      voiceActiveRef.current = true;
      // Stop any currently playing TTS.
      if (ttsRef.current.isSpeaking || ttsRef.current.isLoading) {
        ttsRef.current.stop();
        setPlayingMessageId(null);
      }
    };
    const onVoiceEnded = () => {
      voiceActiveRef.current = false;
      // Play any TTS that was pending while voice was active.
      if (pendingTtsRef.current) {
        const { text, lang, messageId } = pendingTtsRef.current;
        pendingTtsRef.current = null;
        setPlayingMessageId(messageId);
        void ttsRef.current.speak(text, lang);
      }
    };
    window.addEventListener("ai-voice:voice-started", onVoiceStarted);
    window.addEventListener("ai-voice:voice-ended", onVoiceEnded);
    return () => {
      window.removeEventListener("ai-voice:voice-started", onVoiceStarted);
      window.removeEventListener("ai-voice:voice-ended", onVoiceEnded);
    };
  }, []);

  // Track when TTS stops to clear the playing message ID.
  useEffect(() => {
    if (!tts.isSpeaking && !tts.isLoading) {
      setPlayingMessageId(null);
    }
  }, [tts.isSpeaking, tts.isLoading]);

  // Auto-play TTS only for English (translation mode), not Indonesian.
  useEffect(() => {
    const currentlyPending = lastAssistant?.pending ?? false;
    if (
      autoTTS &&
      isTranslationMode &&
      prevLastPendingRef.current &&
      !currentlyPending &&
      lastAssistant?.content.trim()
    ) {
      // If voice input is active, queue TTS to play after voice ends.
      if (voiceActiveRef.current) {
        pendingTtsRef.current = { text: lastAssistant.content, lang: "en-US", messageId: lastAssistant.id };
      } else if (idTtsPlayingRef.current) {
        pendingEnTextRef.current = lastAssistant.content;
      } else {
        setPlayingMessageId(lastAssistant.id);
        void ttsRef.current.speak(lastAssistant.content, "en-US");
      }
    }
    prevLastPendingRef.current = currentlyPending;
  }, [lastAssistant?.pending, lastAssistant?.content, lastAssistant?.id, autoTTS, isTranslationMode]);

  // Only auto-scroll when a NEW message is added (count increased), not on
  // every streaming content patch. This prevents the page from jumping while
  // the answer is being generated.
  useEffect(() => {
    if (messageCount > prevMessageCountRef.current) {
      bottomRef.current?.scrollIntoView({ behavior: "smooth" });
    }
    prevMessageCountRef.current = messageCount;
  }, [messageCount]);

  return (
    <main className="flex h-full min-w-0 flex-1 flex-col bg-white">
      <div className="flex-1 overflow-y-auto">
        {messages.length === 0 ? (
          <div className="flex h-full items-center justify-center p-6">
            {isTranslationMode ? (
              <p className="text-[15px] text-black/50">
                Versi bahasa Inggris sedang dalam proses<span className="cursor-blink" aria-hidden />
              </p>
            ) : (
              <div className="w-full max-w-xl text-center">
                <h2 className="text-2xl font-bold">Selamat datang</h2>
              <p className="mt-5 text-base leading-relaxed text-black/70">
                <strong className="text-black">Tanyakan apa saja.</strong>
                <br />
                Ketik pertanyaan Anda atau tekan tombol mikrofon lalu berbicara.
              </p>

                <div className="mt-10 space-y-4">
                  <p className="text-sm font-medium text-black/60">Coba tanyakan:</p>
                  {EXAMPLE_PROMPTS.map((prompt) => (
                    <button
                      key={prompt}
                      type="button"
                      disabled={isStreaming}
                      onClick={() => {
                        void sendMessage(prompt);
                      }}
                      className="block w-full rounded-2xl border border-black/20 px-5 py-4 text-left text-base transition-colors hover:border-black hover:bg-black hover:text-white disabled:opacity-50"
                    >
                      {prompt}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="mx-auto flex max-w-3xl flex-col gap-5 p-4 sm:p-6">
            {messages
              .filter((m) => !(isTranslationMode && m.role === "user"))
              .map((m) => (
                <ChatMessage
                  key={m.id}
                  message={m}
                  isTranslation={isTranslationMode}
                  onRegeneratePidato={
                    !isTranslationMode ? handleRegeneratePidato : undefined
                  }
                  ttsState={{
                    isSpeaking: tts.isSpeaking,
                    isLoading: tts.isLoading,
                    isPlayingThis: playingMessageId === m.id,
                    isSupported: tts.isSupported,
                  }}
                  onSpeak={() => {
                    if (m.role === "assistant" && m.content.trim()) {
                      if (voiceActiveRef.current) {
                        pendingTtsRef.current = { text: m.content, lang: isTranslationMode ? "en-US" : "id-ID", messageId: m.id };
                      } else {
                        setPlayingMessageId(m.id);
                        pendingEnTextRef.current = null;
                        void tts.speak(m.content, isTranslationMode ? "en-US" : "id-ID");
                      }
                    }
                  }}
                  onStop={() => {
                    tts.stop();
                    setPlayingMessageId(null);
                  }}
                />
              ))}
            <div ref={bottomRef} />
          </div>
        )}
      </div>

      <ChatInput active={voiceActive} onMicClick={onVoiceToggle} />
    </main>
  );
}
