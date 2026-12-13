"use client";

import { useCallback, useEffect, useState } from "react";
import { SquareSplitHorizontal, X, Volume2, VolumeX } from "lucide-react";
import { Sidebar } from "@/components/Sidebar";
import { ChatArea } from "@/components/ChatArea";
import { BotTabs } from "@/components/BotTabs";
import { ChatProvider } from "@/context/ChatContext";

const SPLIT_STORAGE_KEY = "ai-voice-conversations-split";

/**
 * Voice input orchestration: the left (main) and right (split) panels are
 * separate ChatProvider trees, so their mic state can't be coordinated via
 * React context. Instead, ChatLayout — the single shared ancestor — owns a
 * cyclic target: off -> left -> right -> off -> ... Both the Option/Alt key
 * and either panel's mic button advance the same cycle.
 */
type VoiceTarget = "off" | "left" | "right";

export function ChatLayout() {
  const [split, setSplit] = useState(false);
  const [autoTTS, setAutoTTS] = useState(true);
  const [voiceTarget, setVoiceTarget] = useState<VoiceTarget>("off");

  const cycleVoice = useCallback(() => {
    setVoiceTarget((prev) => {
      if (prev === "off") return "left";
      if (prev === "left") return split ? "right" : "off";
      return "off";
    });
  }, [split]);

  // If the split panel closes while the right mic is active, turn voice off.
  useEffect(() => {
    if (!split && voiceTarget === "right") setVoiceTarget("off");
  }, [split, voiceTarget]);

  // Auto-open split when a pidato translation is requested.
  useEffect(() => {
    const handler = () => setSplit(true);
    window.addEventListener("ai-voice:open-split", handler);
    return () => window.removeEventListener("ai-voice:open-split", handler);
  }, []);

  // Global keyboard shortcut: press the Option (Alt) key to advance the
  // voice cycle. A single listener here avoids double-triggering both
  // panels when the split view is open.
  useEffect(() => {
    const onGlobalKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Alt" && !e.repeat) {
        e.preventDefault();
        cycleVoice();
      }
    };
    window.addEventListener("keydown", onGlobalKeyDown);
    return () => window.removeEventListener("keydown", onGlobalKeyDown);
  }, [cycleVoice]);

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-white text-black">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex items-center justify-end gap-2 border-b border-black/10 px-3 py-1.5">
          <button
            type="button"
            onClick={() => setAutoTTS((v) => !v)}
            title={autoTTS ? "Matikan Suara AI" : "Aktifkan Suara AI"}
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
              autoTTS
                ? "border-black/20 bg-black text-white hover:bg-black/80"
                : "border-black/20 bg-white text-black hover:bg-black hover:text-white"
            }`}
            aria-label={autoTTS ? "Matikan Suara AI" : "Aktifkan Suara AI"}
          >
            {autoTTS ? (
              <Volume2 className="h-3.5 w-3.5" strokeWidth={2} />
            ) : (
              <VolumeX className="h-3.5 w-3.5" strokeWidth={2} />
            )}
            {autoTTS ? "Matikan Suara AI" : "Aktifkan Suara AI"}
          </button>
          <button
            type="button"
            onClick={() => setSplit((v) => !v)}
            title={split ? "Tutup panel split" : "Buka panel split"}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-black transition-colors hover:bg-black hover:text-white"
            aria-label="Toggle split screen"
          >
            {split ? (
              <X className="h-4 w-4" strokeWidth={2} />
            ) : (
              <SquareSplitHorizontal className="h-4 w-4" strokeWidth={2} />
            )}
          </button>
        </div>
        <BotTabs />
        <div className="flex min-h-0 flex-1">
          <ChatArea autoTTS={autoTTS} voiceActive={voiceTarget === "left"} onVoiceToggle={cycleVoice} />
          {split && (
            <ChatProvider storageKey={SPLIT_STORAGE_KEY} isSplitPanel>
              <div className="flex min-w-0 flex-1 flex-col border-l border-black/15">
                <ChatArea autoTTS={autoTTS} voiceActive={voiceTarget === "right"} onVoiceToggle={cycleVoice} />
              </div>
            </ChatProvider>
          )}
        </div>
      </div>
    </div>
  );
}
