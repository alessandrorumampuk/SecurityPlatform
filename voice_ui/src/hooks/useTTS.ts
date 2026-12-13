"use client";

import { useCallback, useEffect, useRef, useState } from "react";

/**
 * Text-to-Speech with streaming chunk playback:
 * - Indonesian: Piper TTS (neural, on B200) via /api/tts — streamed per sentence
 *   (No fallback. Piper is the only TTS for Indonesian.)
 * - English: Piper TTS via /api/tts, with browser speechSynthesis as fallback
 *
 * The server splits text into sentence-sized chunks and streams each one.
 * The first audio chunk starts playing almost immediately (~1-2s) while
 * subsequent chunks are synthesized in the background.
 */

const INDONESIAN_KEYWORDS = new Set([
  "yang", "dan", "adalah", "untuk", "dengan", "dari", "pada", "ini", "itu",
  "tidak", "akan", "saya", "anda", "kita", "mereka", "ada", "bisa", "juga",
  "lebih", "saat", "sudah", "oleh", "karena", "jika", "sebagai", "seperti",
  "namun", "tetapi", "atau", "dalam", "ke", "di", "para", "tentang",
  "merupakan", "yaitu", "agar", "supaya", "sehingga", "maka", "ketika",
  "setelah", "sebelum", "hingga", "sampai", "tersebut", "demikian",
  "berikut", "selain", "selanjutnya", "sedangkan",
]);

function detectLanguage(text: string): "id-ID" | "en-US" {
  const words = text.toLowerCase().match(/\b[\w-]+\b/g) ?? [];
  if (words.length === 0) return "en-US";
  let idCount = 0;
  for (const w of words) {
    if (INDONESIAN_KEYWORDS.has(w)) idCount++;
  }
  return idCount / words.length > 0.15 ? "id-ID" : "en-US";
}

function pickBrowserVoice(lang: "id-ID" | "en-US"): SpeechSynthesisVoice | null {
  if (typeof window === "undefined" || !window.speechSynthesis) return null;
  const voices = window.speechSynthesis.getVoices();
  if (voices.length === 0) return null;
  const exact = voices.find((v) => v.lang === lang);
  if (exact) return exact;
  const prefix = voices.find((v) => v.lang.startsWith(lang.split("-")[0]));
  return prefix ?? voices[0];
}

function stripMarkdown(text: string): string {
  return text
    .replace(/#{1,6}\s*/g, "")
    .replace(/\*\*(.*?)\*\*/g, "$1")
    .replace(/\*(.*?)\*/g, "$1")
    .replace(/\[(.*?)\]\(.*?\)/g, "$1")
    .replace(/`(.*?)`/g, "$1")
    .replace(/^\s*[-*]\s+/gm, "")
    .replace(/^\s*\d+\.\s+/gm, "")
    .replace(/\n{2,}/g, ". ")
    .replace(/\n/g, " ")
    .trim();
}

interface TTSChunk {
  audio: string;
  format: string;
}

export function useTTS() {
  const [isSpeaking, setIsSpeaking] = useState(false);
  const [isSupported, setIsSupported] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const utteranceRef = useRef<SpeechSynthesisUtterance | null>(null);
  const stoppedRef = useRef(false);
  const queueRef = useRef<TTSChunk[]>([]);
  const playingRef = useRef(false);

  useEffect(() => {
    if (typeof window !== "undefined") {
      const hasSpeech = "speechSynthesis" in window;
      setIsSupported(hasSpeech);
      if (hasSpeech) {
        window.speechSynthesis.getVoices();
        window.speechSynthesis.onvoiceschanged = () => {
          window.speechSynthesis.getVoices();
        };
      }
    }
    return () => {
      stoppedRef.current = true;
      if (audioRef.current) {
        audioRef.current.pause();
        audioRef.current = null;
      }
      if (typeof window !== "undefined" && "speechSynthesis" in window) {
        window.speechSynthesis.cancel();
      }
    };
  }, []);

  const speakBrowser = useCallback((text: string, lang: "id-ID" | "en-US") => {
    if (typeof window === "undefined" || !window.speechSynthesis) return;
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = lang;
    const voice = pickBrowserVoice(lang);
    if (voice) utterance.voice = voice;
    utterance.rate = 1.0;
    utterance.pitch = 1.0;
    utterance.onstart = () => setIsSpeaking(true);
    utterance.onend = () => setIsSpeaking(false);
    utterance.onerror = () => setIsSpeaking(false);
    utteranceRef.current = utterance;
    window.speechSynthesis.speak(utterance);
  }, []);

  /** Plays the next queued audio chunk, then recurses for the next one.
   *  Adds a natural 400ms pause between chunks so sentences don't blend together. */
  const playQueue = useCallback(() => {
    if (stoppedRef.current) {
      playingRef.current = false;
      setIsSpeaking(false);
      return;
    }
    const chunk = queueRef.current.shift();
    if (!chunk) {
      playingRef.current = false;
      setIsSpeaking(false);
      return;
    }

    const startPlayback = () => {
      const mime = chunk.format === "wav" ? "audio/wav" : "audio/mpeg";
      const audio = new Audio(`data:${mime};base64,${chunk.audio}`);
      audioRef.current = audio;
      audio.onplay = () => setIsSpeaking(true);
      audio.onended = () => {
        if (audioRef.current === audio) audioRef.current = null;
        playQueue();
      };
      audio.onerror = () => {
        if (audioRef.current === audio) audioRef.current = null;
        playQueue();
      };
      void audio.play();
    };

    // Small pause between sentences for natural rhythm.
    if (queueRef.current.length > 0 && !stoppedRef.current) {
      setTimeout(() => {
        if (stoppedRef.current) {
          playingRef.current = false;
          setIsSpeaking(false);
          return;
        }
        startPlayback();
      }, 400);
    } else {
      startPlayback();
    }
  }, []);

  const speak = useCallback(async (rawText: string, lang: "id-ID" | "en-US" = "id-ID") => {
    const clean = stripMarkdown(rawText);
    if (!clean) return;

    // Stop any ongoing playback.
    stoppedRef.current = true;
    if (audioRef.current) {
      audioRef.current.pause();
      audioRef.current = null;
    }
    queueRef.current = [];
    playingRef.current = false;
    if (typeof window !== "undefined" && "speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
    setIsSpeaking(false);
    // Small delay to let the old audio stop.
    await new Promise((r) => setTimeout(r, 50));
    stoppedRef.current = false;

    setIsLoading(true);
    try {
      const res = await fetch("/api/tts", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: clean, lang }),
      });

      if (!res.ok || !res.body) throw new Error("TTS API failed");

      const contentType = res.headers.get("Content-Type") ?? "";

      // Non-streaming response (gTTS single or browser fallback).
      if (contentType.includes("application/json")) {
        const data = (await res.json()) as {
          audio: string | null;
          format: string | null;
          engine: string;
        };
        setIsLoading(false);
        if (data.audio && data.format) {
          queueRef.current.push({ audio: data.audio, format: data.format });
          if (!playingRef.current) {
            playingRef.current = true;
            playQueue();
          }
        } else if (data.engine === "browser" && lang.startsWith("en")) {
          speakBrowser(clean, lang);
        }
        return;
      }

      // Streaming NDJSON response (Piper chunks).
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split("\n");
        buffer = lines.pop() ?? "";

        for (const line of lines) {
          if (!line.trim()) continue;
          let event: Record<string, unknown>;
          try {
            event = JSON.parse(line);
          } catch {
            continue;
          }

          if (event.type === "start") {
            setIsLoading(false);
          } else if (event.type === "chunk" && event.audio && event.format) {
            // Add chunk to queue; start playing if not already.
            queueRef.current.push({
              audio: event.audio as string,
              format: event.format as string,
            });
            if (!playingRef.current) {
              playingRef.current = true;
              playQueue();
            }
          } else if (event.type === "done") {
            // Stream complete; remaining chunks will play via queue.
          } else if (event.type === "error") {
            // Skip errored chunk.
          }
        }
      }
    } catch {
      // Fallback to browser TTS only for English.
      // Indonesian has no fallback — Piper TTS is the only engine.
      if (lang.startsWith("en")) {
        speakBrowser(clean, lang);
      }
    } finally {
      setIsLoading(false);
    }
  }, [playQueue, speakBrowser]);

  const stop = useCallback(() => {
    stoppedRef.current = true;
    queueRef.current = [];
    playingRef.current = false;
    if (audioRef.current) {
      audioRef.current.pause();
      audioRef.current = null;
    }
    if (typeof window !== "undefined" && "speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
    setIsSpeaking(false);
    setIsLoading(false);
  }, []);

  return { isSpeaking, isLoading, isSupported, speak, stop };
}
