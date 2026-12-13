"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import type { Citation, Conversation, ChatMessage, DocumentContext } from "@/types";
import { BOTS, DEFAULT_BOT_ID } from "@/lib/bots";
import {
  loadConversations,
  saveConversations,
  loadConversationsServer,
} from "@/lib/storage";
import { uid } from "@/lib/utils";
import { useModel, type ModelBackend } from "@/context/ModelContext";

/** Detects if the user is asking for a speech draft (pidato). */
function isPidatoRequest(text: string): boolean {
  const lower = text.toLowerCase();
  return (
    lower.includes("pidato") ||
    lower.includes("speech draft") ||
    lower.includes("draft speech") ||
    lower.includes("ceramah") ||
    lower.includes("sambutan")
  );
}

declare global {
  interface Window {
    __pidatoTranslation?: { text: string };
    __pidatoReady?: boolean;
  }
}

interface ChatContextValue {
  conversations: Conversation[];
  activeBotId: string;
  activeConversationId: string | null;
  activeConversation: Conversation | null;
  isStreaming: boolean;
  isUploading: boolean;
  documentContext: DocumentContext | null;
  setActiveBotId: (botId: string) => void;
  selectConversation: (id: string) => void;
  newConversation: (botId?: string) => void;
  deleteConversation: (id: string) => void;
  sendMessage: (content: string) => Promise<void>;
  stopStreaming: () => void;
  translatePidato: (indonesianText: string) => Promise<void>;
  uploadDocument: (file: File) => Promise<void>;
  clearDocument: () => void;
}

const ChatContext = createContext<ChatContextValue | null>(null);

export function ChatProvider({
  children,
  storageKey,
  isSplitPanel = false,
}: {
  children: React.ReactNode;
  storageKey?: string;
  /** Set to true for the right split panel so it auto-translates pidato. */
  isSplitPanel?: boolean;
}) {
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [activeBotId, setActiveBotId] = useState<string>(DEFAULT_BOT_ID);
  const [activeConversationId, setActiveConversationId] = useState<string | null>(null);
  const [isStreaming, setIsStreaming] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [documentContext, setDocumentContext] = useState<DocumentContext | null>(null);

  const { model, setModel } = useModel();
  const abortRef = useRef<AbortController | null>(null);
  const hydrated = useRef(false);

  // Hydrate on mount: load from localStorage immediately (fast cache), then
  // fetch from server-side file storage (durable) and merge. Server data wins
  // if it has more conversations or newer timestamps.
  useEffect(() => {
    // 1. Instant load from localStorage cache.
    const cached = loadConversations(storageKey);
    setConversations(cached);

    // 2. Load from server (durable storage that survives browser data clearing).
    loadConversationsServer(storageKey).then((serverConvs) => {
      if (serverConvs.length === 0) return;
      // Merge: use server data if it has more or newer conversations.
      setConversations((local) => {
        const serverNewest = Math.max(
          ...serverConvs.map((c) => c.updatedAt ?? 0)
        );
        const localNewest = Math.max(...local.map((c) => c.updatedAt ?? 0), 0);
        // Pick whichever source has more conversations; tie-break by newest.
        if (
          serverConvs.length > local.length ||
          (serverConvs.length === local.length && serverNewest > localNewest)
        ) {
          // Update localStorage cache with server data.
          saveConversations(serverConvs, storageKey);
          return serverConvs;
        }
        return local;
      });
    });

    hydrated.current = true;
  }, [storageKey]);

  // Persist on change (after hydration).
  useEffect(() => {
    if (hydrated.current) saveConversations(conversations, storageKey);
  }, [conversations, storageKey]);

  const activeConversation = useMemo(
    () => conversations.find((c) => c.id === activeConversationId) ?? null,
    [conversations, activeConversationId]
  );

  const selectConversation = useCallback((id: string) => {
    setActiveConversationId(id);
    setConversations((prev) => {
      const found = prev.find((c) => c.id === id);
      if (found) setActiveBotId(found.botId);
      return prev;
    });
  }, []);

  const newConversation = useCallback(
    (botId?: string) => {
      const targetBot = botId ?? activeBotId;
      setActiveBotId(targetBot);
      setActiveConversationId(null);
    },
    [activeBotId]
  );

  const deleteConversation = useCallback(
    (id: string) => {
      setConversations((prev) => prev.filter((c) => c.id !== id));
      setActiveConversationId((current) => (current === id ? null : current));
    },
    []
  );

  const stopStreaming = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setIsStreaming(false);
  }, []);

  const patchMessage = useCallback(
    (conversationId: string, messageId: string, patch: Partial<ChatMessage>) => {
      setConversations((prev) =>
        prev.map((c) =>
          c.id !== conversationId
            ? c
            : {
                ...c,
                updatedAt: Date.now(),
                messages: c.messages.map((m) =>
                  m.id === messageId ? { ...m, ...patch } : m
                ),
              }
        )
      );
    },
    []
  );

  const sendMessage = useCallback(
    async (content: string) => {
      const trimmed = content.trim();
      if (!trimmed || isStreaming) return;

      const now = Date.now();
      const userMessage: ChatMessage = {
        id: uid(),
        role: "user",
        content: trimmed,
        createdAt: now,
      };
      const assistantMessage: ChatMessage = {
        id: uid(),
        role: "assistant",
        content: "",
        createdAt: now + 1,
        pending: true,
      };

      let conversationId = activeConversationId;
      const botId = activeBotId;

      if (!conversationId) {
        conversationId = uid();
        const title = trimmed.length > 40 ? `${trimmed.slice(0, 40)}...` : trimmed;
        const conversation: Conversation = {
          id: conversationId,
          botId,
          title,
          messages: [userMessage, assistantMessage],
          createdAt: now,
          updatedAt: now,
        };
        setConversations((prev) => [conversation, ...prev]);
        setActiveConversationId(conversationId);
      } else {
        setConversations((prev) =>
          prev.map((c) =>
            c.id === conversationId
              ? {
                  ...c,
                  updatedAt: now,
                  messages: [...c.messages, userMessage, assistantMessage],
                }
              : c
          )
        );
      }

      // Build the payload from the conversation history (excluding pending assistant).
      const priorMessages =
        conversations.find((c) => c.id === conversationId)?.messages ?? [];
      const apiMessages = [...priorMessages, userMessage]
        .filter((m) => m.role !== "assistant" || m.content)
        .map((m) => ({ role: m.role, content: m.content }));

      const controller = new AbortController();
      abortRef.current = controller;
      setIsStreaming(true);

      let text = "";
      let reasoning = "";
      let citations: Citation[] = [];
      let fallbackNote = "";

      try {
        const res = await fetch("/api/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ botId, messages: apiMessages, documentContext, modelBackend: model }),
          signal: controller.signal,
        });

        if (!res.ok || !res.body) {
          throw new Error(`Request failed (${res.status})`);
        }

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

            switch (event.type) {
              case "model_fallback":
                // The requested backend (e.g. B200) wasn't reachable — the
                // server already switched to the local Macbook backend for
                // this request. Persist the switch so future messages don't
                // keep hitting the broken backend, and surface a visible note.
                setModel(event.backend as ModelBackend);
                fallbackNote = event.message as string;
                patchMessage(conversationId, assistantMessage.id, {
                  fallbackNote,
                  content: text,
                  status: undefined,
                });
                break;
              case "citations":
                citations = event.data as Citation[];
                patchMessage(conversationId, assistantMessage.id, {
                  citations,
                  status: undefined,
                });
                break;
              case "status":
                patchMessage(conversationId, assistantMessage.id, {
                  status: event.message as string,
                  pending: true,
                });
                break;
              case "reasoning":
                reasoning += event.delta as string;
                patchMessage(conversationId, assistantMessage.id, {
                  reasoning,
                  status: undefined,
                });
                break;
              case "text":
                text += event.delta as string;
                patchMessage(conversationId, assistantMessage.id, {
                  fallbackNote: fallbackNote || undefined,
                  content: text,
                  pending: true,
                  status: undefined,
                });
                break;
              case "error":
                text = `Error: ${event.message as string}`;
                patchMessage(conversationId, assistantMessage.id, {
                  fallbackNote: fallbackNote || undefined,
                  content: text,
                  pending: false,
                  status: undefined,
                });
                break;
              default:
                break;
            }
          }
        }
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          text = text || `Error: ${err instanceof Error ? err.message : "request failed"}`;
        }
      } finally {
        patchMessage(conversationId, assistantMessage.id, {
          fallbackNote: fallbackNote || undefined,
          content: text,
          reasoning: reasoning || undefined,
          citations: citations.length ? citations : undefined,
          pending: false,
          status: undefined,
        });
        setIsStreaming(false);
        abortRef.current = null;

        if (isPidatoRequest(trimmed) && text.trim()) {
          // Store the Indonesian text and dispatch two events:
          // 1. open-split: tells ChatLayout to render the right panel
          // 2. pidato-ready: carries the Indonesian text for the right panel to translate
          window.__pidatoTranslation = { text: text.trim() };
          window.dispatchEvent(new CustomEvent("ai-voice:open-split"));
          // Small delay to let the right panel's ChatProvider mount first.
          setTimeout(() => {
            window.dispatchEvent(
              new CustomEvent("ai-voice:pidato-ready", {
                detail: { text: text.trim() },
              })
            );
          }, 300);
        }
      }
    },
    [activeBotId, activeConversationId, conversations, documentContext, isStreaming, model, patchMessage, setModel]
  );

  /** Translates an Indonesian pidato to English via a separate /api/translate call. */
  const translatePidato = useCallback(
    async (indonesianText: string) => {
      const trimmed = indonesianText.trim();
      if (!trimmed) return;

      const now = Date.now();
      const userMessage: ChatMessage = {
        id: uid(),
        role: "user",
        content: "Terjemahkan draf pidato berikut ke bahasa Inggris:",
        createdAt: now,
      };
      const assistantMessage: ChatMessage = {
        id: uid(),
        role: "assistant",
        content: "",
        createdAt: now + 1,
        pending: true,
      };

      const conversationId = uid();
      const conversation: Conversation = {
        id: conversationId,
        botId: activeBotId,
        title: "English Translation",
        messages: [userMessage, assistantMessage],
        createdAt: now,
        updatedAt: now,
      };
      setConversations((prev) => [conversation, ...prev]);
      setActiveConversationId(conversationId);

      // Notify the ChatArea that translation has started (so it can hide the
      // welcome screen and show the "in progress" text).
      window.dispatchEvent(new CustomEvent("ai-voice:translation-started"));

      const controller = new AbortController();
      abortRef.current = controller;
      setIsStreaming(true);

      let text = "";
      let reasoning = "";
      let fallbackNote = "";

      try {
        const res = await fetch("/api/translate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ text: trimmed, modelBackend: model }),
          signal: controller.signal,
        });

        if (!res.ok || !res.body) {
          throw new Error(`Translation failed (${res.status})`);
        }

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
            switch (event.type) {
              case "model_fallback":
                setModel(event.backend as ModelBackend);
                fallbackNote = event.message as string;
                patchMessage(conversationId, assistantMessage.id, {
                  fallbackNote,
                  content: text,
                });
                break;
              case "reasoning":
                reasoning += event.delta as string;
                patchMessage(conversationId, assistantMessage.id, { reasoning });
                break;
              case "text":
                text += event.delta as string;
                patchMessage(conversationId, assistantMessage.id, {
                  fallbackNote: fallbackNote || undefined,
                  content: text,
                  pending: true,
                });
                break;
              case "error":
                text = `Error: ${event.message as string}`;
                patchMessage(conversationId, assistantMessage.id, {
                  fallbackNote: fallbackNote || undefined,
                  content: text,
                  pending: false,
                });
                break;
              default:
                break;
            }
          }
        }
      } catch (err) {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          text = text || `Error: ${err instanceof Error ? err.message : "translation failed"}`;
        }
      } finally {
        patchMessage(conversationId, assistantMessage.id, {
          fallbackNote: fallbackNote || undefined,
          content: text,
          reasoning: reasoning || undefined,
          pending: false,
        });
        setIsStreaming(false);
        abortRef.current = null;
      }
    },
    [activeBotId, isStreaming, model, patchMessage, setModel]
  );

  const uploadDocument = useCallback(async (file: File) => {
    setIsUploading(true);
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await fetch("/api/upload", {
        method: "POST",
        body: formData,
      });
      if (!res.ok) {
        const err = (await res.json()) as { error?: string };
        throw new Error(err.error ?? `Upload failed (${res.status})`);
      }
      const data = (await res.json()) as DocumentContext;
      setDocumentContext(data);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Upload gagal";
      // Show error as a system message in chat.
      const now = Date.now();
      const errorMsg: ChatMessage = {
        id: uid(),
        role: "assistant",
        content: `Error upload: ${message}`,
        createdAt: now,
      };
      const convId = activeConversationId ?? uid();
      if (!activeConversationId) {
        setConversations((prev) => [{
          id: convId,
          botId: activeBotId,
          title: `Upload error: ${file.name}`,
          messages: [errorMsg],
          createdAt: now,
          updatedAt: now,
        }, ...prev]);
        setActiveConversationId(convId);
      } else {
        patchMessage(convId, errorMsg.id, errorMsg);
      }
    } finally {
      setIsUploading(false);
    }
  }, [activeBotId, activeConversationId, patchMessage]);

  const clearDocument = useCallback(() => {
    setDocumentContext(null);
  }, []);

  // Right panel: listen for the pidato-ready event dispatched by the left panel
  // after it finishes generating the Indonesian speech draft.
  const translatePidatoRef = useRef(translatePidato);
  translatePidatoRef.current = translatePidato;

  useEffect(() => {
    if (!isSplitPanel) return;

    // If the left panel already finished before we mounted, handle immediately.
    const handleReady = (e: Event) => {
      const text = (e as CustomEvent<{ text: string }>).detail?.text;
      if (text) {
        // Clear the stored reference.
        delete window.__pidatoTranslation;
        void translatePidatoRef.current(text);
      }
    };

    window.addEventListener("ai-voice:pidato-ready", handleReady);

    // Also handle the case where the event fired before we mounted
    // (i.e., the panel opened after the event was dispatched — use the stored copy).
    const stored = window.__pidatoTranslation;
    if (stored) {
      delete window.__pidatoTranslation;
      // Short delay so the component finishes mounting.
      setTimeout(() => void translatePidatoRef.current(stored.text), 50);
    }

    return () => window.removeEventListener("ai-voice:pidato-ready", handleReady);
  }, [isSplitPanel]);

  const value: ChatContextValue = {
    conversations,
    activeBotId,
    activeConversationId,
    activeConversation,
    isStreaming,
    isUploading,
    documentContext,
    setActiveBotId,
    selectConversation,
    newConversation,
    deleteConversation,
    sendMessage,
    stopStreaming,
    translatePidato,
    uploadDocument,
    clearDocument,
  };

  return <ChatContext.Provider value={value}>{children}</ChatContext.Provider>;
}

export function useChat(): ChatContextValue {
  const ctx = useContext(ChatContext);
  if (!ctx) throw new Error("useChat must be used within a ChatProvider");
  return ctx;
}

export { BOTS };
