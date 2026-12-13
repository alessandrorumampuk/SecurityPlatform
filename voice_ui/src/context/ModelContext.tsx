"use client";

import { createContext, useCallback, useContext, useEffect, useState } from "react";

/**
 * Which LLM backend the app should route chat requests to.
 * - "glm":  remote GLM 5.2 Vision via LiteLLM gateway (default)
 * - "qwen": local qwen3:8b via Ollama
 */
export type ModelBackend = "glm" | "qwen";

export const MODEL_LABELS: Record<ModelBackend, string> = {
  glm: "DeepSeek B200 (Perlu Internet)",
  qwen: "Macbook (Tanpa Internet)",
};

const STORAGE_KEY = "ai-voice-model-backend";

interface ModelContextValue {
  model: ModelBackend;
  setModel: (m: ModelBackend) => void;
}

const ModelContext = createContext<ModelContextValue | null>(null);

export function ModelProvider({ children }: { children: React.ReactNode }) {
  const [model, setModelState] = useState<ModelBackend>("glm");

  // Hydrate from localStorage on mount.
  useEffect(() => {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === "glm" || stored === "qwen") {
      setModelState(stored);
    }
  }, []);

  const setModel = useCallback((m: ModelBackend) => {
    setModelState(m);
    try {
      localStorage.setItem(STORAGE_KEY, m);
    } catch {
      // Ignore storage errors.
    }
  }, []);

  return (
    <ModelContext.Provider value={{ model, setModel }}>
      {children}
    </ModelContext.Provider>
  );
}

export function useModel(): ModelContextValue {
  const ctx = useContext(ModelContext);
  if (!ctx) throw new Error("useModel must be used within a ModelProvider");
  return ctx;
}
