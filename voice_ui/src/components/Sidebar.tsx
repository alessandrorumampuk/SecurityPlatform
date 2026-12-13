"use client";

import { useState } from "react";
import { Plus, Trash2, MessageSquare, Settings, Check } from "lucide-react";
import { useChat } from "@/context/ChatContext";
import { useModel, MODEL_LABELS, type ModelBackend } from "@/context/ModelContext";
import { cn } from "@/lib/utils";

const MODEL_OPTIONS: ModelBackend[] = ["glm", "qwen"];

export function Sidebar() {
  const {
    conversations,
    activeConversationId,
    selectConversation,
    newConversation,
    deleteConversation,
  } = useChat();

  const { model, setModel } = useModel();
  const [showSettings, setShowSettings] = useState(false);

  return (
    <aside className="flex h-full w-72 shrink-0 flex-col border-r border-black/15 bg-white">
      <div className="border-b border-black/15 px-4 py-4">
        <h1 className="mb-3 text-base font-bold">Percakapan</h1>
        <button
          type="button"
          onClick={() => newConversation()}
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-black px-3 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-black/80"
          aria-label="Mulai percakapan baru"
        >
          <Plus className="h-4 w-4" strokeWidth={2.5} />
          Tambah Percakapan Baru
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto p-2">
        {conversations.length === 0 ? (
          <p className="px-2 py-6 text-sm leading-relaxed text-black/50">
            <span className="font-bold text-black">Belum ada percakapan.</span><br />Mulailah bertanya kepada AI untuk melihat percakapan di sini.
          </p>
        ) : (
          <ul className="space-y-1">
            {conversations.map((c) => {
              const active = c.id === activeConversationId;
              return (
                <li key={c.id}>
                  <div
                    className={cn(
                      "group flex items-center gap-2 rounded-xl px-3 py-3 transition-colors",
                      active ? "bg-black text-white" : "hover:bg-black/5"
                    )}
                  >
                    <button
                      type="button"
                      onClick={() => selectConversation(c.id)}
                      className="flex min-w-0 flex-1 items-center gap-2 text-left"
                    >
                      <MessageSquare className="h-4 w-4 shrink-0" strokeWidth={2} />
                      <span className="truncate text-sm font-medium">{c.title}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => deleteConversation(c.id)}
                      className={cn(
                        "shrink-0 opacity-0 transition-opacity group-hover:opacity-100",
                        active && "opacity-100"
                      )}
                      aria-label="Hapus percakapan"
                    >
                      <Trash2 className="h-4 w-4" strokeWidth={2} />
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </nav>

      {/* Settings panel — model backend switcher */}
      {showSettings && (
        <div className="border-t border-black/15 p-3">
          <p className="mb-2 px-1 text-xs font-semibold text-black/60">Model AI</p>
          <div className="space-y-1">
            {MODEL_OPTIONS.map((opt) => (
              <button
                key={opt}
                type="button"
                onClick={() => {
                  setModel(opt);
                  setShowSettings(false);
                }}
                className={cn(
                  "flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-sm transition-colors",
                  model === opt
                    ? "bg-black text-white"
                    : "text-black hover:bg-black/5"
                )}
              >
                <span className="font-medium">{MODEL_LABELS[opt]}</span>
                {model === opt && <Check className="h-4 w-4" strokeWidth={2.5} />}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => setShowSettings(false)}
            className="mt-2 w-full rounded-lg px-3 py-1.5 text-xs text-black/50 hover:text-black"
          >
            Tutup
          </button>
        </div>
      )}

      {/* Settings button — bottom left */}
      <div className="border-t border-black/15 p-2">
        <button
          type="button"
          onClick={() => setShowSettings((v) => !v)}
          className={cn(
            "flex w-full items-center gap-2 rounded-xl px-3 py-2.5 text-sm font-medium transition-colors",
            showSettings ? "bg-black text-white" : "text-black hover:bg-black/5"
          )}
          aria-label="Settingan"
        >
          <Settings className="h-4 w-4" strokeWidth={2} />
          Settingan
          <span className="ml-auto text-xs opacity-60">{MODEL_LABELS[model]}</span>
        </button>
      </div>
    </aside>
  );
}
