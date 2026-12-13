"use client";

import { BOTS, useChat } from "@/context/ChatContext";
import { cn } from "@/lib/utils";

export function BotTabs() {
  const { activeBotId, setActiveBotId, activeConversation, newConversation } = useChat();

  // When there is an active conversation its bot is fixed; switching tabs starts
  // a fresh session with the chosen bot.
  const handleSelect = (botId: string) => {
    if (activeConversation && activeConversation.botId !== botId) {
      newConversation(botId);
    } else {
      setActiveBotId(botId);
    }
  };

  return (
    <div className="flex items-stretch border-b border-black">
      {BOTS.map((bot) => {
        const active = bot.id === activeBotId;
        return (
          <button
            key={bot.id}
            type="button"
            onClick={() => handleSelect(bot.id)}
            className={cn(
              "flex flex-col border-r border-black px-5 py-3 text-left transition-colors",
              active ? "bg-black text-white" : "bg-white hover:bg-black/5"
            )}
          >
            <span className="text-sm font-bold uppercase tracking-wide">{bot.name}</span>
            <span
              className={cn(
                "text-[10px] tracking-wide",
                active ? "text-white/70" : "text-black/50"
              )}
            >
              {bot.description}
            </span>
          </button>
        );
      })}
    </div>
  );
}
