export type Role = "user" | "assistant" | "system";

export interface Citation {
  title: string;
  url: string;
  snippet: string;
}

export interface ChatMessage {
  id: string;
  role: Role;
  content: string;
  createdAt: number;
  reasoning?: string;
  citations?: Citation[];
  pending?: boolean;
  status?: string;
  fallbackNote?: string;
}

export interface Conversation {
  id: string;
  botId: string;
  title: string;
  messages: ChatMessage[];
  createdAt: number;
  updatedAt: number;
}

export interface Bot {
  id: string;
  name: string;
  description: string;
  systemPrompt: string;
  webSearch: boolean;
  /** Enables SecurityPlatform skill tools (idor_scan, xss_scan, dsb). */
  securityTools?: boolean;
}

/** Shape of a message sent to the /api/chat endpoint. */
export interface ApiMessage {
  role: Role;
  content: string;
}

export type DocumentMode = "lc" | "rag";

export interface DocumentContext {
  documentId: string;
  fileName: string;
  mode: DocumentMode;
  tokenCount: number;
  chunkCount: number;
}
