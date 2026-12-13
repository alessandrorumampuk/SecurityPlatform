#!/usr/bin/env python3
"""
Thin LLM client supporting two backends:
  - Ollama native  (http://host:11434 or .../v1) — uses /api/chat with
    think:false so thinking models (qwen3) return answers in `content`.
  - OpenAI-compatible (vLLM etc.) — /v1/chat/completions; falls back to
    `reasoning` field if `content` is empty.
Strips <think>...</think> blocks and provides a JSON extractor.
Graceful: available() returns False when no server is up.
"""

import json
import os
import re
import requests

THINK_RE = re.compile(r"<think>.*?</think>", re.S)


class LLMClient:
    def __init__(self, base_url="http://localhost:11434/v1",
                 model="qwen3:8b", timeout=120, max_tokens=512,
                 api_key=None):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.max_tokens = max_tokens
        # API key for paid OpenAI-compatible endpoints (OpenAI, Gemini, etc).
        # Passed explicitly or read from env — never hardcoded.
        self.api_key = api_key or os.environ.get("LLM_API_KEY")
        # Reasoning models (deepseek-v4.1-flash, o-series) consume part of the
        # completion budget for thinking — allow a larger budget via env.
        if os.environ.get("LLM_MAX_TOKENS"):
            self.max_tokens = int(os.environ["LLM_MAX_TOKENS"])
        # native ollama root (strip trailing /v1 or /api)
        self.ollama = "11434" in self.base_url
        self.root = re.sub(r"/(v1|api)$", "", self.base_url)

    def _headers(self):
        return {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

    def available(self) -> bool:
        try:
            url = f"{self.root}/api/tags" if self.ollama else f"{self.base_url}/models"
            return requests.get(url, headers=self._headers(), timeout=5).status_code == 200
        except Exception:
            return False

    def chat(self, prompt: str, system: str = "", temperature: float = 0.1) -> str:
        msgs = ([{"role": "system", "content": system}] if system else []) + \
               [{"role": "user", "content": prompt}]
        return self.chat_messages(msgs, temperature)

    def chat_messages(self, msgs: list, temperature: float = 0.1) -> str:
        """Multi-turn chat — pass the full message list (agent loops)."""
        if self.ollama:
            r = requests.post(
                f"{self.root}/api/chat",
                json={"model": self.model, "messages": msgs, "think": False,
                      "options": {"temperature": temperature,
                                  "num_predict": self.max_tokens},
                      "stream": False},
                timeout=self.timeout)
            r.raise_for_status()
            content = r.json()["message"]["content"] or ""
        else:
            r = requests.post(
                f"{self.base_url}/chat/completions",
                json={"model": self.model, "messages": msgs,
                      "temperature": temperature,
                      "max_tokens": self.max_tokens, "stream": False},
                headers=self._headers(),
                timeout=self.timeout)
            r.raise_for_status()
            m = r.json()["choices"][0]["message"]
            content = m.get("content") or m.get("reasoning") or ""
        return THINK_RE.sub("", content).strip()

    def ask_json(self, prompt: str, system: str = ""):
        """Ask for JSON; extract first {...} or [...] block from the reply."""
        raw = self.chat(prompt + "\n\nAnswer with JSON only, no prose.", system)
        m = re.search(r"(\{.*\}|\[.*\])", raw, re.S)
        if not m:
            return None
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            return None
