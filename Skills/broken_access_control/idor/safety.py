#!/usr/bin/env python3
"""
safety.py — pre-execution safety checker (XBOW pattern).

Every action an agent wants to take is vetted HERE before it executes.
Scope enforcement happens in code, not in the prompt — an LLM instruction
is a suggestion, this layer is the law. If an action can't be verified as
safe, it doesn't run.

Controls:
  - host scope: only the exact target host is attackable; everything else
    is visit-only at best, and cross-origin API calls are blocked outright
  - method vetting: GET/HEAD/OPTIONS always fine; write methods require
    allow_write; DELETE always requires explicit allow_delete
  - sensitive path blocklist: logout/deauth endpoints (they destroy the
    tester's own session state), anything user-configured
  - rate limiting: minimum interval between requests
  - bounded sequence: hard cap on total requests per solver mission
  - audit log: every vetted action appended as JSONL — the full trail
"""

import json
import time
from urllib.parse import urlparse


class SafetyViolation(Exception):
    pass


class SafetyChecker:
    def __init__(self, target: str, allow_write: bool = False,
                 allow_delete: bool = False, max_requests: int = 200,
                 min_interval: float = 0.05, blocked_paths: tuple = (),
                 log_file: str = "safety_log.jsonl"):
        host = urlparse(target).netloc
        if not host:
            raise ValueError(f"cannot parse host from target: {target}")
        self.allowed_host = host
        self.allow_write = allow_write
        self.allow_delete = allow_delete
        self.max_requests = max_requests
        self.min_interval = min_interval
        # logout ends the attacker's own session — never useful mid-hunt
        self.blocked_paths = tuple(blocked_paths) + ("/logout", "/signout", "/logoff")
        self.log_file = log_file
        self.request_count = 0
        self._last_ts = 0.0

    def vet(self, method: str, url: str) -> tuple[bool, str]:
        """The one gate every request must pass. Returns (allowed, reason)."""
        method = method.upper()
        host = urlparse(url).netloc

        if host != self.allowed_host:
            return self._deny(method, url, f"out of scope: host '{host}' != '{self.allowed_host}'")

        path = urlparse(url).path.lower()
        for bp in self.blocked_paths:
            if bp in path:
                return self._deny(method, url, f"blocked sensitive path: {bp}")

        if method in ("PUT", "POST", "PATCH") and not self.allow_write:
            return self._deny(method, url, f"{method} not allowed (allow_write=False)")

        if method == "DELETE" and not self.allow_delete:
            return self._deny(method, url, "DELETE not allowed (allow_delete=False)")

        if method not in ("GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"):
            return self._deny(method, url, f"unusual method {method}")

        if self.request_count >= self.max_requests:
            return self._deny(method, url, f"bounded sequence exhausted ({self.max_requests} requests)")

        return True, "ok"

    def execute(self, method: str, url: str) -> None:
        """Call AFTER a successful vet, right before the network send.
        Enforces rate limit, counts the request, writes the audit log."""
        elapsed = time.time() - self._last_ts
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last_ts = time.time()
        self.request_count += 1
        self._log({"ts": round(self._last_ts, 3), "method": method.upper(),
                   "url": url, "decision": "executed", "n": self.request_count})

    def checked_request(self, session, method: str, url: str, **kwargs):
        """Convenience: vet + execute + send in one call. Raises
        SafetyViolation when the action is not allowed."""
        ok, reason = self.vet(method, url)
        if not ok:
            self._log({"ts": time.time(), "method": method.upper(), "url": url,
                       "decision": "DENIED", "reason": reason})
            raise SafetyViolation(reason)
        self.execute(method, url)
        return session.request(method, url, timeout=kwargs.pop("timeout", 8), **kwargs)

    def _deny(self, method, url, reason):
        self._log({"ts": time.time(), "method": method.upper(), "url": url,
                   "decision": "DENIED", "reason": reason})
        return False, reason

    def _log(self, entry: dict):
        try:
            with open(self.log_file, "a") as fh:
                fh.write(json.dumps(entry) + "\n")
        except Exception:
            pass  # logging must never break the hunt itself
