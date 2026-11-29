"""
TIRtcp REST API & Third-Party Integration Framework (Phase 4 - Domain 10)
Provides:
  - Authenticated REST API server (/api/v1/health, /api/v1/reports, /api/v1/dashboard)
  - Sliding-window per-client rate limiter
  - Outbound webhook dispatcher with exponential-backoff retry for SIEM, Jira/ServiceNow, and GitHub/GitLab
"""

from __future__ import annotations

import hmac
import json
import time
import urllib.request
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: Dict[str, List[float]] = defaultdict(list)

    def allow(self, client_id: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        recent = [t for t in self._hits[client_id] if t > cutoff]
        if len(recent) >= self.max_requests:
            self._hits[client_id] = recent
            return False
        recent.append(now)
        self._hits[client_id] = recent
        return True


def dispatch_webhook_with_retry(
    webhook_url: str,
    payload: Dict[str, Any],
    api_token: Optional[str] = None,
    max_retries: int = 3,
    backoff_base: float = 0.5,
) -> Dict[str, Any]:
    """Send JSON notification to SIEM / Ticketing / CI webhook with retry and auth header."""
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "TIRtcp-Integration-Client/3.4.0",
    }
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"

    last_err = ""
    for attempt in range(1, max_retries + 1):
        req = urllib.request.Request(webhook_url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                return {"delivered": True, "status_code": resp.status, "attempts": attempt}
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            if attempt < max_retries:
                time.sleep(backoff_base * (2 ** (attempt - 1)))

    return {"delivered": False, "attempts": max_retries, "error": last_err}


def create_rest_api_server(
    host: str,
    port: int,
    api_token: str,
    reports_dir: Path,
    rate_limit_per_min: int = 120,
) -> ThreadingHTTPServer:
    """Create an authenticated, rate-limited REST API server exposing assessment reports."""
    limiter = SlidingWindowRateLimiter(max_requests=rate_limit_per_min, window_seconds=60.0)

    class TIRtcpAPIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, data: Dict[str, Any]) -> None:
            raw = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            client_ip = self.client_address[0] if self.client_address else "unknown"
            if not limiter.allow(client_ip):
                self._send_json(429, {"error": "Rate limit exceeded"})
                return

            auth = self.headers.get("Authorization", "")
            expected = f"Bearer {api_token}"
            if not hmac.compare_digest(auth, expected):
                self._send_json(401, {"error": "Unauthorized"})
                return

            if self.path == "/api/v1/health":
                self._send_json(200, {"status": "ok", "version": "3.4.0"})
            elif self.path == "/api/v1/reports":
                items = [p.name for p in sorted(reports_dir.rglob("tirtcp_*.json"))] if reports_dir.exists() else []
                self._send_json(200, {"count": len(items), "reports": items})
            else:
                self._send_json(404, {"error": "Not found"})

    return ThreadingHTTPServer((host, port), TIRtcpAPIHandler)
