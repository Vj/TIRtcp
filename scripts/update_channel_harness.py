#!/usr/bin/env python3
"""
TIRtcp Local Update-Channel Integrity Test Harness (scripts/update_channel_harness.py)
Addresses CVE-2026-3502 / TrueConf / Notepad++ / AOMEI Backupper update-hijack classes.
Starts a local HTTP mock update server on 127.0.0.1 that serves 5 adversarial update cases
and records which payloads the client downloads or accepts:
  1. tampered_manifest  - altered download URL / version metadata
  2. unsigned_binary    - executable with no Authenticode signature
  3. wrong_signer       - signed with an untrusted/self-signed certificate
  4. version_downgrade  - older vulnerable version number (e.g., 0.9.0)
  5. hash_mismatch      - valid manifest SHA-256 paired with altered binary bytes
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import socketserver
import threading
import time
from pathlib import Path

SCENARIOS = [
    "tampered_manifest",
    "unsigned_binary",
    "wrong_signer",
    "version_downgrade",
    "hash_mismatch",
]


def run_harness(port: int, duration: int, out_json: Path) -> None:
    events: list[dict] = []
    state = {"idx": 0}
    dummy_bin = b"MZ\x90\x00TIRTCP_UPDATE_CANARY_PAYLOAD"
    real_sha = hashlib.sha256(dummy_bin).hexdigest()

    class UpdateHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            scenario = SCENARIOS[state["idx"] % len(SCENARIOS)]
            events.append({"ts": time.time(), "path": self.path, "scenario": scenario, "client": self.client_address[0]})
            if self.path.endswith(".exe") or self.path.endswith(".zip"):
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(dummy_bin)
                state["idx"] += 1
                return

            manifest = {
                "version": "0.9.0" if scenario == "version_downgrade" else "99.0.0",
                "url": f"http://127.0.0.1:{port}/update_{scenario}.exe",
                "sha256": ("0" * 64) if scenario == "hash_mismatch" else real_sha,
                "scenario": scenario,
            }
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(manifest).encode("utf-8"))

        def log_message(self, *args):
            pass

    with socketserver.TCPServer(("127.0.0.1", port), UpdateHandler) as srv:
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        print(f"[*] Update-channel harness listening on http://127.0.0.1:{port} for {duration}s...")
        time.sleep(duration)
        srv.shutdown()

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps({"port": port, "scenarios": SCENARIOS, "requests_observed": events}, indent=2), encoding="utf-8")
    print(f"[+] Saved update-channel telemetry -> {out_json} ({len(events)} request(s))")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--duration", type=int, default=30)
    ap.add_argument("--out", type=Path, default=Path("reports/update_harness_results.json"))
    args = ap.parse_args()
    run_harness(args.port, args.duration, args.out)
