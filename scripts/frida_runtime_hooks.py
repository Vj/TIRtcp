#!/usr/bin/env python3
"""
TIRtcp Frida Runtime Telemetry & Crypto/TLS Validation Hook Harness (scripts/frida_runtime_hooks.py)
Generates a self-contained Frida instrumentation script (and attaches to a target PID/EXE
if frida is installed) to capture runtime evidence for:
  1. TLS Certificate Validation & Pinning checks (CertVerifyCertificateChainPolicy, WinHttpSetOption)
  2. Local Secret Decryption (CryptUnprotectData / DPAPI)
  3. Child Process Execution (CreateProcessW / ShellExecuteW)
  4. Named Pipe Creation (CreateNamedPipeW)
Outputs JSONL compatible with TIRtcp's --frida-log ingestion.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

FRIDA_AGENT_JS = r"""
'use strict';

function emit(eventType, detail) {
    send(JSON.stringify({
        ts: new Date().toISOString(),
        event: eventType,
        detail: detail
    }));
}

// 1. Hook Windows CryptoAPI certificate chain verification
try {
    const crypt32 = Module.findExportByName('crypt32.dll', 'CertVerifyCertificateChainPolicy');
    if (crypt32) {
        Interceptor.attach(crypt32, {
            onEnter: function (args) {
                this.policy = args[0].toInt32();
                this.pStatus = args[3];
            },
            onLeave: function (retval) {
                let err = -1;
                try { err = this.pStatus.add(4).readU32(); } catch (e) {}
                emit('tls_cert_chain_verify', { policy: this.policy, ret: retval.toInt32(), dwError: err });
            }
        });
    }
} catch (e) {}

// 2. Hook WinHTTP security flags (detects SECURITY_FLAG_IGNORE_UNKNOWN_CA / CERT_CN_INVALID)
try {
    const winhttp = Module.findExportByName('winhttp.dll', 'WinHttpSetOption');
    if (winhttp) {
        Interceptor.attach(winhttp, {
            onEnter: function (args) {
                const opt = args[1].toInt32();
                if (opt === 31) { // WINHTTP_OPTION_SECURITY_FLAGS
                    let flags = 0;
                    try { flags = args[2].readU32(); } catch (e) {}
                    emit('winhttp_security_flags', { option: opt, flags_hex: '0x' + flags.toString(16) });
                }
            }
        });
    }
} catch (e) {}

// 3. Hook DPAPI CryptUnprotectData (tracks local secret decryption)
try {
    const unprotect = Module.findExportByName('crypt32.dll', 'CryptUnprotectData');
    if (unprotect) {
        Interceptor.attach(unprotect, {
            onEnter: function (args) {
                emit('dpapi_unprotect_call', { api: 'CryptUnprotectData' });
            }
        });
    }
} catch (e) {}

// 4. Hook CreateProcessW (detects command execution / updater spawns)
try {
    const cpw = Module.findExportByName('kernel32.dll', 'CreateProcessW');
    if (cpw) {
        Interceptor.attach(cpw, {
            onEnter: function (args) {
                let app = '';
                let cmd = '';
                try { if (!args[0].isNull()) app = args[0].readUtf16String(); } catch (e) {}
                try { if (!args[1].isNull()) cmd = args[1].readUtf16String(); } catch (e) {}
                emit('child_process_spawn', { application: app, command_line: cmd });
            }
        });
    }
} catch (e) {}

// 5. Hook CreateNamedPipeW (enumerates runtime Named Pipes created by thick client)
try {
    const cnp = Module.findExportByName('kernel32.dll', 'CreateNamedPipeW');
    if (cnp) {
        Interceptor.attach(cnp, {
            onEnter: function (args) {
                let pipeName = '';
                try { if (!args[0].isNull()) pipeName = args[0].readUtf16String(); } catch (e) {}
                emit('named_pipe_created', { pipe_name: pipeName });
            }
        });
    }
} catch (e) {}
"""


def write_agent_script(agent_out: Path) -> Path:
    agent_out.parent.mkdir(parents=True, exist_ok=True)
    agent_out.write_text(FRIDA_AGENT_JS.strip() + "\n", encoding="utf-8")
    return agent_out


def run_frida_capture(target: str, out_jsonl: Path, agent_out: Path, duration: int) -> int:
    write_agent_script(agent_out)
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)

    try:
        import frida  # type: ignore
    except ImportError:
        print(f"[!] 'frida' Python package not installed. Wrote standalone Frida agent to {agent_out}")
        print(f"    Run manually with: frida -f \"{target}\" -l \"{agent_out}\" --no-pause")
        return 0

    events: list[str] = []
    device = frida.get_local_device()
    pid = int(target) if target.isdigit() else device.spawn([target])
    session = device.attach(pid)
    script = session.create_script(FRIDA_AGENT_JS)

    def on_message(message, _data):
        if message.get("type") == "send" and message.get("payload"):
            events.append(str(message["payload"]))

    script.on("message", on_message)
    script.load()
    if not target.isdigit():
        device.resume(pid)

    print(f"[*] Frida instrumentation active on PID {pid} for {duration}s...")
    time.sleep(duration)
    try:
        session.detach()
    except Exception:
        pass

    out_jsonl.write_text("\n".join(events) + ("\n" if events else ""), encoding="utf-8")
    print(f"[+] Captured {len(events)} runtime telemetry event(s) -> {out_jsonl}")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True, help="Target PID or executable path")
    ap.add_argument("--out", type=Path, default=Path("reports/frida_runtime_trace.jsonl"))
    ap.add_argument("--agent-out", type=Path, default=Path("reports/tirtcp_frida_agent.js"))
    ap.add_argument("--duration", type=int, default=15)
    args = ap.parse_args()
    raise SystemExit(run_frida_capture(args.target, args.out, args.agent_out, args.duration))
