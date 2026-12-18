#!/usr/bin/env python3
"""MuseOS FireGuard v2.0 — CLI, Pre-Deploy Gate, Split-Screen Demo & 3 Agent-Native Gateways.

Gateways served by `--serve`:
  1. GET  /llms.txt      (Agent-Native discovery manifest)
  2. POST /api/scan      (Public zero-auth REST API: <1ms RAM scan)
     POST /api/run       (Public zero-auth REST API: 5-stage scan + remediate + judge)
  3. POST /mcp           (Zero-auth Model Context Protocol JSON-RPC 2.0 server)

CLI Usage:
  python3 main.py --verify --offline         # 5-second zero-API-key full audit
  python3 main.py --live                     # Live Fireworks Nexus multi-model router
  python3 main.py --pre-deploy path/to.py    # CI/CD pre-deploy gate (exit 1 if unsafe)
  python3 main.py --serve --port 8080        # Split-Screen UI + REST + /llms.txt + /mcp
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import socketserver
import sys
from typing import Any, Dict

from sandbox_adapter import verify_in_sandbox
from fireguard_engine import scan_js_ts_in_ram, VERSION, guard_code, run_pipeline

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
SAMPLE_PATH = os.path.join(REPO_ROOT, "samples", "vulnerable_agent.py")
SAMPLE_TS_PATH = os.path.join(REPO_ROOT, "samples", "vulnerable_agent.ts")
WEB_HTML_PATH = os.path.join(REPO_ROOT, "web_demo", "index.html")
LLMS_TXT_PATH = os.path.join(REPO_ROOT, "public", "llms.txt")

MCP_TOOLS = [
    {
        "name": "fireguard_scan",
        "description": "Scan Python source code strictly in RAM (0B-Disk, <1ms) across 10 critical agent security rules (FG-01..FG-10).",
        "inputSchema": {
            "type": "object",
            "properties": {"code": {"type": "string", "description": "Python source code to scan"}},
            "required": ["code"],
        },
    },
    {
        "name": "fireguard_remediate",
        "description": "Run the full 5-stage FireGuard pipeline (RAM scan -> remediate -> AST + re-scan -> independent judge).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Python source code to scan and remediate"},
                "mode": {"type": "string", "enum": ["offline", "live"], "default": "offline"},
            },
            "required": ["code"],
        },
    },
]


def handle_mcp_jsonrpc(req_obj: Dict[str, Any]) -> Dict[str, Any]:
    """Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 handler."""
    req_id = req_obj.get("id")
    method = req_obj.get("method", "")
    params = req_obj.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2025-03-26",
                "serverInfo": {"name": "museos-fireguard-fast", "version": VERSION},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": MCP_TOOLS}}
    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments") or {}
        code = str(args.get("code", ""))
        if not code:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing required argument: 'code'"},
            }
        if name == "fireguard_scan":
            res = guard_code(code, auto_fix=False)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}], "structuredContent": res},
            }
        if name == "fireguard_remediate":
            mode = str(args.get("mode", "offline"))
            res = run_pipeline(code, mode=mode, repo_root=REPO_ROOT)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}], "structuredContent": res},
            }
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_ui(port: int) -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, obj: Dict[str, Any], status: int = 200) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.end_headers()

        def do_GET(self) -> None:
            if self.path == "/" or self.path.startswith("/index.html"):
                with open(WEB_HTML_PATH, "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/llms.txt":
                with open(LLMS_TXT_PATH, "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/health":
                self._send_json({
                    "status": "ok",
                    "version": VERSION,
                    "gateways": ["/llms.txt", "/api/scan", "/api/run", "/mcp"],
                })
            elif self.path == "/api/sample":
                with open(SAMPLE_PATH, "r", encoding="utf-8") as f:
                    self._send_json({"code": f.read()})
            else:
                self._send_json({"error": "Not found"}, status=404)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                body = json.loads(raw_body) if raw_body else {}
            except json.JSONDecodeError:
                self._send_json({"error": "Invalid JSON payload"}, status=400)
                return

            if self.path == "/api/scan":
                code = str(body.get("code", ""))
                self._send_json(guard_code(code, auto_fix=False))
            elif self.path == "/api/run":
                code = str(body.get("code", ""))
                mode = str(body.get("mode", "offline"))
                human_verified = bool(body.get("human_verified", False))
                try:
                    report = run_pipeline(code, mode=mode, repo_root=REPO_ROOT, human_verified=human_verified)
                    self._send_json(report)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=400)
            elif self.path == "/mcp":
                self._send_json(handle_mcp_jsonrpc(body))
            else:
                self._send_json({"error": "Not found"}, status=404)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        print(f"[MuseOS FireGuard v{VERSION}] Live at http://127.0.0.1:{port}")
        print(f"  - Split-Screen UI : http://127.0.0.1:{port}/")
        print(f"  - Agent Manifest  : http://127.0.0.1:{port}/llms.txt")
        print(f"  - Public REST API : POST http://127.0.0.1:{port}/api/scan | /api/run")
        print(f"  - Zero-Auth MCP   : POST http://127.0.0.1:{port}/mcp (JSON-RPC 2.0)")
        httpd.serve_forever()


def main() -> int:
    parser = argparse.ArgumentParser(description=f"MuseOS FireGuard v{VERSION}")
    parser.add_argument("--verify", action="store_true", help="Run full 10-gate verification benchmark")
    parser.add_argument("--verify-js", action="store_true", help="Run sub-ms TypeScript/JavaScript RAM benchmark")
    parser.add_argument("--offline", action="store_true", help="Run zero-API-key deterministic mode")
    parser.add_argument("--live", action="store_true", help="Run live Fireworks Nexus multi-model router")
    parser.add_argument("--pre-deploy", metavar="FILE", help="Pre-deploy gate: exit 1 if any vulnerability is found")
    parser.add_argument("--human-verified", action="store_true", help="Mark Stage 5 ledger record as human-verified")
    parser.add_argument("--serve", action="store_true", help="Launch Split-Screen Web UI + REST + /llms.txt + /mcp")
    parser.add_argument("--port", type=int, default=8080, help="Port for --serve (default: 8080)")
    parser.add_argument("--file", default=SAMPLE_PATH, help="Target Python file to audit")
    args = parser.parse_args()

    if args.serve:
        serve_ui(args.port)
        return 0

    if args.verify_js:
        with open(SAMPLE_TS_PATH, "r", encoding="utf-8") as f:
            ts_code = f.read()
        js_findings, js_ms = scan_js_ts_in_ram(ts_code)
        print(f"=== MuseOS FireGuard v{VERSION} JS/TS Multi-Language Benchmark ===")
        print(f"Target File     : samples/vulnerable_agent.ts")
        print(f"Layer 1 Scan    : {js_ms} ms | {len(js_findings)} vulnerabilities | 0B-Disk RAM")
        for fnd in js_findings:
            print(f"  - [{fnd.rule_id}] Line {fnd.line} ({fnd.severity}): {fnd.title}")
        return 0 if len(js_findings) >= 6 else 1

    if args.pre_deploy:
        with open(args.pre_deploy, "r", encoding="utf-8") as f:
            code_text = f.read()
        if args.pre_deploy.endswith((".ts", ".tsx", ".js", ".jsx")):
            js_findings, js_ms = scan_js_ts_in_ram(code_text)
            if not js_findings:
                print(f"[PRE-DEPLOY PASS] {args.pre_deploy} | 0 findings | {js_ms} ms (0B-Disk RAM)")
                return 0
            print(f"[PRE-DEPLOY BLOCKED] {args.pre_deploy} | {len(js_findings)} JS/TS vulnerabilities detected in {js_ms} ms:")
            for item in js_findings:
                print(f"  - [{item.rule_id}] Line {item.line} ({item.severity}): {item.title}")
            return 1
        res = guard_code(code_text, auto_fix=False)
        if res["safe"]:
            print(f"[PRE-DEPLOY PASS] {args.pre_deploy} | 0 findings | {res['scan_ms']} ms (0B-Disk RAM)")
            return 0
        print(f"[PRE-DEPLOY BLOCKED] {args.pre_deploy} | {len(res['findings'])} vulnerabilities detected in {res['scan_ms']} ms:")
        for item in res["findings"]:
            print(f"  - [{item['rule_id']}] Line {item['line']} ({item['severity']}): {item['title']}")
        return 1

    mode = "live" if args.live else "offline"
    with open(args.file, "r", encoding="utf-8") as f:
        code_text = f.read()

    report = run_pipeline(code_text, mode=mode, repo_root=REPO_ROOT, human_verified=args.human_verified)
    judge = report["judge"]

    print(f"=== MuseOS FireGuard v{VERSION} Verification Report ===")
    print(f"Mode            : {report['mode']} ({report['provider_meta']['model']})")
    print(f"Layer 1 Scan    : {report['scan_ms']} ms | {len(report['findings'])} vulnerabilities | 0B-Disk RAM")
    print(f"Layer 2 Patch   : {report['remediation_ms']} ms")
    print(f"Egress Allowlist: {', '.join(report['egress_allowlist'])}")
    print(f"Stage 3 AST     : {'PASS' if judge['stage3_syntax_ok'] else 'FAIL'}")
    print(f"Stage 3 Re-Scan : {judge['stage3_remaining_vulnerabilities']} remaining ({judge['stage3_rescan_ms']} ms)")
    print(f"Stage 4 Judge   : {judge['stage4_judge_verdict']} ({judge['fixed_count']}/{judge['total_original']} fixed)")
    print(f"Stage 4B Cross  : {judge['stage4_cross_provider_judge']['status']}")
    sb = verify_in_sandbox(report["patched_code"], language="python")
    print(f"Stage 4C Sandbox: {sb['sandbox_status']} ({sb['mode']}, {sb['elapsed_ms']} ms)")
    print("Stage 5 Ledger  : Updated lessons.md & eval_corpus.jsonl")
    return 0 if judge["stage4_judge_verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
