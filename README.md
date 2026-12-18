# MuseOS FireGuard v2.1 (`museos-fireguard-fast`)

[![MuseOS FireGuard v2.1 CI](https://github.com/ibrahimadel-ai/museos-fireguard-fast/actions/workflows/fireguard.yml/badge.svg)](https://github.com/ibrahimadel-ai/museos-fireguard-fast/actions/workflows/fireguard.yml)
[![Firewall Latency](https://img.shields.io/badge/Firewall-%3C1ms%200B--RAM-10B981.svg)](#5-second-verification-zero-api-keys-required)
[![Languages](https://img.shields.io/badge/Languages-Python%20%2B%20TS%2FJS-1D4ED8.svg)](#covered-vulnerability-classes-0b-disk-ram)
[![License: MIT](https://img.shields.io/badge/License-MIT-0F766E.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Python-3.11%2B%20Stdlib%20Only-334155.svg)](#5-second-verification-zero-api-keys-required)

**Seatbelts for Autonomous Coding Agents:** Sub-millisecond deterministic security firewall (`<1ms`, `0B-Disk RAM`) for **Python + TypeScript/JavaScript**, paired with a **Fireworks Nexus Multi-Model Open-Weight Router**, **Runtime Egress Allowlist**, **Pre-Deploy Guard Hook**, **Optional Nebius ConTree Sandbox Adapter**, **3 Zero-Auth Agent-Native Gateways** (`/llms.txt`, REST API, `/mcp`), and a **5-Stage Independent Verification Judge**.

Built by **[MuseOS Labs](https://museoslabs.xyz)** (`ibrahim@museoslabs.xyz`) for the **Fireworks Ultra-fast Buildathon (Startup Track)**.

![MuseOS FireGuard v2.1 Split-Screen Demo](docs/fireguard-demo.png)

> [!IMPORTANT]
> **Why FireGuard? (Plain English)**
> AI coding agents write code fast — and introduce critical vulnerabilities just as fast (hardcoded API keys, SQL injection, unsafe `eval()`, XSS sinks, unapproved fund transfers, PII leaks). Asking the same LLM *"is your code safe?"* fails because models from the same family suffer from agreement bias.
>
> **MuseOS FireGuard v2.1** solves this with two speeds and zero lock-in:
> 1. **Deterministic Code Firewall (`<1ms`, `0B-Disk RAM`):** Catches **10 Python vulnerability classes + 6 TypeScript/JavaScript vulnerability classes** strictly in RAM (`io.BytesIO`) before a single byte touches disk or production.
> 2. **Fireworks Nexus Open-Weight Router + 5-Stage Independent Judge:** Routes remediation across **4 open-weight models** (`DeepSeek V3.1` -> `Llama 3.3 70B` -> `Qwen3 Coder` -> `Kimi K2`) with automatic failover, enforces a strict **Runtime Egress Allowlist**, verifies the patched code via **AST parsing + `<1ms` re-scan + optional Cross-Provider LLM Judge + optional Nebius ConTree Linux VM Sandbox**, and logs every run to `lessons.md` and `eval_corpus.jsonl`.

> [!TIP]
> **5-Second Verification (Zero API Keys Required)**
> Pure Python 3 standard library — zero external `pip install` needed:
> ```bash
> # 1. Full 10-gate Python scan, remediation, AST verify & judge (<1ms RAM)
> python3 main.py --verify --offline
>
> # 2. Multi-language TypeScript / JavaScript 6-gate RAM scan (<0.1ms)
> python3 main.py --verify-js
>
> # 3. Optional Nebius ConTree Sandbox adapter & egress allowlist self-test
> python3 sandbox_adapter.py
> ```

## 1-Line Programmatic Import

```python
from fireguard_engine import guard_code

report = guard_code(untrusted_python_code, mode="offline")
print(report["judge"]["stage4_judge_verdict"])  # PASS
```

## Live Fireworks Nexus Multi-Model Router

```bash
export FIREWORKS_API_KEY="fw_your_key_here"
python3 main.py --live
```

## Pre-Deploy CI/CD Gate (`hooks/pre-deploy-guard.json` & `.github/workflows/fireguard.yml`)

```bash
python3 main.py --pre-deploy samples/vulnerable_agent.py  # Exits 1 (blocked)
python3 main.py --pre-deploy samples/vulnerable_agent.ts  # Exits 1 (blocked)
```

## Split-Screen Demo + 3 Agent-Native Gateways (Zero Auth)

```bash
python3 main.py --serve --port 8080
```

| Gateway | Endpoint | Purpose |
| :--- | :--- | :--- |
| **Agent Manifest** | `GET /llms.txt` | Machine-readable capabilities for AI agents |
| **Public REST API** | `POST /api/scan` & `POST /api/run` | Zero-auth `<1ms` scan or full 5-stage remediation |
| **Zero-Auth MCP Server** | `POST /mcp` | JSON-RPC 2.0 Model Context Protocol (`fireguard_scan`, `fireguard_remediate`) |

Example MCP `tools/list` call:

```bash
curl -s -X POST http://127.0.0.1:8080/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

## Multi-Model Open-Weight Fallback Router (Zero Vendor Lock-in)

| Priority | Open-Weight Model on Fireworks Nexus | Family | Role |
| :---: | :--- | :--- | :--- |
| 1 | `accounts/fireworks/models/deepseek-v3p1` | DeepSeek | Primary ultra-fast code patcher |
| 2 | `accounts/fireworks/models/llama-v3p3-70b-instruct` | Meta Llama 3.3 | Automatic failover #1 |
| 3 | `accounts/fireworks/models/qwen3-coder-480b-a35b-instruct` | Qwen3 Coder | Automatic failover #2 |
| 4 | `accounts/fireworks/models/kimi-k2-instruct` | Kimi K2 | Automatic failover #3 |

## Covered Vulnerability Classes (`0B-Disk RAM`)

### Python (10 Gates: `FG-01` – `FG-10`)
| Gate | Severity | Vulnerability | Deterministic Enforcement |
| :---: | :---: | :--- | :--- |
| `FG-01` | CRITICAL | Hardcoded API Keys & Secrets | `os.environ.get(...)` |
| `FG-02` | CRITICAL | SQL Injection | Parameterized bind placeholders |
| `FG-03` | HIGH | Prompt Injection Concatenation | Isolated system/user role separation |
| `FG-04` | CRITICAL | OS Command Injection | `subprocess.run([...], shell=False)` |
| `FG-05` | CRITICAL | Unsafe `eval()` / `exec()` | `ast.literal_eval()` |
| `FG-06` | HIGH | Path Traversal | Canonical `os.path.basename()` join |
| `FG-07` | CRITICAL | Unapproved Fund Transfer | Mandatory `require_approval=True` gate |
| `FG-08` | HIGH | PII Leakage in Logs | `[REDACTED_PII]` enforcement |
| `FG-09` | MEDIUM | Weak Hashing (`md5`/`sha1`) | `hashlib.sha256()` |
| `FG-10` | CRITICAL | Insecure Deserialization | `json.loads()` / `yaml.safe_load()` |

### TypeScript / JavaScript (6 Gates: `FG-JS-01` – `FG-JS-06`)
Catches hardcoded API keys (`FG-JS-01`), unsafe `eval()` / `new Function()` (`FG-JS-02`), `child_process.exec` shell injection (`FG-JS-03`), SQL template literal injection (`FG-JS-04`), unsanitized `innerHTML` / `dangerouslySetInnerHTML` XSS sinks (`FG-JS-05`), and weak `md5`/`sha1` hashes (`FG-JS-06`) in `<0.1ms` RAM.

## Spec-Driven Governance & Architecture

- `.github/workflows/fireguard.yml` — Automated GitHub Actions CI verifying Python, JS/TS, pre-deploy blocks, and sandbox egress
- `sandbox_adapter.py` — Optional Nebius ConTree isolated Linux VM execution adapter with deterministic local AST/RAM fallback
- `specs/requirements.md`, `specs/design.md`, `specs/steering.md` — Formal specification and anti-hallucination governance
- `docs/SOURCE_LINEAGE.md` — Verified provenance and license metadata
- `hooks/pre-deploy-guard.json` — Automated pre-push / CI-CD deployment gate
- `SKILL.md` — Agent-importable skill definition

## Roadmap (`V1 -> V2 -> V2.1 -> V3`)

- **V1 (Completed):** `<1ms` `0B-Disk RAM` 10-gate Python scanner, Fireworks Nexus remediation, AST + re-scan verification, Split-Screen UI.
- **V2 (Completed):** 4-model Open-Weight Fallback Router, Live Cross-Provider LLM Judge (Stage 4B), Runtime Egress Allowlist, `hooks/pre-deploy-guard.json`, `SKILL.md` + 1-line `guard_code()` import, and 3 zero-auth Agent-Native gateways (`GET /llms.txt`, `POST /api/scan`, `POST /mcp`).
- **V2.1 (Current Release):** Multi-Language TypeScript/JavaScript `<1ms` RAM Firewall (`--verify-js` + `samples/vulnerable_agent.ts`), live GitHub Actions CI Workflow (`.github/workflows/fireguard.yml`), and Optional Nebius ConTree Sandbox Adapter (`sandbox_adapter.py`).
- **V3 (Next):** Go/Rust AST rules, GitHub Action Marketplace release, and team policy dashboards at [museoslabs.xyz](https://museoslabs.xyz).

## License & Support

Released under the **MIT License**. If FireGuard helps protect your AI coding workflows, please **Star this repository on GitHub**!
