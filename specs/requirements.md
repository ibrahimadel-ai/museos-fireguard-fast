# MuseOS FireGuard (`museos-fireguard-fast`) — Requirements Specification

## 1. Core Architecture
- **Layer 1 — Deterministic `<1ms` + `0B-Disk RAM` Scanner:** Inspects source code exclusively in RAM (`io.BytesIO` / in-memory buffers) with zero disk writes of inspected payloads, catching 10 critical vulnerability classes in sub-millisecond time.
- **Layer 2 — Ultra-Fast Remediation (`Fireworks Nexus`):** Sends structured vulnerability briefs to Fireworks Nexus (`--live`) for sub-2-second code remediation and test generation, with a full deterministic offline fallback (`--verify --offline`) requiring zero API keys.
- **Layer 3 — 5-Stage Cross-Provider Judge Pipeline:**
  1. Spec-guided brief (`specs/steering.md`)
  2. Patch synthesis (`--live` Fireworks Nexus or `--offline` deterministic engine)
  3. Real measurement verification (`<1ms` re-scan of actual patched code + Python `ast.parse()` syntax validation)
  4. Strict Independent Judge (`PASS` / `REJECT` verification against original vulnerability list)
  5. Cumulative learning ledger (`lessons.md`) + structured dataset export (`eval_corpus.jsonl`)
- **Layer 4 — Split-Screen Interactive Demo:** Zero-dependency browser dashboard (`web_demo/index.html` via `python3 main.py --serve`) showing vulnerable code vs. remediated code with real millisecond telemetry.
