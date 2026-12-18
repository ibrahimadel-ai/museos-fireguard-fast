# MuseOS FireGuard — Engineering Steering & Red Lines

1. **Zero Secret Leakage:** Never commit real API keys, private credentials, or internal commercial margins.
2. **0B-Disk RAM Guarantee:** Inspected user code buffers must be processed in RAM (`io.BytesIO`) without writing raw customer payloads to disk.
3. **Measure What Was Actually Built:** Stage 3 MUST re-run the deterministic scanner and `ast.parse()` on the remediated code; never trust an LLM's self-reported "fixed" claim.
4. **Independent Repository Isolation:** `museos-fireguard-fast` is a standalone MIT-licensed repository and must never modify frozen competition repositories.
