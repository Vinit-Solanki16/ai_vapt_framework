# Inference Telemetry Audit (Phase 3)

## `pilot-D-3` Token & Request Accounting (`strix_runs/pilot-D-3/run.json`)
- **Provider Requests:** `22` total (`Root Agent`: 10, `Recon & Mapping Agent`: 6, `SQLi Validator (POST /api/search q)`: 5 + 1).
- **Configured vs Effective Turn Limit:** `--max-turns 10` is **per-agent**, not global; spawning 3 sub-agents produced 22 total LLM requests.
- **Token Accounting:**
  - `input_tokens`: `1,244,107` (cumulative sum of `request_usage_entries`, ~57K–62K tokens/request).
  - `cached_tokens`: `704,114` (KV-cache hits across repeated context prefixes).
  - `output_tokens`: `5,786`
  - `total_tokens`: `1,249,893`
  - `cost`: `0.0` USD.
- **Conclusion:** Token counts represent **genuine cumulative usage** across 22 multi-turn agent requests, not double-counting.
