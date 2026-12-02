# Technical Viva Knowledge Base

1. **Q: How does AI-VAPT differ from upstream Strix (`3fc1ab0f`)?**  
   A: AI-VAPT adds GAP-1 composite scoring (`strix/core/triage/scoring.py`), GAP-2 bounded `DecisionEngine` (`strix/core/decision_engine/engine.py`), SHA-256 evidence integrity (`strix/report/evidence.py`), and `cloud_hosted` / Kaggle GGUF 131K-context support (`strix/llm/cloud_provider.py`).
2. **Q: Why did `pilot-D-3` record 22 LLM requests with `--max-turns 10`?**  
   A: `--max-turns 10` is enforced per agent; `Root Agent` (10), `Recon & Mapping Agent` (6), and `SQLi Validator` (6) totaled 22 requests.
3. **Q: Why did `pilot-A` time out?**  
   A: Turn 9 (`req_bytes=250226`) hit repeated `120s` `stream_first_event_timeout` retries, and the initial harness lacked a `1200s` `os.killpg` wall-clock deadline.
4. **Q: How are ablation configurations `A, B, C, D` enforced?**  
   A: Via `STRIX_GAP1_ENABLED` and `STRIX_GAP2_ENABLED` checked by `gap1_enabled()` and `gap2_enabled()` in `strix/core/runner.py`.
5. **Q: Why are precision/recall/F1 reported as `NA`?**  
   A: Only 1 live run (`pilot-D-3`) completed (`0` findings); comparative ablation runs `U, A, B, C` are not yet executed and `ground_truth.csv` is provisional.
