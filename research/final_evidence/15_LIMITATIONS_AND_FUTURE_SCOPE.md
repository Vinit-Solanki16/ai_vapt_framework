# Limitations and Future Scope

1. **Empirical Completeness:** Only 1 live run (`pilot-D-3`) completed; `U, A, B, C` and repeated blocks (`3–5` repeats) remain future work.
2. **Ground Truth:** `research/manifests/ground_truth.csv` (10 cases) is `provisional` pending Dr. Neha Gahlan's independent review.
3. **GAP-1 Zero-Value Quirk:** `calculate_composite_score` treats `0.0` as falsy via `or`, clamping `effective_prob >= 0.05`.
4. **Stream Timeout on Large Prompts:** `250KB` prompts can trigger `120s` `stream_first_event_timeout` on remote Kaggle GGUF tunnels.
