# Performance and Resource Metrics

- **Host Hardware:** 12 CPU cores, 7.6 GiB RAM, 927 GiB disk available (WSL2 Linux 6.18).
- **Kaggle Inference Latency:** `/v1/models` `0.885s`, `/v1/chat/completions` `1.228s` (warm), `120s` `stream_first_event_timeout` on 250KB prompt in `pilot-A`.
- **Token Cost:** `\$0.00` USD across all trials (free Kaggle GGUF endpoint).
- **CPU/RAM per-run sampling:** Not instrumented automatically during `pilot-D-3` (`NA`).
