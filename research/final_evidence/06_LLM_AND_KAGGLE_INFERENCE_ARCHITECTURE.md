# LLM and Kaggle Inference Architecture

**Source:** `strix/llm/cloud_provider.py`, `strix/llm/context_budget.py`, `strix/llm/router.py`, `strix/llm/request_log.py`.

- **Active Cloud Profile (`~/.strix/cli-config.json`, `cloud-54a932`):**
  - `STRIX_LLM_PROVIDER`: `cloud_hosted`
  - `STRIX_LLM`: `openai/kaggle-model` (GGUF format, aliases `kaggle-model`, `kaggle-model-deep`, `kaggle-model-fast`)
  - `context_window`: `131072` (`~/.strix/model-contexts.json`)
  - `LLM_TIMEOUT`: `300`, `streaming`: `true`
- **Verified Endpoint (`https://grill-police-serving-developer.trycloudflare.com/v1`):**
  - `/v1/models`: `200 OK` (`0.885s`)
  - `/v1/chat/completions`: `200 OK` (`1.228s`, `prompt_tokens=15`, `completion_tokens=10`, `cached_tokens=11`).
