# Installation and Demonstration Guide

```bash
# 1. Start isolated Juice Shop lab
docker run -d --name research-juice-shop -p 127.0.0.1:3000:3000 \
  bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4

# 2. Verify environment & correctness gates
uv run python research/harness/run_research.py preflight
uv run pytest research/tests/test_phase_b_gates.py -v

# 3. Run bounded scan against local lab
STRIX_LLM="openai/kaggle-model" LLM_API_KEY="kaggle-local" \
OPENAI_BASE_URL="https://grill-police-serving-developer.trycloudflare.com/v1" \
uv run strix -n -t http://127.0.0.1:3000 --scan-mode quick --max-turns 10 --run-name demo
```
