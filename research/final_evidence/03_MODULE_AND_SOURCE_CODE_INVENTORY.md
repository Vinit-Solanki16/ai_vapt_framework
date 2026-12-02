# Module and Source Code Inventory

- **Language:** Python >=3.12 (`pyproject.toml`, managed via `uv` and `uv.lock` SHA-256 `0975735ff41af4b3ba9f543f24177983e53be9ebe6f7dbdaafdd4f77094b88a2`).
- **Key Dependencies:** `openai-agents[litellm]>=0.19.0,<0.20`, `openai>=2.45.0,<3`, `litellm>=1.101.0`, `pydantic>=2.11.3`, `fastapi>=0.115.0`, `uvicorn>=0.30.0`, `docker>=7.1.0`, `caido-sdk-client>=0.2.0`, `reportlab>=4.0`, `pypdf>=5.0`, `cryptography>=48.0.1,<49`.
- **Entrypoints:** `strix = "strix.interface.main:main"`, `ai-vapt = "strix.interface.main:main"`.
