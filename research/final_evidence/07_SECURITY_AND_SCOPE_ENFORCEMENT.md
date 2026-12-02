# Security and Scope Enforcement

- **Scope Validation:** `strix/core/safety/scope_validator.py`, `strix/core/decision_engine/engine.py:is_candidate_in_scope`, `strix/interface/url_safety.py`.
- **Credential Protection:** `strix/report/evidence.py:redact_jwt_tokens`, `strix/llm/cloud_provider.py:_redact_secrets`.
- **Container Isolation:** `strix/runtime/` isolates tool execution inside `ghcr.io/usestrix/strix-sandbox@sha256:f6906c3114e504fd1a218fcf028d7a0e46851118403a438b63956de6ea7c4331`. Lab target `bkimminich/juice-shop@sha256:42843723a7bf4246aa5d63c324978b17ef296ac78434aeddd34c427bfb5853f4` bound strictly to `127.0.0.1:3000`.
