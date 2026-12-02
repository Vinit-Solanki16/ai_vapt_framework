# Architecture Diagrams (Mermaid Source)

## 1. System Architecture
```mermaid
flowchart TD
  UI["CLI / FastAPI Web UI (strix/interface)"] --> Runner["Orchestrator (strix/core/runner.py)"]
  Runner -->|"gap1_enabled()"| GAP1["GAP-1 Scoring & Triage (strix/core/triage)"]
  Runner -->|"gap2_enabled()"| GAP2["GAP-2 DecisionEngine (strix/core/decision_engine)"]
  Runner --> LLM["LLM Router & Cloud Provider (strix/llm)"]
  LLM --> Kaggle["Kaggle GGUF Server (131K ctx)"]
  Runner --> Sandbox["Docker Sandbox (strix-sandbox:1.3.0)"]
  Sandbox --> Target["Isolated Lab (Juice Shop 127.0.0.1:3000)"]
  Runner --> Report["Evidence & Reconciliation (strix/report)"]
```

## 2. GAP-2 Bounded Pivot State Machine
```mermaid
stateDiagram-v2
  [*] --> Queued
  Queued --> Active: Dispatch
  Active --> Verified: Authentic Evidence
  Active --> Retry: Failure < pivot_threshold
  Retry --> Active: Re-attempt
  Retry --> Pivoted: Distinct Alternative
  Retry --> Abandoned: Threshold Exhausted
```
