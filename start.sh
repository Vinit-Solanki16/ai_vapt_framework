#!/usr/bin/env bash
# AI-VAPT 2.2 — Local-First Everyday Startup Wrapper
# Delegates cleanly to ./ai-vapt.sh start so both Operations Console (3000)
# and Local Python Strix Gateway (8000) start with automatic local IPC auth.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$SCRIPT_DIR/ai-vapt.sh" start "$@"
