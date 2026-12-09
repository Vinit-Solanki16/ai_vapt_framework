#!/usr/bin/env bash
# AI-VAPT 2.2 — Local-First Everyday Shutdown Wrapper
# Delegates cleanly to ./ai-vapt.sh stop so both Operations Console (3000)
# and Local Python Strix Gateway (8000) stop cleanly.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$SCRIPT_DIR/ai-vapt.sh" stop "$@"
