#!/usr/bin/env bash
# ==============================================================================
# AI-VAPT 3.0 — Local-First Unified Portable Setup Script
# ==============================================================================
# Supports: GitHub Codespaces (4 vCPU / 16 GB RAM / DinD), Linux, Windows WSL2,
# and macOS. Automatically handles Yarn GPG cleanup on Debian/Ubuntu, installs
# missing prerequisites where permitted, and verifies:
#   1. Node.js 20+ dependencies (via package-lock.json) & React production bundle
#   2. Python 3.12+ & uv environment (Local Strix Gateway, port 8000)
#   3. Automatic 0600 local IPC token (.ai_vapt_state/internal_bridge.token)
#   4. Docker daemon & Strix sandbox image preparation (optional --pull-sandbox)
#
# Usage:
#   ./setup.sh                  # Standard local setup
#   ./setup.sh --codespaces     # Codespaces postCreate setup (pulls sandbox if Docker ready)
#   ./setup.sh --pull-sandbox   # Explicitly pull Strix sandbox image when Docker is connected
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

BOLD="\033[1m"
GREEN="\033[0;32m"
YELLOW="\033[1;33m"
RED="\033[0;31m"
CYAN="\033[0;36m"
RESET="\033[0m"

log_info()    { echo -e "${CYAN}[INFO]${RESET} $*"; }
log_success() { echo -e "${GREEN}[OK]${RESET} $*"; }
log_warn()    { echo -e "${YELLOW}[WARN]${RESET} $*"; }
log_error()   { echo -e "${RED}[ERROR]${RESET} $*"; }
log_step()    { echo -e "\n${BOLD}${CYAN}==>${RESET} ${BOLD}$*${RESET}"; }

CODESPACES_MODE=false
PULL_SANDBOX=false
for arg in "$@"; do
    case "$arg" in
        --codespaces)   CODESPACES_MODE=true; PULL_SANDBOX=true ;;
        --pull-sandbox) PULL_SANDBOX=true ;;
    esac
done

run_as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
        sudo "$@"
    else
        return 1
    fi
}

cleanup_broken_yarn_apt_repo() {
    # Remove unused Yarn apt repo entries with expired/broken GPG keys while
    # preserving signature verification for all other apt repositories.
    if [ -d "/etc/apt/sources.list.d" ]; then
        if ls /etc/apt/sources.list.d/yarn*.list /etc/apt/sources.list.d/yarn*.sources >/dev/null 2>&1; then
            log_info "Cleaning up unused Yarn apt repository definition (GPG compatibility fix)..."
            run_as_root rm -f /etc/apt/sources.list.d/yarn*.list /etc/apt/sources.list.d/yarn*.sources || true
        fi
    fi
}

echo -e "${BOLD}==============================================================================${RESET}"
echo -e "${BOLD}   AI-VAPT 3.0 — Local-First Unified Setup & Runtime Verification${RESET}"
echo -e "${BOLD}==============================================================================${RESET}"

# Restore canonical extensionless Dockerfiles from synced Dockerfile.* twins if stripped by an archive exporter
[ ! -f "Dockerfile" ] && [ -f "Dockerfile.console" ] && cp Dockerfile.console Dockerfile || true
[ ! -f ".devcontainer/Dockerfile" ] && [ -f ".devcontainer/Dockerfile.codespaces" ] && cp .devcontainer/Dockerfile.codespaces .devcontainer/Dockerfile || true
[ ! -f "containers/Dockerfile" ] && [ -f "containers/Dockerfile.sandbox" ] && cp containers/Dockerfile.sandbox containers/Dockerfile || true

# 1. Detect Environment & Ensure Base Prerequisites
log_step "1. Detecting Host Environment & Verifying Prerequisites..."
OS_TYPE="$(uname -s)"
ARCH_TYPE="$(uname -m)"
ENV_KIND="Linux"
if [ -n "${CODESPACES:-}" ] || [ -d "/workspaces" ] || [ "$CODESPACES_MODE" = true ]; then
    ENV_KIND="GitHub Codespaces"
elif [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi microsoft /proc/version 2>/dev/null; then
    ENV_KIND="Windows WSL2"
elif [ "$OS_TYPE" = "Darwin" ]; then
    ENV_KIND="macOS"
fi
log_info "Environment: ${ENV_KIND} (${OS_TYPE} ${ARCH_TYPE})"

if command -v apt-get >/dev/null 2>&1; then
    cleanup_broken_yarn_apt_repo
    MISSING_PKGS=()
    for cmd_pkg in "curl:curl" "git:git" "jq:jq"; do
        cmd="${cmd_pkg%%:*}"
        pkg="${cmd_pkg##*:}"
        if ! command -v "$cmd" >/dev/null 2>&1; then
            MISSING_PKGS+=("$pkg")
        fi
    done
    if [ "${#MISSING_PKGS[@]}" -gt 0 ]; then
        log_info "Installing missing base prerequisites via apt-get: ${MISSING_PKGS[*]}..."
        if run_as_root apt-get update && run_as_root apt-get install -y --no-install-recommends ca-certificates gnupg "${MISSING_PKGS[@]}"; then
            log_success "Installed base prerequisites: ${MISSING_PKGS[*]}"
        else
            log_warn "Could not auto-install (${MISSING_PKGS[*]}) without root/sudo privileges; continuing with available tools."
        fi
    fi
fi

# 2. Verify Node.js 20+ & Install Unified Console Dependencies
log_step "2. Verifying Node.js 20+ & Installing AI-VAPT 3.0 Console Dependencies..."
NODE_MAJOR=0
if command -v node >/dev/null 2>&1; then
    NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
fi

if [ "$NODE_MAJOR" -lt 20 ] && command -v apt-get >/dev/null 2>&1; then
    log_info "Node.js 20+ not detected; attempting automatic Node.js 22 LTS installation..."
    cleanup_broken_yarn_apt_repo
    if run_as_root bash -c 'mkdir -p /etc/apt/keyrings && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list && apt-get update && apt-get install -y --no-install-recommends nodejs'; then
        NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
    fi
fi

if [ "$NODE_MAJOR" -lt 20 ]; then
    log_error "Node.js 20+ (recommended Node 22 LTS) is required for AI-VAPT 3.0 Operations Console. Install Node.js 22 LTS and re-run ./setup.sh."
    exit 1
fi
NODE_VER="$(node -v)"
log_success "Node.js detected: ${NODE_VER}"

if [ -f "package-lock.json" ]; then
    npm ci
else
    npm install
fi
npm run build
log_success "AI-VAPT 3.0 Operations Console built cleanly (dist/)."

# 3. Verify Python 3.12+ & uv for Local Strix Gateway (Non-fatal if < 3.12)
log_step "3. Checking Python 3.12+ & Local Strix Gateway Environment..."
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"

PYTHON_BIN=""
for cmd in python3.12 python3.13 python3 python; do
    if command -v "$cmd" >/dev/null 2>&1; then
        VER_STR=$("$cmd" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || true)
        MAJOR=$(echo "$VER_STR" | cut -d. -f1)
        MINOR=$(echo "$VER_STR" | cut -d. -f2)
        if [ -n "$MAJOR" ] && [ -n "$MINOR" ] && [ "$MAJOR" -eq 3 ] && [ "$MINOR" -ge 12 ]; then
            PYTHON_BIN="$cmd"
            break
        fi
    fi
done

PYTHON_READY=false
if [ -n "$PYTHON_BIN" ]; then
    log_success "Compatible Python detected: $("$PYTHON_BIN" --version 2>&1)"
    if ! command -v uv >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
        log_info "Installing uv package manager..."
        curl -LsSf https://astral.sh/uv/install.sh | sh || log_warn "uv installation failed; falling back to venv/pip."
        export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
    fi
    if command -v uv >/dev/null 2>&1; then
        if [ -f "uv.lock" ]; then
            uv sync --frozen --link-mode=copy
        elif [ -f "requirements.lock" ]; then
            log_info "Syncing Python 3.12+ environment from pinned requirements.lock..."
            uv venv .venv --python "$PYTHON_BIN" --allow-existing
            uv pip install --python .venv/bin/python -r requirements.lock
            uv pip install --python .venv/bin/python --no-deps -e .
        else
            log_info "Resolving and syncing Python 3.12+ environment into .venv..."
            uv sync --link-mode=copy
        fi
    else
        if [ ! -d ".venv" ]; then
            "$PYTHON_BIN" -m venv .venv
        fi
        .venv/bin/python -m pip install --upgrade pip
        if [ -f "requirements.lock" ]; then
            .venv/bin/python -m pip install -r requirements.lock
            .venv/bin/python -m pip install --no-deps -e .
        else
            .venv/bin/python -m pip install -e .
        fi
    fi
    PYTHON_READY=true
    log_success "Local Python Strix Gateway dependencies ready in .venv."
else
    log_warn "Python 3.12+ not detected on this host."
    log_info "AI-VAPT 3.0 Operations Console & static security engines (port 3000) are ready."
    log_info "Install Python 3.12+ (or open in GitHub Codespaces) to enable the local Python Strix Gateway."
fi

# 4. Runtime Directories, .env & Automatic Local IPC Token
log_step "4. Preparing Runtime Directories, .env & Local Internal Auth..."
mkdir -p strix_runs .run logs .ai_vapt_state
chmod 700 .ai_vapt_state 2>/dev/null || true
if [ ! -f ".env" ] && [ -f ".env.example" ]; then
    cp .env.example .env
    chmod 600 .env 2>/dev/null || true
    log_success "Created .env from .env.example (trusted local single-user mode on 127.0.0.1; no commercial Strix API key required)."
else
    log_info "Preserving existing .env configuration."
fi

TOKEN_FILE="$SCRIPT_DIR/.ai_vapt_state/internal_bridge.token"
if [ ! -s "$TOKEN_FILE" ]; then
    node -e 'const c=require("node:crypto"),fs=require("node:fs");fs.writeFileSync(process.argv[1],c.randomBytes(32).toString("hex")+"\n",{mode:0o600});' "$TOKEN_FILE"
    chmod 600 "$TOKEN_FILE" 2>/dev/null || true
    log_success "Provisioned 0600 local IPC auth token (.ai_vapt_state/internal_bridge.token)."
else
    log_info "Existing local IPC auth token preserved."
fi

# 5. Docker Daemon & Sandbox Image Check / Preparation
log_step "5. Checking Docker Daemon & Strix Sandbox Image..."
DOCKER_OK=false
SANDBOX_READY=false
SANDBOX_IMG="${STRIX_IMAGE:-ghcr.io/usestrix/strix-sandbox:1.3.0}"
if command -v docker >/dev/null 2>&1 && docker info --format '{{.ServerVersion}}' >/dev/null 2>&1; then
    DOCKER_OK=true
    log_success "Docker daemon connected."
    if docker image inspect "$SANDBOX_IMG" >/dev/null 2>&1; then
        SANDBOX_READY=true
        log_success "Sandbox image present: ${SANDBOX_IMG}"
    elif [ "$PULL_SANDBOX" = true ]; then
        log_info "Pulling Strix sandbox image (${SANDBOX_IMG})..."
        if docker pull "$SANDBOX_IMG"; then
            SANDBOX_READY=true
            log_success "Sandbox image ready: ${SANDBOX_IMG}"
        else
            log_warn "Could not pull ${SANDBOX_IMG} right now. Lightweight Web VAPT and static analyzers remain available."
        fi
    else
        log_warn "Sandbox image missing locally: ${SANDBOX_IMG} (run './setup.sh --pull-sandbox' or 'docker pull ${SANDBOX_IMG}')."
    fi
else
    log_warn "Docker daemon not connected. Autonomous Docker Web VAPT will remain honestly gated until Docker is available."
fi

DETECTED_CLI_TOOLS=()
for tool in agy readelf strings semgrep trivy bandit gitleaks nuclei subfinder ffuf nmap sqlmap katana zap.sh; do
    if command -v "$tool" >/dev/null 2>&1; then
        DETECTED_CLI_TOOLS+=("$tool")
    fi
done

echo -e "\n${BOLD}==============================================================================${RESET}"
echo -e "${BOLD}                       AI-VAPT 3.0 SETUP SUMMARY                              ${RESET}"
echo -e "${BOLD}==============================================================================${RESET}"
echo -e "• Operations Console (3000): ${GREEN}Ready${RESET} (${NODE_VER})"
echo -e "• Local Strix Gateway (8000):$([ "$PYTHON_READY" = true ] && echo -e " ${GREEN}Ready${RESET}" || echo -e " ${YELLOW}Skipped (requires Python 3.12+)${RESET}")"
echo -e "• Docker Sandbox Runtime:    $([ "$SANDBOX_READY" = true ] && echo -e "${GREEN}Ready (${SANDBOX_IMG})${RESET}" || ([ "$DOCKER_OK" = true ] && echo -e "${YELLOW}Docker connected · sandbox not pulled${RESET}" || echo -e "${YELLOW}Unavailable${RESET}"))"
echo -e "• Local Security CLI Tools:  ${CYAN}${DETECTED_CLI_TOOLS[*]:-none detected (built-in deterministic analyzers active)}${RESET}"
echo -e "• Juice Shop Lab Port:       ${CYAN}3001${RESET} (non-conflicting with Console port 3000)"
echo -e "• Security Default:          ${GREEN}Trusted Local Single-User Mode (127.0.0.1 bind · Optional Auth in Settings)${RESET}"
echo -e "\nNext Steps:"
echo -e "  1. Start Platform:  ${GREEN}./ai-vapt.sh start${RESET}"
echo -e "  2. Open Console:    ${CYAN}http://127.0.0.1:3000/${RESET}"
echo -e "  3. Optional Lab:    ${CYAN}./juice-shop.sh start${RESET} (http://127.0.0.1:3001/)"
echo -e "  4. Check Status:    ${CYAN}./ai-vapt.sh status${RESET}"
echo -e "  5. Stop Platform:   ${YELLOW}./ai-vapt.sh stop${RESET}"
echo -e "${BOLD}==============================================================================${RESET}\n"
