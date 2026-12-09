#!/usr/bin/env bash
# ==============================================================================
# AI-VAPT 2.0 — Local-First Unified Platform Launcher
# ==============================================================================
# Manages BOTH:
#   1. AI-VAPT 2.0 Operations Console       (Node.js + React, default port 3000)
#   2. Local Python Strix Gateway API       (FastAPI/uvicorn, default port 8000)
# Automatically provisions a 0600 shared internal IPC token so Console <-> Gateway
# communicate securely without any commercial Strix subscription or manual key.
#
# Supported Commands:
#   setup       Verify environment and install Node.js + Python dependencies
#   start       Start the Unified Operations Console and Python Strix Gateway
#   stop        Gracefully stop both services
#   restart     Restart both services
#   status      Inspect both services, health endpoints, and Docker/sandbox runtime
#   logs        Inspect server logs (use --gateway for Python Strix Gateway logs)
#   help        Display command usage
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

BOLD="\033[1m"
GREEN="\033[0;32m"
YELLOW="\033[1;33m"
RED="\033[0;31m"
CYAN="\033[0;36m"
DIM="\033[2m"
RESET="\033[0m"

log_info()    { echo -e "${CYAN}[INFO]${RESET} $*"; }
log_success() { echo -e "${GREEN}[OK]${RESET} $*"; }
log_warn()    { echo -e "${YELLOW}[WARN]${RESET} $*"; }
log_error()   { echo -e "${RED}[ERROR]${RESET} $*"; }
log_step()    { echo -e "\n${BOLD}${CYAN}==>${RESET} ${BOLD}$*${RESET}"; }

RUN_DIR="$SCRIPT_DIR/.run"
LOGS_DIR="$SCRIPT_DIR/logs"
mkdir -p "$RUN_DIR" "$LOGS_DIR" "$SCRIPT_DIR/strix_runs" "$SCRIPT_DIR/.ai_vapt_state"

CONSOLE_PID_FILE="$RUN_DIR/ai-vapt-console.pid"
GATEWAY_PID_FILE="$RUN_DIR/ai-vapt.pid"
LEGACY_PID_FILE="$SCRIPT_DIR/.ai_vapt.pid"

CONSOLE_LOG_FILE="$LOGS_DIR/ai_vapt_console.log"
GATEWAY_LOG_FILE="$LOGS_DIR/ai_vapt_server.log"

DEFAULT_CONSOLE_PORT="3000"
DEFAULT_GATEWAY_HOST="127.0.0.1"
DEFAULT_GATEWAY_PORT="8000"
ENV_FILE="$SCRIPT_DIR/.env"

get_python_bin() {
    local py="$SCRIPT_DIR/.venv/bin/python"
    if [ ! -f "$py" ]; then
        py="$SCRIPT_DIR/.venv/Scripts/python.exe"
    fi
    echo "$py"
}

load_env() {
    local target_env="${1:-$ENV_FILE}"
    if [ -f "$target_env" ]; then
        set -a
        # shellcheck disable=SC1090
        source "$target_env" 2>/dev/null || true
        set +a
    fi
}

ensure_internal_token() {
    if [ -n "${AI_VAPT_INTERNAL_TOKEN:-}" ]; then
        export AI_VAPT_INTERNAL_TOKEN
        return 0
    fi
    local token_file="$SCRIPT_DIR/.ai_vapt_state/internal_bridge.token"
    mkdir -p "$SCRIPT_DIR/.ai_vapt_state"
    chmod 700 "$SCRIPT_DIR/.ai_vapt_state" 2>/dev/null || true
    if [ ! -s "$token_file" ]; then
        if command -v node >/dev/null 2>&1; then
            node -e 'const c=require("node:crypto"),fs=require("node:fs");fs.writeFileSync(process.argv[1],c.randomBytes(32).toString("hex")+"\n",{mode:0o600});' "$token_file"
        elif command -v python3 >/dev/null 2>&1; then
            python3 -c 'import secrets,pathlib,sys; p=pathlib.Path(sys.argv[1]); p.write_text(secrets.token_hex(32)+"\n"); p.chmod(0o600)' "$token_file"
        fi
        chmod 600 "$token_file" 2>/dev/null || true
    fi
    if [ -s "$token_file" ]; then
        AI_VAPT_INTERNAL_TOKEN="$(tr -d '\r\n' < "$token_file")"
        export AI_VAPT_INTERNAL_TOKEN
    fi
}

get_active_console_pid() {
    if [ -f "$CONSOLE_PID_FILE" ]; then
        local pid
        pid=$(cat "$CONSOLE_PID_FILE" 2>/dev/null || true)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            echo "$pid"
            return 0
        fi
    fi
    echo ""
}

get_active_gateway_pid() {
    local pid=""
    if [ -f "$GATEWAY_PID_FILE" ]; then
        pid=$(cat "$GATEWAY_PID_FILE" 2>/dev/null || true)
    elif [ -f "$LEGACY_PID_FILE" ]; then
        pid=$(cat "$LEGACY_PID_FILE" 2>/dev/null || true)
    fi
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        echo "$pid"
        return 0
    fi
    echo ""
}

cleanup_stale_pids() {
    for pf in "$CONSOLE_PID_FILE" "$GATEWAY_PID_FILE" "$LEGACY_PID_FILE"; do
        if [ -f "$pf" ]; then
            local p
            p=$(cat "$pf" 2>/dev/null || true)
            if [ -z "$p" ] || ! kill -0 "$p" 2>/dev/null; then
                rm -f "$pf"
            fi
        fi
    done
}

cmd_setup() {
    log_step "Running AI-VAPT 2.0 Local-First Unified Setup..."
    bash "$SCRIPT_DIR/setup.sh" "$@"
}

start_python_gateway() {
    local gw_host="$1"
    local gw_port="$2"
    local python_bin
    python_bin=$(get_python_bin)

    if [ ! -f "$python_bin" ]; then
        log_warn "Python 3.12+ .venv not found — skipping Python Strix Gateway (port ${gw_port})."
        log_info "Static multi-domain engines on port 3000 remain fully functional. Run './ai-vapt.sh setup' on Python 3.12+ to enable dynamic Web VAPT."
        return 0
    fi

    local existing
    existing=$(get_active_gateway_pid)
    if [ -n "$existing" ]; then
        log_info "Python Strix Gateway already running (PID: ${existing}, port ${gw_port})."
        return 0
    fi

    log_info "Starting Local Python Strix Gateway on ${gw_host}:${gw_port}..."
    setsid env AI_VAPT_INTERNAL_TOKEN="${AI_VAPT_INTERNAL_TOKEN:-}" \
        "$python_bin" -m uvicorn strix.interface.api:app \
        --host "$gw_host" \
        --port "$gw_port" \
        --log-level info \
        < /dev/null > "$GATEWAY_LOG_FILE" 2>&1 &

    local gw_pid=$!
    disown "$gw_pid" 2>/dev/null || true
    echo "$gw_pid" > "$GATEWAY_PID_FILE"
    echo "$gw_pid" > "$LEGACY_PID_FILE"

    for _ in {1..20}; do
        if ! kill -0 "$gw_pid" 2>/dev/null; then
            log_error "Python Strix Gateway exited early; inspect ${GATEWAY_LOG_FILE}."
            tail -n 25 "$GATEWAY_LOG_FILE" 2>/dev/null || true
            rm -f "$GATEWAY_PID_FILE" "$LEGACY_PID_FILE"
            return 1
        fi
        if curl -sf -m 2 "http://127.0.0.1:${gw_port}/health" >/dev/null 2>&1; then
            log_success "Python Strix Gateway online (PID: ${gw_pid}, http://${gw_host}:${gw_port})"
            return 0
        fi
        sleep 0.5
    done
    log_error "Python Strix Gateway (PID: ${gw_pid}) failed health check on port ${gw_port} within 10s."
    tail -n 25 "$GATEWAY_LOG_FILE" 2>/dev/null || true
    kill -TERM "$gw_pid" 2>/dev/null || true
    sleep 0.5
    kill -9 "$gw_pid" 2>/dev/null || true
    rm -f "$GATEWAY_PID_FILE" "$LEGACY_PID_FILE"
    return 1
}

cmd_start() {
    local console_port=""
    local gateway_host=""
    local gateway_port=""
    local run_mode="background"
    local wait_timeout=20
    local custom_env=""
    local skip_gateway=false

    while [[ $# -gt 0 ]]; do
        case "$1" in
            -p|--port)
                console_port="$2"
                shift 2
                ;;
            --gateway-port)
                gateway_port="$2"
                shift 2
                ;;
            -h|--host)
                gateway_host="$2"
                shift 2
                ;;
            -d|--daemon|--background)
                run_mode="background"
                shift
                ;;
            -f|--foreground)
                run_mode="foreground"
                shift
                ;;
            -e|--env-file)
                custom_env="$2"
                shift 2
                ;;
            -w|--wait)
                wait_timeout="$2"
                shift 2
                ;;
            --console-only)
                skip_gateway=true
                shift
                ;;
            *)
                log_warn "Unknown option '$1', ignoring."
                shift
                ;;
        esac
    done

    if [ -n "$custom_env" ]; then
        if [ ! -f "$custom_env" ]; then
            log_error "Custom env file not found: $custom_env"
            exit 1
        fi
        load_env "$custom_env"
    else
        load_env "$ENV_FILE"
    fi

    local target_console_port="${console_port:-${PORT:-$DEFAULT_CONSOLE_PORT}}"
    local target_console_host="${AI_VAPT_HOST:-127.0.0.1}"
    local target_require_auth="${AI_VAPT_REQUIRE_AUTH:-0}"
    local target_gw_host="${gateway_host:-${STRIX_WEB_HOST:-$DEFAULT_GATEWAY_HOST}}"
    local target_gw_port="${gateway_port:-${STRIX_WEB_PORT:-$DEFAULT_GATEWAY_PORT}}"

    if ! command -v node >/dev/null 2>&1; then
        log_error "Node.js 20+ is required to run AI-VAPT 2.0 Unified Console. Run './ai-vapt.sh setup' first."
        exit 1
    fi

    if [ ! -d "$SCRIPT_DIR/node_modules" ]; then
        log_warn "node_modules missing — running npm install..."
        npm install
    fi

    cleanup_stale_pids
    ensure_internal_token

    # 1. Start local Python Strix Gateway when available
    if [ "$skip_gateway" = false ]; then
        if ! start_python_gateway "$target_gw_host" "$target_gw_port"; then
            log_error "Aborting startup because Local Python Strix Gateway failed to start. Fix the error above or pass '--console-only'."
            exit 1
        fi
    fi

    # 2. Start AI-VAPT 2.0 Operations Console
    local existing_console
    existing_console=$(get_active_console_pid)
    if [ -n "$existing_console" ]; then
        log_warn "AI-VAPT 2.0 Operations Console is already running (PID: ${existing_console})."
        echo -e "  Console UI: ${CYAN}http://${target_console_host}:${target_console_port}/${RESET}"
        return 0
    fi

    local node_env="${NODE_ENV:-production}"
    if [ "$node_env" = "production" ] && [ ! -d "$SCRIPT_DIR/dist" ]; then
        log_info "Building production frontend bundle (vite build)..."
        npm run build
    fi

    export PORT="$target_console_port"
    export AI_VAPT_HOST="$target_console_host"
    export AI_VAPT_REQUIRE_AUTH="$target_require_auth"
    export AI_VAPT_PYTHON_GATEWAY_URL="http://127.0.0.1:${target_gw_port}"

    local server_cmd=(npx tsx server.ts)
    if [ "$node_env" = "production" ] && node -e "import('./server/engines/auth.ts')" >/dev/null 2>&1; then
        server_cmd=(node server.ts)
    fi

    log_step "Starting AI-VAPT 2.0 Operations Console on ${target_console_host}:${target_console_port}..."

    if [ "$run_mode" = "foreground" ]; then
        echo "$$" > "$CONSOLE_PID_FILE"
        trap 'rm -f "$CONSOLE_PID_FILE"; exit 0' INT TERM EXIT
        log_info "Running in foreground (NODE_ENV=${node_env}, bind=${target_console_host}). Press Ctrl+C to stop."
        exec env NODE_ENV="$node_env" PORT="$target_console_port" AI_VAPT_HOST="$target_console_host" \
            AI_VAPT_REQUIRE_AUTH="$target_require_auth" AI_VAPT_PYTHON_GATEWAY_URL="$AI_VAPT_PYTHON_GATEWAY_URL" \
            "${server_cmd[@]}"
    else
        setsid env NODE_ENV="$node_env" PORT="$target_console_port" AI_VAPT_HOST="$target_console_host" \
            AI_VAPT_REQUIRE_AUTH="$target_require_auth" AI_VAPT_PYTHON_GATEWAY_URL="$AI_VAPT_PYTHON_GATEWAY_URL" \
            "${server_cmd[@]}" < /dev/null > "$CONSOLE_LOG_FILE" 2>&1 &

        local console_pid=$!
        disown "$console_pid" 2>/dev/null || true
        echo "$console_pid" > "$CONSOLE_PID_FILE"

        local ready=false
        local checks=$((wait_timeout * 2))
        for ((i=1; i<=checks; i++)); do
            if ! kill -0 "$console_pid" 2>/dev/null; then
                break
            fi
            if curl -sf -m 2 "http://127.0.0.1:${target_console_port}/api/v2/health" >/dev/null 2>&1; then
                ready=true
                break
            fi
            sleep 0.5
        done

        if [ "$ready" = true ]; then
            log_success "AI-VAPT 2.0 Local-First Platform is running!"
            echo -e "\n${BOLD}==============================================================================${RESET}"
            echo -e "  ${GREEN}● AI-VAPT 2.0 Operations Console${RESET}"
            echo -e "  • Web Console:      ${CYAN}http://${target_console_host}:${target_console_port}/${RESET}"
            echo -e "  • Health Endpoint:  ${CYAN}http://127.0.0.1:${target_console_port}/api/v2/health${RESET}"
            echo -e "  • Console PID:      ${BOLD}${console_pid}${RESET}"
            echo -e "  • Local Gateway:    ${CYAN}http://${target_gw_host}:${target_gw_port}/${RESET} (auto local IPC auth)"
            echo -e "  • Optional Lab:     ${DIM}./juice-shop.sh start -> http://127.0.0.1:${JUICE_SHOP_PORT:-3001}/${RESET}"
            echo -e "  • Logs:             ${DIM}${CONSOLE_LOG_FILE}${RESET}"
            echo -e "  • Commands:         ${BOLD}./ai-vapt.sh status${RESET} | ${BOLD}./ai-vapt.sh logs${RESET} | ${BOLD}./ai-vapt.sh stop${RESET}"
            echo -e "${BOLD}==============================================================================${RESET}\n"
        else
            log_error "AI-VAPT 2.0 Console failed health check within ${wait_timeout}s."
            tail -n 25 "$CONSOLE_LOG_FILE" 2>/dev/null || true
            if ! kill -0 "$console_pid" 2>/dev/null; then
                rm -f "$CONSOLE_PID_FILE"
            fi
            exit 1
        fi
    fi
}

stop_pid_gracefully() {
    local label="$1"
    local pid="$2"
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        return 1
    fi
    log_info "Stopping ${label} (PID: ${pid})..."
    kill -TERM "$pid" 2>/dev/null || true
    for _ in {1..16}; do
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.5
    done
    if kill -0 "$pid" 2>/dev/null; then
        log_warn "${label} did not exit cleanly; sending SIGKILL..."
        kill -9 "$pid" 2>/dev/null || true
    fi
    log_success "${label} (PID: ${pid}) stopped."
    return 0
}

cmd_stop() {
    load_env "$ENV_FILE"
    log_step "Stopping AI-VAPT 2.0 Services..."
    local stopped=false

    local cpid
    cpid=$(get_active_console_pid)
    if [ -n "$cpid" ] && stop_pid_gracefully "AI-VAPT 2.0 Console" "$cpid"; then
        stopped=true
    fi

    local gpid
    gpid=$(get_active_gateway_pid)
    if [ -n "$gpid" ] && stop_pid_gracefully "Local Python Strix Gateway" "$gpid"; then
        stopped=true
    fi

    rm -f "$CONSOLE_PID_FILE" "$GATEWAY_PID_FILE" "$LEGACY_PID_FILE"

    if [ "$stopped" = true ]; then
        echo -e "\n${GREEN}● AI-VAPT 2.0 services stopped.${RESET}"
        echo -e "• Assessment records in ${BOLD}.ai_vapt_state/${RESET} and ${BOLD}strix_runs/${RESET} are preserved.\n"
    else
        log_info "No AI-VAPT 2.0 services were running."
    fi
}

cmd_restart() {
    cmd_stop
    sleep 1
    cmd_start "$@"
}

cmd_status() {
    load_env "$ENV_FILE"
    local cport="${PORT:-$DEFAULT_CONSOLE_PORT}"
    local gport="${STRIX_WEB_PORT:-$DEFAULT_GATEWAY_PORT}"
    local jport="${JUICE_SHOP_PORT:-3001}"

    cleanup_stale_pids
    local cpid gpid
    cpid=$(get_active_console_pid)
    gpid=$(get_active_gateway_pid)

    echo -e "\n${BOLD}==============================================================================${RESET}"
    echo -e "${BOLD}             AI-VAPT 2.0 Local-First Platform — Service Status                ${RESET}"
    echo -e "${BOLD}==============================================================================${RESET}"

    if [ -n "$cpid" ] || curl -sf -m 2 "http://127.0.0.1:${cport}/api/v2/health" >/dev/null 2>&1; then
        echo -e "• Operations Console: ${GREEN}● RUNNING${RESET} (http://127.0.0.1:${cport}/, PID: ${cpid:-external})"
    else
        echo -e "• Operations Console: ${YELLOW}○ STOPPED${RESET} (port ${cport})"
    fi

    if [ -n "$gpid" ] || curl -sf -m 2 "http://127.0.0.1:${gport}/health" >/dev/null 2>&1; then
        echo -e "• Local Strix Gateway:${GREEN}● RUNNING${RESET} (http://127.0.0.1:${gport}/, PID: ${gpid:-external})"
    else
        echo -e "• Local Strix Gateway:${YELLOW}○ STOPPED${RESET} (port ${gport})"
    fi

    if curl -sf -m 2 "http://127.0.0.1:${jport}/rest/admin/application-version" >/dev/null 2>&1; then
        echo -e "• OWASP Juice Shop:   ${GREEN}● RUNNING${RESET} (http://127.0.0.1:${jport}/)"
    else
        echo -e "• OWASP Juice Shop:   ${DIM}○ STOPPED${RESET} (optional lab on port ${jport}; start via ./juice-shop.sh start)"
    fi

    echo -e "\n${BOLD}Docker & Sandbox Runtime:${RESET}"
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        echo -e "• Docker Daemon:      ${GREEN}Connected${RESET}"
        local sandbox_img="${STRIX_IMAGE:-ghcr.io/usestrix/strix-sandbox:1.3.0}"
        if docker image inspect "$sandbox_img" >/dev/null 2>&1; then
            echo -e "• Strix Sandbox Image:${GREEN}Available${RESET} (${sandbox_img})"
        else
            echo -e "• Strix Sandbox Image:${YELLOW}Missing${RESET} (${sandbox_img} — run './setup.sh --pull-sandbox')"
        fi
    else
        echo -e "• Docker Daemon:      ${YELLOW}Unavailable${RESET} (Autonomous Docker Web VAPT gated; lightweight/static ready)"
    fi
    echo -e "${BOLD}==============================================================================${RESET}\n"
}

cmd_logs() {
    local target="$CONSOLE_LOG_FILE"
    if [ "${1:-}" = "--gateway" ]; then
        target="$GATEWAY_LOG_FILE"
        shift
    fi
    if [ ! -f "$target" ]; then
        log_warn "Log file not found: ${target}"
        exit 0
    fi
    tail "$@" "$target"
}

cmd_help() {
    cat <<EOF
AI-VAPT 2.0 — Local-First Unified Platform Launcher

Usage:
  ./ai-vapt.sh <command> [options]

Commands:
  setup               Install Node.js + Python 3.12 dependencies and verify environment
  start [options]     Start Operations Console (3000) + Local Python Strix Gateway (8000)
  stop                Gracefully stop both services
  restart [options]   Restart both services
  status              Inspect Console, Local Gateway, Juice Shop (3001), and Docker readiness
  logs [--gateway]    View console logs (or pass --gateway for Python Strix Gateway logs)
  help                Show this help text

Start Options:
  -p, --port <port>       Operations Console port (default: 3000)
  --gateway-port <port>   Local Python Strix Gateway port (default: 8000)
  -f, --foreground        Run Operations Console in foreground
  -d, --daemon            Run Operations Console in background (default)
  --console-only          Start only the AI-VAPT 2.0 Console (skip Python Gateway)
EOF
}

ACTION="${1:-help}"
shift || true

case "$ACTION" in
    setup)   cmd_setup "$@" ;;
    start)   cmd_start "$@" ;;
    stop)    cmd_stop "$@" ;;
    restart) cmd_restart "$@" ;;
    status)  cmd_status "$@" ;;
    logs)    cmd_logs "$@" ;;
    help|--help|-h) cmd_help ;;
    *)
        log_error "Unknown command '$ACTION'."
        cmd_help
        exit 1
        ;;
esac
