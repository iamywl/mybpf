#!/bin/bash
# ============================================================
# 개별 시나리오 실행 스크립트
# Usage: sudo bash run_single.sh <scenario> [duration]
# 시나리오: redis, http, fileio, network, docker, system, all
# ============================================================

set -e

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
OUTPUT_DIR="$BASE_DIR/output"
SCENARIO=${1:-all}
DURATION=${2:-30}
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() { echo -e "${GREEN}[*]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] Root 권한 필요: sudo bash run_single.sh $SCENARIO"
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

# 서비스 PID 목록
PIDS=()

cleanup() {
    log "Cleaning up..."
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null && log "Stopped PID=$pid"
    done
}
trap cleanup EXIT

run_scenario() {
    local name=$1
    local trace_file="$OUTPUT_DIR/trace_${name}_${TIMESTAMP}.csv"

    case $name in
        redis)
            log "=== Redis Scenario ==="
            REDIS_PID=$(pgrep -x redis-server | head -1)
            if [ -z "$REDIS_PID" ]; then
                warn "redis-server not running, tracing redis-cli instead"
                python3 "$BASE_DIR/tracer.py" -c redis -d "$DURATION" -o "$trace_file" -q &
            else
                log "Tracing redis-server PID=$REDIS_PID"
                python3 "$BASE_DIR/tracer.py" -p "$REDIS_PID" -d "$DURATION" -o "$trace_file" -q &
            fi
            PIDS+=($!)
            sleep 2
            bash "$BASE_DIR/scenarios/redis_test.sh"
            wait ${PIDS[-1]} 2>/dev/null
            ;;

        http)
            log "=== HTTP Scenario ==="
            # Node.js 시작
            if command -v node &>/dev/null; then
                node "$BASE_DIR/services/node_http.js" &
                PIDS+=($!)
                log "Node.js started PID=${PIDS[-1]}"
            fi
            # FastAPI 시작
            if python3 -c "import fastapi" 2>/dev/null; then
                python3 "$BASE_DIR/services/fastapi_server.py" &
                PIDS+=($!)
                log "FastAPI started PID=${PIDS[-1]}"
            fi
            sleep 2
            python3 "$BASE_DIR/tracer.py" -d "$DURATION" -o "$trace_file" -q &
            PIDS+=($!)
            sleep 2
            bash "$BASE_DIR/scenarios/http_test.sh"
            wait ${PIDS[-1]} 2>/dev/null
            ;;

        fileio)
            log "=== File I/O Scenario ==="
            python3 "$BASE_DIR/services/python_fileio.py" &
            FILEIO_PID=$!
            PIDS+=($FILEIO_PID)
            python3 "$BASE_DIR/tracer.py" -p "$FILEIO_PID" -d "$DURATION" -o "$trace_file" -q &
            PIDS+=($!)
            wait $FILEIO_PID 2>/dev/null
            kill ${PIDS[-1]} 2>/dev/null
            ;;

        network)
            log "=== Network Scenario ==="
            python3 "$BASE_DIR/tracer.py" -d "$DURATION" -o "$trace_file" -q &
            PIDS+=($!)
            sleep 2
            bash "$BASE_DIR/scenarios/network_test.sh"
            wait ${PIDS[-1]} 2>/dev/null
            ;;

        docker)
            log "=== Docker Scenario ==="
            python3 "$BASE_DIR/tracer.py" -d "$DURATION" -o "$trace_file" -q &
            PIDS+=($!)
            sleep 2
            bash "$BASE_DIR/scenarios/docker_test.sh"
            wait ${PIDS[-1]} 2>/dev/null
            ;;

        system)
            log "=== System Scenario ==="
            python3 "$BASE_DIR/tracer.py" -d "$DURATION" -o "$trace_file" -q &
            PIDS+=($!)
            sleep 2
            bash "$BASE_DIR/scenarios/system_test.sh"
            wait ${PIDS[-1]} 2>/dev/null
            ;;

        all)
            for s in redis fileio http network system docker; do
                run_scenario "$s"
                echo ""
            done
            return
            ;;

        *)
            echo "Unknown scenario: $name"
            echo "Usage: sudo bash run_single.sh {redis|http|fileio|network|docker|system|all} [duration]"
            exit 1
            ;;
    esac

    if [ -f "$trace_file" ]; then
        lines=$(($(wc -l < "$trace_file") - 1))
        size=$(du -h "$trace_file" | cut -f1)
        log "Result: $trace_file ($lines events, $size)"
    fi
}

run_scenario "$SCENARIO"
log "Done!"
