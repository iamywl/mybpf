#!/bin/bash
# ============================================================
# eBPF Syscall Tracer - 메인 오케스트레이터
# 모든 서비스를 시작하고, tracer로 추적하며, 시나리오를 실행
# Usage: sudo bash run_all.sh [--duration SEC] [--scenario SCENARIO]
# ============================================================

set -e

BASE_DIR="$(cd "$(dirname "$0")" && pwd)"
OUTPUT_DIR="$BASE_DIR/output"
PIDS_FILE="/tmp/ebpf_service_pids"
DURATION=${1:-60}  # 기본 60초

# 색상
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() { echo -e "${GREEN}[*]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }
err() { echo -e "${RED}[ERROR]${NC} $1"; }

cleanup() {
    log "Cleaning up..."

    # 서비스 프로세스 종료
    if [ -f "$PIDS_FILE" ]; then
        while read -r pid name; do
            if kill -0 "$pid" 2>/dev/null; then
                kill "$pid" 2>/dev/null
                log "Stopped $name (PID=$pid)"
            fi
        done < "$PIDS_FILE"
        rm -f "$PIDS_FILE"
    fi

    # tracer 종료
    if [ -n "$TRACER_PID" ] && kill -0 "$TRACER_PID" 2>/dev/null; then
        kill -INT "$TRACER_PID" 2>/dev/null
        wait "$TRACER_PID" 2>/dev/null
        log "Stopped tracer (PID=$TRACER_PID)"
    fi

    log "Cleanup complete"
}

trap cleanup EXIT

# ============================================================
# 0. 환경 확인
# ============================================================
log "=== eBPF Syscall Tracer - Full Pipeline ==="
log "Base directory: $BASE_DIR"
log "Duration: ${DURATION}s"

if [ "$(id -u)" -ne 0 ]; then
    err "Root privileges required. Run with: sudo bash run_all.sh"
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
> "$PIDS_FILE"

TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# ============================================================
# 1. 서비스 시작
# ============================================================
log ""
log "=== Starting Target Services ==="

# Node.js HTTP 서버
if command -v node &> /dev/null; then
    node "$BASE_DIR/services/node_http.js" &
    NODE_PID=$!
    echo "$NODE_PID node_http" >> "$PIDS_FILE"
    log "Node.js HTTP server started (PID=$NODE_PID, port=8081)"
else
    warn "Node.js not found, skipping"
fi

# FastAPI 서버
if python3 -c "import fastapi" 2>/dev/null; then
    python3 "$BASE_DIR/services/fastapi_server.py" &
    FASTAPI_PID=$!
    echo "$FASTAPI_PID fastapi" >> "$PIDS_FILE"
    log "FastAPI server started (PID=$FASTAPI_PID, port=8082)"
else
    warn "FastAPI not found, skipping"
fi

# 서비스 기동 대기
sleep 2

# ============================================================
# 2. Tracer 시작 (백그라운드)
# ============================================================
log ""
log "=== Starting eBPF Tracer ==="

TRACE_OUTPUT="$OUTPUT_DIR/trace_all_${TIMESTAMP}.csv"
python3 "$BASE_DIR/tracer.py" \
    --duration "$DURATION" \
    --output "$TRACE_OUTPUT" \
    --quiet &
TRACER_PID=$!
log "Tracer started (PID=$TRACER_PID, output=$TRACE_OUTPUT)"

# tracer 초기화 대기
sleep 3

# ============================================================
# 3. 시나리오 실행
# ============================================================
log ""
log "=== Running Test Scenarios ==="

# 3-1. Redis 시나리오
if command -v redis-cli &> /dev/null; then
    log "--- Redis Scenario ---"
    bash "$BASE_DIR/scenarios/redis_test.sh" 2>&1 | sed 's/^/  /'

    # Redis 서버 PID 기록
    REDIS_PID=$(pgrep -x redis-server | head -1)
    if [ -n "$REDIS_PID" ]; then
        log "Redis server PID: $REDIS_PID"
    fi
else
    warn "redis-cli not found, skipping Redis scenario"
fi

# 3-2. Python File I/O 시나리오
log ""
log "--- File I/O Scenario ---"
python3 "$BASE_DIR/services/python_fileio.py" 2>&1 | sed 's/^/  /'

# 3-3. HTTP 시나리오
log ""
log "--- HTTP Scenario ---"
bash "$BASE_DIR/scenarios/http_test.sh" 2>&1 | sed 's/^/  /'

# 3-4. Network 시나리오
log ""
log "--- Network Scenario ---"
bash "$BASE_DIR/scenarios/network_test.sh" 2>&1 | sed 's/^/  /'

# 3-5. System 시나리오
log ""
log "--- System Scenario ---"
bash "$BASE_DIR/scenarios/system_test.sh" 2>&1 | sed 's/^/  /'

# 3-6. Docker 시나리오
log ""
log "--- Docker Scenario ---"
bash "$BASE_DIR/scenarios/docker_test.sh" 2>&1 | sed 's/^/  /'

# ============================================================
# 4. 개별 프로세스 추적 (주요 서비스별 CSV)
# ============================================================
log ""
log "=== Per-Process Tracing (10s each) ==="

# Redis 서버
REDIS_PID=$(pgrep -x redis-server | head -1)
if [ -n "$REDIS_PID" ]; then
    log "Tracing redis-server (PID=$REDIS_PID) for 10s..."
    python3 "$BASE_DIR/tracer.py" \
        --pid "$REDIS_PID" \
        --duration 10 \
        --output "$OUTPUT_DIR/trace_redis_${TIMESTAMP}.csv" \
        --quiet &
    REDIS_TRACE_PID=$!

    # Redis에 부하 주기
    bash "$BASE_DIR/scenarios/redis_test.sh" > /dev/null 2>&1 &
    wait $REDIS_TRACE_PID 2>/dev/null
    log "Redis trace saved"
fi

# Node.js
if [ -n "$NODE_PID" ] && kill -0 "$NODE_PID" 2>/dev/null; then
    log "Tracing node (PID=$NODE_PID) for 10s..."
    python3 "$BASE_DIR/tracer.py" \
        --pid "$NODE_PID" \
        --duration 10 \
        --output "$OUTPUT_DIR/trace_node_${TIMESTAMP}.csv" \
        --quiet &
    NODE_TRACE_PID=$!

    # Node에 부하 주기
    for i in $(seq 1 50); do
        curl -s http://localhost:8081/ > /dev/null &
        curl -s http://localhost:8081/file-write > /dev/null &
    done
    wait $NODE_TRACE_PID 2>/dev/null
    log "Node.js trace saved"
fi

# FastAPI
if [ -n "$FASTAPI_PID" ] && kill -0 "$FASTAPI_PID" 2>/dev/null; then
    log "Tracing FastAPI (PID=$FASTAPI_PID) for 10s..."
    python3 "$BASE_DIR/tracer.py" \
        --pid "$FASTAPI_PID" \
        --duration 10 \
        --output "$OUTPUT_DIR/trace_fastapi_${TIMESTAMP}.csv" \
        --quiet &
    FASTAPI_TRACE_PID=$!

    # FastAPI에 부하 주기
    for i in $(seq 1 50); do
        curl -s http://localhost:8082/ > /dev/null &
        curl -s http://localhost:8082/file-ops > /dev/null &
    done
    wait $FASTAPI_TRACE_PID 2>/dev/null
    log "FastAPI trace saved"
fi

# ============================================================
# 5. 메인 tracer 종료 대기
# ============================================================
log ""
log "=== Waiting for main tracer to finish ==="
if kill -0 "$TRACER_PID" 2>/dev/null; then
    wait "$TRACER_PID" 2>/dev/null
fi

# ============================================================
# 6. 결과 요약
# ============================================================
log ""
log "=== Results Summary ==="
echo ""
echo "Output files:"
for f in "$OUTPUT_DIR"/trace_*_${TIMESTAMP}.csv; do
    if [ -f "$f" ]; then
        lines=$(wc -l < "$f")
        size=$(du -h "$f" | cut -f1)
        echo "  $(basename $f): $((lines - 1)) events ($size)"
    fi
done

echo ""
log "All traces saved to: $OUTPUT_DIR/"
log "=== Pipeline Complete ==="
