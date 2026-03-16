#!/bin/bash
# HTTP 서비스 시나리오 테스트 - Node.js(8081), FastAPI(8082) 대상
echo "=== HTTP Scenario Test ==="

# 서비스 기동 대기
wait_for_port() {
    local port=$1
    local name=$2
    for i in $(seq 1 30); do
        if curl -s -o /dev/null -w '' "http://localhost:$port/" 2>/dev/null; then
            echo "  $name on :$port is ready"
            return 0
        fi
        sleep 0.5
    done
    echo "  [!] $name on :$port not responding"
    return 1
}

echo "[*] Waiting for services..."
wait_for_port 8081 "Node.js"
NODE_OK=$?
wait_for_port 8082 "FastAPI"
FASTAPI_OK=$?

# --- Node.js 테스트 ---
if [ $NODE_OK -eq 0 ]; then
    echo ""
    echo "--- Node.js HTTP Tests (port 8081) ---"

    echo "[1] Health check (simple read/write)"
    for i in $(seq 1 20); do
        curl -s http://localhost:8081/ > /dev/null
    done

    echo "[2] File write endpoint"
    for i in $(seq 1 10); do
        curl -s http://localhost:8081/file-write > /dev/null
    done

    echo "[3] File read endpoint"
    for i in $(seq 1 10); do
        curl -s http://localhost:8081/file-read > /dev/null
    done

    echo "[4] CPU intensive endpoint"
    for i in $(seq 1 5); do
        curl -s http://localhost:8081/cpu-intensive > /dev/null
    done

    echo "[5] Spawn process endpoint"
    for i in $(seq 1 5); do
        curl -s http://localhost:8081/spawn-process > /dev/null
    done

    echo "[6] Memory allocation endpoint"
    for i in $(seq 1 3); do
        curl -s http://localhost:8081/memory > /dev/null
    done

    echo "[7] Concurrent requests"
    for i in $(seq 1 20); do
        curl -s http://localhost:8081/ &
    done
    wait
fi

# --- FastAPI 테스트 ---
if [ $FASTAPI_OK -eq 0 ]; then
    echo ""
    echo "--- FastAPI Tests (port 8082) ---"

    echo "[1] Root endpoint"
    for i in $(seq 1 20); do
        curl -s http://localhost:8082/ > /dev/null
    done

    echo "[2] File operations"
    for i in $(seq 1 10); do
        curl -s http://localhost:8082/file-ops > /dev/null
    done

    echo "[3] Network info"
    for i in $(seq 1 10); do
        curl -s http://localhost:8082/network-info > /dev/null
    done

    echo "[4] Hash compute (CPU bound)"
    for i in $(seq 1 5); do
        curl -s http://localhost:8082/hash-compute > /dev/null
    done

    echo "[5] Subprocess execution"
    for i in $(seq 1 5); do
        curl -s http://localhost:8082/subprocess > /dev/null
    done

    echo "[6] Directory listing"
    for i in $(seq 1 5); do
        curl -s http://localhost:8082/dir-listing > /dev/null
    done

    echo "[7] Sleep test"
    for i in $(seq 1 3); do
        curl -s http://localhost:8082/sleep-test > /dev/null
    done

    echo "[8] Concurrent requests"
    for i in $(seq 1 20); do
        curl -s http://localhost:8082/ &
    done
    wait
fi

echo ""
echo "=== HTTP Scenario Complete ==="
