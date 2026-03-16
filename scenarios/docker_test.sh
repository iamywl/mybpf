#!/bin/bash
# Docker 시나리오 테스트 - 컨테이너 라이프사이클 syscall 추적
echo "=== Docker Scenario Test ==="
echo "PID: $$"

# Docker 사용 가능 확인
if ! command -v docker &> /dev/null; then
    echo "[!] Docker not installed, skipping"
    exit 0
fi

if ! docker info &> /dev/null 2>&1; then
    echo "[!] Docker daemon not running or no permission, trying with sudo..."
    DOCKER="sudo docker"
else
    DOCKER="docker"
fi

# 1. 이미지 Pull (network + file I/O)
echo "[1] Pull alpine image"
$DOCKER pull alpine:latest 2>/dev/null | tail -1

# 2. 컨테이너 생성 및 실행 (clone, execve, namespaces)
echo "[2] Run simple container"
$DOCKER run --rm alpine:latest echo "Hello from container" 2>/dev/null

# 3. 파일 I/O in container
echo "[3] File I/O in container"
$DOCKER run --rm alpine:latest sh -c '
    for i in $(seq 1 50); do
        echo "test data $i" > /tmp/file_$i.txt
    done
    ls /tmp/file_*.txt | wc -l
    rm /tmp/file_*.txt
' 2>/dev/null

# 4. 네트워크 in container
echo "[4] Network in container"
$DOCKER run --rm alpine:latest sh -c '
    wget -q -O /dev/null http://example.com 2>/dev/null && echo "Network OK" || echo "Network failed"
' 2>/dev/null

# 5. 프로세스 생성 in container
echo "[5] Process spawning in container"
$DOCKER run --rm alpine:latest sh -c '
    for i in $(seq 1 10); do
        echo $i > /dev/null &
    done
    wait
    echo "Spawned 10 processes"
' 2>/dev/null

# 6. CPU-bound in container
echo "[6] CPU-bound task in container"
$DOCKER run --rm alpine:latest sh -c '
    i=0
    while [ $i -lt 100000 ]; do
        i=$((i+1))
    done
    echo "Counted to $i"
' 2>/dev/null

# 7. Volume mount (host file access)
echo "[7] Volume mount test"
TMPDIR=$(mktemp -d)
echo "Host data" > "$TMPDIR/host_file.txt"
$DOCKER run --rm -v "$TMPDIR:/mnt/host" alpine:latest sh -c '
    cat /mnt/host/host_file.txt
    echo "Container wrote this" > /mnt/host/container_file.txt
' 2>/dev/null
cat "$TMPDIR/container_file.txt" 2>/dev/null
rm -rf "$TMPDIR"

# 8. 여러 컨테이너 동시 실행 (clone, cgroup, namespace 대량)
echo "[8] Concurrent containers"
for i in $(seq 1 5); do
    $DOCKER run --rm --name "ebpf_test_$i" alpine:latest sleep 1 &
done
wait
echo "  5 concurrent containers completed"

echo "=== Docker Scenario Complete ==="
