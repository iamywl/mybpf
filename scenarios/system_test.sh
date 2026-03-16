#!/bin/bash
# 시스템 서비스 시나리오 - cron, ssh, 프로세스 관리 syscall 추적
echo "=== System Service Scenario Test ==="
echo "PID: $$"

# 1. 프로세스 fork/exec (clone, execve, wait4)
echo "[1] Process fork/exec storm"
for i in $(seq 1 30); do
    /bin/echo "fork test $i" > /dev/null
done

# 2. Signal 처리 (rt_sigaction, kill, rt_sigprocmask)
echo "[2] Signal handling"
python3 -c "
import signal, os, time

received = []
def handler(signum, frame):
    received.append(signum)

signal.signal(signal.SIGUSR1, handler)
signal.signal(signal.SIGUSR2, handler)

pid = os.getpid()
for _ in range(10):
    os.kill(pid, signal.SIGUSR1)
    os.kill(pid, signal.SIGUSR2)
print(f'  Received {len(received)} signals (PID={pid})')
"

# 3. Timer/Clock (clock_gettime, nanosleep, timer_create)
echo "[3] Timer operations"
python3 -c "
import time, os
start = time.monotonic()
for _ in range(50):
    time.sleep(0.001)  # 1ms sleep → nanosleep
    _ = time.time()     # clock_gettime
elapsed = time.monotonic() - start
print(f'  50 timer cycles in {elapsed:.3f}s (PID={os.getpid()})')
"

# 4. /proc 탐색 (openat, getdents64, read)
echo "[4] /proc filesystem scanning"
python3 -c "
import os
count = 0
for pid_dir in os.listdir('/proc'):
    if pid_dir.isdigit():
        try:
            with open(f'/proc/{pid_dir}/comm', 'r') as f:
                f.read()
            count += 1
        except:
            pass
print(f'  Read {count} process comm files from /proc')
"

# 5. Environment / System info (uname, getuid, getgid)
echo "[5] System info queries"
uname -a > /dev/null
id > /dev/null
hostname > /dev/null
uptime > /dev/null
cat /proc/meminfo > /dev/null
cat /proc/cpuinfo > /dev/null
cat /proc/loadavg > /dev/null

# 6. 대량 파이프라인 (pipe, dup2, read, write)
echo "[6] Pipeline chain"
cat /etc/passwd | grep -v "^#" | sort | uniq | wc -l > /dev/null

# 7. 다중 프로세스 (fork bomb 시뮬레이션 - 제한적)
echo "[7] Multi-process workload"
for i in $(seq 1 10); do
    (
        sleep 0.1
        echo "worker $i" > /dev/null
    ) &
done
wait

# 8. epoll (이벤트 기반 I/O)
echo "[8] epoll-based I/O"
python3 -c "
import select, socket, os

# epoll로 여러 소켓 모니터링
epoll = select.epoll()
sockets = []
for i in range(5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    sockets.append(s)
    epoll.register(s.fileno(), select.EPOLLIN | select.EPOLLOUT)

# 짧은 대기
events = epoll.poll(0.1)

for s in sockets:
    epoll.unregister(s.fileno())
    s.close()
epoll.close()
print(f'  epoll monitored {len(sockets)} fds, got {len(events)} events (PID={os.getpid()})')
"

echo "=== System Service Scenario Complete ==="
