#!/bin/bash
# 네트워크 시나리오 테스트 - socket, connect, sendto, recvfrom 등
echo "=== Network Scenario Test ==="
echo "PID: $$"

# 1. DNS 조회 (socket, connect, sendto, recvfrom)
echo "[1] DNS lookups"
for domain in google.com github.com example.com naver.com localhost; do
    python3 -c "import socket; print(socket.getaddrinfo('$domain', 80)[:1])" 2>/dev/null
done

# 2. HTTP 다운로드 (connect, read, write)
echo "[2] HTTP downloads with curl"
curl -s -o /dev/null -w "  google.com: %{http_code} (%{size_download} bytes)\n" http://www.google.com 2>/dev/null || echo "  google.com: unreachable"
curl -s -o /dev/null -w "  example.com: %{http_code} (%{size_download} bytes)\n" http://example.com 2>/dev/null || echo "  example.com: unreachable"

# 3. TCP 소켓 서버/클라이언트 (socket, bind, listen, accept, connect)
echo "[3] TCP socket pair test"
python3 -c "
import socket, threading, time, os

def server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('127.0.0.1', 19876))
    s.listen(5)
    for _ in range(5):
        conn, addr = s.accept()
        data = conn.recv(1024)
        conn.sendall(b'PONG:' + data)
        conn.close()
    s.close()

t = threading.Thread(target=server)
t.start()
time.sleep(0.3)

for i in range(5):
    c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    c.connect(('127.0.0.1', 19876))
    c.sendall(f'PING:{i}'.encode())
    resp = c.recv(1024)
    c.close()
print(f'  TCP: 5 request-response cycles completed (PID={os.getpid()})')
t.join()
"

# 4. UDP 소켓 (sendto, recvfrom)
echo "[4] UDP socket test"
python3 -c "
import socket, threading, time, os

def udp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 19877))
    for _ in range(10):
        data, addr = s.recvfrom(1024)
        s.sendto(b'ACK:' + data, addr)
    s.close()

t = threading.Thread(target=udp_server)
t.start()
time.sleep(0.3)

c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(10):
    c.sendto(f'MSG:{i}'.encode(), ('127.0.0.1', 19877))
    data, _ = c.recvfrom(1024)
c.close()
print(f'  UDP: 10 message exchanges completed (PID={os.getpid()})')
t.join()
"

# 5. Unix Domain Socket (AF_UNIX)
echo "[5] Unix domain socket test"
SOCK_PATH="/tmp/ebpf_test.sock"
rm -f $SOCK_PATH
python3 -c "
import socket, threading, time, os

SOCK='$SOCK_PATH'

def uds_server():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(SOCK)
    s.listen(1)
    conn, _ = s.accept()
    for _ in range(20):
        data = conn.recv(1024)
        if not data: break
        conn.sendall(data.upper())
    conn.close()
    s.close()

t = threading.Thread(target=uds_server)
t.start()
time.sleep(0.3)

c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
c.connect(SOCK)
for i in range(20):
    c.sendall(f'hello_{i}'.encode())
    resp = c.recv(1024)
c.close()
print(f'  UDS: 20 exchanges via {SOCK} (PID={os.getpid()})')
t.join()
"
rm -f $SOCK_PATH

# 6. wget 다운로드
echo "[6] wget download test"
wget -q -O /dev/null http://example.com 2>/dev/null && echo "  wget: example.com downloaded" || echo "  wget: failed"

# 7. Multiple connections (epoll stress)
echo "[7] Multiple concurrent connections"
python3 -c "
import socket, threading, os

def connect_once(port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        s.connect(('127.0.0.1', port))
        s.close()
    except:
        pass

threads = []
for _ in range(30):
    t = threading.Thread(target=connect_once, args=(22,))
    threads.append(t)
    t.start()
for t in threads:
    t.join()
print(f'  30 concurrent SSH connections attempted (PID={os.getpid()})')
"

echo "=== Network Scenario Complete ==="
