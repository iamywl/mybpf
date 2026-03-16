# Chapter 6: 테스트 시나리오 분석

## 6.1 한 줄 요약

> 각 시나리오는 **특정 유형의 시스템콜을 집중적으로 발생**시켜 eBPF 추적 결과를 풍부하게 만든다.

---

## 6.2 시나리오 전체 맵

```
scenarios/
├── redis_test.sh      ← 데이터베이스 워크로드
├── http_test.sh       ← 웹 서버 부하 테스트
├── network_test.sh    ← 네트워크 프로토콜 테스트
├── docker_test.sh     ← 컨테이너 라이프사이클
└── system_test.sh     ← OS 레벨 시스템 서비스
```

---

## 6.3 Redis 시나리오 (redis_test.sh)

Redis는 **인메모리 데이터베이스**다. 모든 데이터를 메모리에 저장하고,
네트워크로 클라이언트와 통신한다.

### 10가지 테스트

```
테스트                          Redis 명령어        유발 시스템콜
──────────────────────────────────────────────────────────────
1. SET/GET 100회                SET, GET           sendto, recvfrom (TCP)
2. 대용량 값 쓰기 (10KB)        SET                write (큰 데이터)
3. List 연산 (LPUSH 200회)      LPUSH, LRANGE      sendto, recvfrom, futex
4. Hash 연산 (HSET 50회)        HSET, HGETALL      sendto, recvfrom
5. Set 연산 (교집합/합집합)      SADD, SINTER       sendto, recvfrom, futex
6. Sorted Set (정렬)            ZADD, ZRANGE       futex (CPU 정렬)
7. Pipeline (배치)              --pipe             write (한번에 대량)
8. Pub/Sub                     SUBSCRIBE, PUBLISH  epoll, read (이벤트 대기)
9. BGSAVE (디스크 저장)         BGSAVE             clone, write, fsync
10. Cleanup                    DEL                sendto
```

### Pipeline의 시스템콜 차이

```
일반 호출 (100개 명령):           Pipeline (100개 명령):
  SET key1 → 응답 대기            SET key1
  SET key2 → 응답 대기            SET key2
  SET key3 → 응답 대기            ...
  ...                             SET key100
                                  → 한 번에 전송!
시스템콜 횟수:
  sendto: 100번                   sendto: ~1번
  recvfrom: 100번                 recvfrom: ~1번
  total: ~200번                   total: ~2번

→ Pipeline은 시스템콜 횟수를 1/100로 줄인다!
  이것이 Pipeline이 빠른 근본적인 이유다.
```

### BGSAVE의 특수한 시스템콜

```
BGSAVE 실행 시:
  Redis 메인 프로세스 (PID=1000)
       │
    clone()  ← 자식 프로세스 생성
       │
       ├── 부모: 계속 클라이언트 서비스
       │
       └── 자식 (PID=1001):
           openat("dump.rdb")   ← RDB 파일 생성
           write(데이터)         ← 메모리 내용을 디스크로
           write(데이터)
           ...
           fsync()              ← 디스크에 확실히 기록
           close()
           exit()

→ Redis가 "fork()"를 사용하는 이유:
   Copy-on-Write 덕분에 자식은 부모의 메모리를 복사 없이 공유.
   자식이 저장하는 동안 부모는 계속 서비스 가능.
```

---

## 6.4 HTTP 시나리오 (http_test.sh)

### 테스트 구조

```bash
# Node.js와 FastAPI 서버에 다양한 요청을 보냄
for i in $(seq 1 20); do
    curl -s http://localhost:8081/ > /dev/null      # 단순 요청
done

for i in $(seq 1 10); do
    curl -s http://localhost:8081/file-write > /dev/null  # 파일 쓰기 유발
done
```

### curl 하나가 유발하는 시스템콜 체인

```
curl http://localhost:8081/
     │
     ├── socket(AF_INET, SOCK_STREAM)    ← TCP 소켓 생성
     ├── connect(127.0.0.1:8081)          ← 서버에 연결
     ├── sendto("GET / HTTP/1.1\r\n...")  ← HTTP 요청 전송
     ├── recvfrom(응답 데이터)             ← HTTP 응답 수신
     └── close(fd)                        ← 연결 종료

서버 측 (Node.js):
     ├── epoll_wait() → 이벤트 감지!
     ├── accept4() → 연결 수락
     ├── read() → 요청 데이터 읽기
     ├── write() → 응답 데이터 전송
     └── close() → 연결 정리
```

### 동시 요청 테스트

```bash
# 20개 동시 요청
for i in $(seq 1 20); do
    curl -s http://localhost:8081/ &    # &로 백그라운드 실행
done
wait                                    # 모두 완료 대기
```

이때 서버에서 볼 수 있는 시스템콜 패턴:
```
시간 →
epoll_wait accept4 read write accept4 read write accept4 read write ...
          ↑       ↑    ↑    ↑
          │       │    │    └─ 연결 2 수락
          │       │    └─ 연결 1 응답
          │       └─ 연결 1 요청 읽기
          └─ 연결 1 수락

→ Node.js는 싱글 스레드이므로 순차적으로 처리하지만
  epoll 기반이라 매우 빠르게 전환된다
```

---

## 6.5 네트워크 시나리오 (network_test.sh)

### TCP 소켓 테스트

```python
# 서버 측
s = socket.socket(AF_INET, SOCK_STREAM)  # socket()
s.bind(('127.0.0.1', 19876))             # bind()
s.listen(5)                               # listen()
conn, addr = s.accept()                   # accept() (블로킹 대기)
data = conn.recv(1024)                    # recvfrom()
conn.sendall(b'PONG:' + data)            # sendto()

# 클라이언트 측
c = socket.socket(AF_INET, SOCK_STREAM)  # socket()
c.connect(('127.0.0.1', 19876))          # connect()
c.sendall(b'PING')                       # sendto()
resp = c.recv(1024)                      # recvfrom()
```

**TCP 연결의 시스템콜 흐름:**

```
클라이언트                     서버
─────────                    ─────
socket()                     socket()
                             bind()
                             listen()
connect() ──── SYN ────→
          ←── SYN+ACK ──     (커널이 자동 응답)
          ──── ACK ────→     accept() (3-way 완료 후 반환)

sendall() ──── DATA ───→     recv() (반환)
          ←── DATA ────      sendall()
recv() (반환)

close()   ──── FIN ────→     close()
          ←── FIN ────
```

### UDP vs TCP 시스템콜 차이

```
TCP (연결 지향):
  socket → connect → send → recv → close
  (connect에서 3-way handshake 발생)

UDP (비연결):
  socket → sendto(주소 포함) → recvfrom(주소 반환) → close
  (connect 없이 바로 전송 가능)
```

### Unix Domain Socket (UDS)

```python
s = socket.socket(AF_UNIX, SOCK_STREAM)  # AF_UNIX!
s.bind("/tmp/ebpf_test.sock")            # 파일 경로가 주소
```

```
TCP 소켓:   네트워크 스택을 거침 (느림)
   App → TCP → IP → loopback → IP → TCP → App

UDS 소켓:   커널 내부에서 직접 전달 (빠름)
   App → 커널 버퍼 → App

→ 같은 머신 내 프로세스 간 통신은 UDS가 훨씬 빠르다
   (Docker, MySQL 등이 로컬 통신에 UDS를 사용하는 이유)
```

---

## 6.6 Docker 시나리오 (docker_test.sh)

### 컨테이너가 사용하는 특수 시스템콜

Docker 컨테이너를 만들면 일반 프로세스와 다른 시스템콜이 사용된다:

```
docker run alpine echo "hello"
     │
     ├── clone(CLONE_NEWPID | CLONE_NEWNET | ...)
     │          ↑
     │   네임스페이스 플래그!
     │   CLONE_NEWPID  : 새 PID 네임스페이스 (컨테이너 내부 PID=1)
     │   CLONE_NEWNET  : 새 네트워크 네임스페이스 (격리된 네트워크)
     │   CLONE_NEWNS   : 새 마운트 네임스페이스 (격리된 파일시스템)
     │   CLONE_NEWUTS  : 새 UTS 네임스페이스 (격리된 hostname)
     │
     ├── mount()        ← 컨테이너 파일시스템 마운트
     ├── pivot_root()   ← 루트 디렉토리 전환
     ├── execve()       ← 컨테이너 내부 프로그램 실행
     └── exit()         ← 종료
```

### 일반 프로세스 vs 컨테이너 프로세스

```
일반 프로세스:                     컨테이너 프로세스:
  clone()                          clone(CLONE_NEW*)
  execve()                         unshare()
  exit()                           mount()
                                   pivot_root()
                                   execve()
                                   exit()

시스템콜 수: ~3개                  시스템콜 수: ~50개 이상
```

### 볼륨 마운트 시나리오

```bash
docker run -v "$TMPDIR:/mnt/host" alpine cat /mnt/host/host_file.txt
```

```
호스트 파일시스템              컨테이너 파일시스템
/tmp/xyz/                    /mnt/host/
└── host_file.txt            └── host_file.txt (같은 파일!)
                                  │
시스템콜:                     mount("bind", /tmp/xyz → /mnt/host)
                             openat("/mnt/host/host_file.txt")
                             read()  ← 실제로는 호스트 파일을 읽음
```

---

## 6.7 시스템 시나리오 (system_test.sh)

### Signal 처리

```python
signal.signal(signal.SIGUSR1, handler)  # rt_sigaction()
os.kill(pid, signal.SIGUSR1)            # kill()
```

```
시스템콜 흐름:
  rt_sigaction(SIGUSR1, handler)  ← "SIGUSR1 오면 handler 실행해줘"
  kill(pid, SIGUSR1)              ← "pid에게 SIGUSR1 보내"
  rt_sigreturn()                  ← 시그널 핸들러에서 복귀
```

### /proc 파일시스템 탐색

```python
for pid_dir in os.listdir('/proc'):
    with open(f'/proc/{pid_dir}/comm', 'r') as f:
        f.read()
```

```
/proc은 실제 디스크 파일이 아니다!
커널이 실시간으로 생성하는 가상 파일시스템이다.

/proc/1234/comm → "nginx"    (프로세스 이름)
/proc/1234/status → ...      (프로세스 상태)
/proc/1234/maps → ...        (메모리 맵)

openat("/proc/1234/comm")  → 커널이 즉시 데이터를 생성
read()                      → "nginx\n" 반환
close()

→ 디스크 I/O 없이 커널에서 직접 데이터 생성
   top, htop, ps 명령어가 모두 /proc을 읽는 것
```

### epoll 기반 I/O

```python
epoll = select.epoll()
epoll.register(sock.fileno(), select.EPOLLIN)
events = epoll.poll(timeout=0.1)
```

```
시스템콜 흐름:
  epoll_create1()              ← epoll 인스턴스 생성
  epoll_ctl(ADD, fd, EPOLLIN)  ← "이 fd를 감시해줘"
  epoll_wait(timeout=100ms)    ← "이벤트 올 때까지 대기"
  epoll_ctl(DEL, fd)           ← "감시 해제"
  close(epoll_fd)              ← epoll 인스턴스 삭제

epoll은 대량의 fd를 효율적으로 감시할 수 있다:
  select(): fd 수에 비례하여 느려짐 (O(n))
  epoll():  이벤트 수에 비례 (O(1) per event)

  → 10만 개 연결을 처리하는 서버에서 epoll은 필수
    (C10K 문제의 해결책)
```

---

## 6.8 핵심 정리

```
┌─────────────────────────────────────────────────┐
│  시나리오가 검증하는 시스템콜 카테고리              │
│                                                  │
│  redis_test.sh    → 네트워크 I/O + 메모리         │
│  http_test.sh     → HTTP 프로토콜 + 이벤트 루프    │
│  network_test.sh  → TCP/UDP/UDS 소켓 전체         │
│  docker_test.sh   → 네임스페이스 + 컨테이너 격리    │
│  system_test.sh   → 시그널 + 타이머 + /proc       │
│  python_fileio.py → 파일 I/O 전체 + mmap + pipe   │
│                                                  │
│  → 6개 시나리오로 리눅스의 거의 모든 시스템콜을      │
│    포괄적으로 테스트할 수 있다                      │
└─────────────────────────────────────────────────┘
```

> **다음 Chapter에서는** 오케스트레이터(run_all.sh)와 CSV 결과 분석 방법을 배운다.
