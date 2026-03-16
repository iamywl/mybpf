# Chapter 5: 추적 대상 서비스 분석

## 5.1 한 줄 요약

> 다양한 종류의 서비스를 실행하여 **서로 다른 시스템콜 패턴**을 관찰한다.

---

## 5.2 서비스별 시스템콜 특성

각 서비스는 고유한 시스템콜 패턴을 가진다:

```
서비스 유형        주로 발생하는 시스템콜          이유
─────────────────────────────────────────────────────────
웹 서버            socket, accept, read, write    클라이언트 연결 처리
(Node.js/FastAPI)  epoll_wait, epoll_ctl         이벤트 기반 I/O

데이터베이스        read, write, fsync, fdatasync  데이터 영속화
(Redis)            socket, accept                 클라이언트 연결

파일 처리          openat, read, write, close      파일 I/O
(python_fileio)    mmap, munmap                   메모리 매핑
                   mkdir, rmdir, unlink           디렉토리/파일 관리

네트워크           socket, connect, bind           소켓 생성/연결
                   sendto, recvfrom               데이터 송수신
                   (glibc getaddrinfo 내부에서)    DNS 조회 시
                   socket+connect+sendto+recvfrom

컨테이너           clone, unshare                  네임스페이스 생성
(Docker)           mount, pivot_root              파일시스템 격리
                   cgroup 관련                    리소스 제한
```

---

## 5.3 서비스 1: Node.js HTTP 서버 (node_http.js)

### 서비스 개요

```
Port: 8081
역할: 다양한 시스템콜을 유발하는 HTTP 엔드포인트 제공

엔드포인트        유발하는 시스템콜 종류
───────────────────────────────────────
/                 read, write (단순 응답)
/file-write       openat, write, close (파일 쓰기)
/file-read        openat, read, close (파일 읽기)
/cpu-intensive    (사용자 공간 연산, syscall 적음)
/spawn-process    clone, execve, wait4 (프로세스 생성)
/memory           mmap, brk, munmap (메모리 할당)
```

### 핵심 코드 분석

#### 단순 응답 (/)

```javascript
res.writeHead(200, { 'Content-Type': 'application/json' });
res.end(JSON.stringify({ status: 'ok', pid: process.pid }));
```

이 코드가 유발하는 시스템콜:
```
epoll_wait()  ← Node.js 이벤트 루프가 새 연결 감지
accept4()     ← 클라이언트 연결 수락
read()        ← HTTP 요청 데이터 읽기
write()       ← HTTP 응답 데이터 전송
close()       ← 연결 종료 (keep-alive 아닌 경우)
```

#### 파일 쓰기 (/file-write)

```javascript
fs.writeFileSync(filename, 'Hello from Node.js!\n'.repeat(100));
```

유발하는 시스템콜:
```
openat()      ← 파일 열기 (O_WRONLY | O_CREAT)
write()       ← 데이터 쓰기 (여러 번 호출될 수 있음)
close()       ← 파일 닫기
```

#### 프로세스 생성 (/spawn-process)

```javascript
const { execSync } = require('child_process');
const result = execSync('uname -a').toString();
```

유발하는 시스템콜:
```
clone()       ← 자식 프로세스 생성
               (fork()는 내부적으로 clone()을 사용)
execve()      ← 자식 프로세스에서 "uname" 프로그램 로드
wait4()       ← 부모가 자식 종료를 대기
pipe2()       ← 부모↔자식 간 통신 파이프 생성
read()        ← 파이프에서 결과 읽기
```

#### 메모리 할당 (/memory)

```javascript
const buffers = [];
for (let i = 0; i < 50; i++) {
    buffers.push(Buffer.alloc(1024 * 1024)); // 1MB씩 50번
}
```

유발하는 시스템콜:
```
mmap()        ← 큰 메모리 블록 할당 (1MB 이상은 mmap 사용)
               (malloc은 작은 블록에 brk, 큰 블록에 mmap 사용)
munmap()      ← 가비지 컬렉션 시 메모리 반환
brk()         ← 작은 할당 시 힙 확장
```

### Node.js 이벤트 루프와 시스템콜

```
Node.js는 싱글 스레드지만 libuv로 비동기 I/O를 처리한다.

Main Thread (이벤트 루프):
  ┌──→ epoll_wait()  ← "새 이벤트 있어?" (블로킹)
  │         │
  │         ▼ 이벤트 도착!
  │    callback 실행
  │         │
  │         ▼
  └────── 다시 대기

libuv Thread Pool (파일 I/O 등):
  Worker 1: read() → callback 등록
  Worker 2: write() → callback 등록
  Worker 3: DNS lookup → callback 등록
  Worker 4: 대기 중
```

이 때문에 Node.js를 추적하면 `epoll_wait`가 매우 자주 나타난다.

---

## 5.4 서비스 2: FastAPI 서버 (fastapi_server.py)

### 서비스 개요

```
Port: 8082
역할: Python 기반 다양한 시스템콜 유발

엔드포인트        유발하는 시스템콜
───────────────────────────────────────
/                 read, write (단순 응답)
/file-ops         openat, write, read, unlink (파일 CRUD)
/network-info     socket, connect (DNS/네트워크)
/hash-compute     brk, futex (CPU + 메모리)
/subprocess       clone, execve, pipe, wait4 (프로세스)
/dir-listing      getdents64, openat, fstat (디렉토리)
/sleep-test       nanosleep, clock_gettime (타이머)
```

### 핵심 코드 분석

#### 파일 CRUD (/file-ops)

```python
# 임시 파일 생성 → 쓰기 → 읽기 → 삭제
tmpfile = tempfile.NamedTemporaryFile(delete=False)
tmpfile.write(b"data\n" * 500)      # write()
tmpfile.close()                       # close()

with open(tmpfile.name, "r") as f:    # openat()
    data = f.read()                   # read()

os.unlink(tmpfile.name)              # unlinkat()
```

**파일의 생명주기와 시스템콜:**
```
생성        →  쓰기        →  닫기     →  다시 열기  →  읽기     →  삭제
openat()    →  write()     →  close()  →  openat()   →  read()  →  unlinkat()
(O_CREAT)     (여러 번)                   (O_RDONLY)    (여러 번)
```

#### 디렉토리 탐색 (/dir-listing)

```python
for entry in os.scandir("/etc"):
    entries.append({"name": entry.name, "is_dir": entry.is_dir()})
```

유발하는 시스템콜:
```
openat("/etc")     ← 디렉토리 열기
getdents64()       ← 디렉토리 항목들 읽기 (한 번에 여러 항목)
fstat()            ← 각 항목의 정보 조회 (is_dir 확인)
close()            ← 디렉토리 닫기
```

**`getdents64`는 무엇인가?**
```
디렉토리도 파일이다!
readdir()는 내부적으로 getdents64()를 사용하여
디렉토리의 "내용" (파일 목록)을 읽는다.

/etc 디렉토리의 "내용":
  ┌────────────┬────────────┬────────────┐
  │ hostname   │ passwd     │ shadow     │ ...
  │ (inode=10) │ (inode=20) │ (inode=30) │
  └────────────┴────────────┴────────────┘
  getdents64()로 이 항목들을 읽어온다
```

---

## 5.5 서비스 3: Python File I/O (python_fileio.py)

### 8가지 시나리오 요약

```
시나리오              주요 시스템콜            목적
────────────────────────────────────────────────────────
1. 기본 파일 I/O      openat, read, write     기본 파일 조작
2. 디렉토리 조작      mkdir, getdents64,      디렉토리 생성/탐색/삭제
                      rmdir, unlinkat
3. mmap              mmap, munmap, msync     메모리 매핑 파일 I/O
4. 심볼릭 링크        symlinkat, readlinkat,   링크와 메타데이터
                      lstat, stat
5. 권한 변경          fchmodat, access        파일 권한 조작
6. 임시 파일 폭풍     openat, close, unlinkat  대량 파일 생성/삭제
7. 파이프             pipe2, fork, read,      프로세스간 통신
                      write, wait4
8. JSON 처리          openat, read, write,    직렬화/역직렬화
                      brk (메모리 할당)
```

### 시나리오 3: mmap 파일 I/O (상세)

```python
# 1MB 파일을 메모리에 매핑
with open(filepath, "r+b") as f:
    mm = mmap.mmap(f.fileno(), size)  # mmap() 시스템콜!

    # 메모리처럼 접근하지만, 실제로는 파일을 읽고 쓰는 것
    for i in range(0, size, 4):
        struct.pack_into('I', mm, i, i)  # 메모리 쓰기 = 파일 쓰기

    mm.flush()   # msync() - 변경사항을 디스크에 반영
    mm.close()   # munmap() - 매핑 해제
```

**mmap이 왜 빠른가?**
```
일반 read/write:
  유저 버퍼 ←복사→ 커널 버퍼 ←복사→ 디스크
  (데이터가 2번 복사됨)

mmap:
  유저 주소 공간 = 커널 페이지 캐시  ←→ 디스크
  (데이터 복사 없이 직접 접근, "zero-copy")
```

### 시나리오 7: 파이프 통신 (상세)

```python
r, w = os.pipe()         # pipe2() - 파이프 생성 (읽기용 fd, 쓰기용 fd)
pid = os.fork()          # clone() - 프로세스 복제

if pid == 0:
    # 자식 프로세스
    os.close(r)          # 읽기 끝 닫기
    os.write(w, data)    # 파이프에 쓰기
    os._exit(0)
else:
    # 부모 프로세스
    os.close(w)          # 쓰기 끝 닫기
    os.read(r, 4096)     # 파이프에서 읽기
    os.waitpid(pid, 0)   # 자식 종료 대기
```

```
부모 프로세스 (PID=100)        자식 프로세스 (PID=101)
     │                              │
  pipe2() → [r=3, w=4]              │
  clone() ──────────────────→  (복제됨, r=3, w=4)
     │                              │
  close(4)                     close(3)
     │                              │
     │ ←───── 파이프 ──────── write(4, data)
  read(3)                           │
     │                         exit(0)
  waitpid(101)
```

---

## 5.6 서비스별 시스템콜 예상 비율

```
Node.js HTTP 서버:
  epoll_wait  ████████████████████  40%
  read        ██████████            20%
  write       ██████████            20%
  futex       ████                   8%
  기타         ██████                12%

Redis:
  epoll_wait  ██████████████████    35%
  read        ████████████          25%
  write       ████████████          25%
  fsync       ██                     3%
  기타         ██████                12%

Python FileIO:
  openat      ████████████████      30%
  write       ████████████          25%
  read        ██████████            20%
  close       ██████                12%
  기타         ██████                13%

Network Test:
  socket      ████████████          25%
  connect     ████████████          25%
  sendto      ████████              15%
  recvfrom    ████████              15%
  close       ████████              15%
  기타         ██                     5%
```

이 비율은 eBPF로 추적한 CSV 데이터를 분석하면 실제로 확인할 수 있다!

---

## 5.7 핵심 정리

```
┌─────────────────────────────────────────────────┐
│  서비스별 특성 요약                                │
│                                                  │
│  웹 서버: epoll + socket I/O 중심                 │
│  DB서버:  file I/O + network I/O 균형              │
│  파일 처리: open/read/write/close 집중             │
│  네트워크: socket/connect/send/recv 집중           │
│  컨테이너: clone/namespace/cgroup 특수 syscall     │
│                                                  │
│  → 같은 "데이터 저장"이라도 서비스에 따라           │
│    완전히 다른 시스템콜 패턴을 보인다!              │
└─────────────────────────────────────────────────┘
```

> **다음 Chapter에서는** 테스트 시나리오 스크립트를 분석한다.
