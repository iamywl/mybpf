# myBPF — eBPF 기반 시스템콜 추적 프로젝트

다양한 서비스를 실행하고, eBPF(BCC)를 활용하여 프로세스별 모든 시스템콜을 추적하는 프로젝트.
시스템콜 인자를 플래그명/파일경로/상수명으로 디코딩하여 CSV로 저장한다.

## 프로젝트 구조

```
myBPF/
├── tracer.py                     # BCC 기반 syscall tracer (핵심)
├── run_all.sh                    # 전체 파이프라인 오케스트레이터
├── run_single.sh                 # 개별 시나리오 실행
├── services/                     # 추적 대상 서비스
│   ├── node_http.js              #   Node.js HTTP 서버 (:8081)
│   ├── fastapi_server.py         #   FastAPI 서버 (:8082)
│   └── python_fileio.py          #   Python File I/O 집중 서비스
├── scenarios/                    # 테스트 시나리오
│   ├── redis_test.sh             #   Redis 10가지 시나리오
│   ├── http_test.sh              #   HTTP 부하 테스트
│   ├── network_test.sh           #   TCP/UDP/UDS/DNS 테스트
│   ├── docker_test.sh            #   Docker 컨테이너 라이프사이클
│   └── system_test.sh            #   signal/timer/epoll/proc
├── books/                        # 학습 교재 (Chapter 1~8)
├── bug_reports/                  # 개발 과정 이슈 기록
└── output/                       # CSV 추적 결과 저장
```

## 환경 요구사항

- Ubuntu 22.04+ (커널 5.15+, BTF 지원 필요)
- BCC 도구: `apt install bpfcc-tools python3-bpfcc`
- bpftrace: `apt install bpftrace`
- Node.js, Python3, Redis, Docker (추적 대상 서비스)
- FastAPI: `pip3 install fastapi uvicorn`
- **root 권한 필수** (eBPF 프로그램 로드에 필요)

## 실행 방법

### 전체 파이프라인 실행

```bash
cd ~/myBPF
sudo bash run_all.sh [duration_seconds]
# 기본 60초, 모든 서비스 + 모든 시나리오 + CSV 저장
```

### 개별 시나리오 실행

```bash
sudo bash run_single.sh redis 30       # Redis 시나리오 (30초)
sudo bash run_single.sh http 30        # HTTP 시나리오
sudo bash run_single.sh fileio 20      # 파일 I/O 시나리오
sudo bash run_single.sh network 30     # 네트워크 시나리오
sudo bash run_single.sh docker 30      # Docker 시나리오
sudo bash run_single.sh system 30      # 시스템 서비스 시나리오
sudo bash run_single.sh all 60         # 전체 순차 실행
```

### tracer 단독 사용

```bash
# 전체 시스템 추적 (10초)
sudo python3 tracer.py --duration 10

# 특정 PID만 추적
sudo python3 tracer.py --pid 1234 --duration 30

# 특정 프로세스 이름 필터
sudo python3 tracer.py --comm redis --duration 20

# 출력 파일 지정
sudo python3 tracer.py --output output/my_trace.csv --duration 15
```

## CSV 출력 형식

```
timestamp, elapsed_ns, pid, tid, uid, comm, syscall_nr, syscall_name,
arg0, arg1, arg2, arg3, arg4, arg5, return_value, return_decoded, filename
```

### 인자 디코딩 예시

| 항목 | raw 값 | 디코딩 결과 |
|------|--------|------------|
| openat dirfd | `18446744073709551516` | `AT_FDCWD` |
| openat 경로 | `0x7fff12345678` (주소) | `"/etc/hostname"` |
| openat flags | `524288` | `O_RDONLY\|O_CLOEXEC` |
| socket domain | `2` | `AF_INET` |
| socket type | `524289` | `SOCK_STREAM\|SOCK_CLOEXEC` |
| clone flags | `0x1200011` | `CLONE_CHILD_CLEARTID\|CLONE_VM\|...` |
| kill signal | `15` | `SIGTERM` |
| mprotect prot | `5` | `PROT_EXEC\|PROT_READ` |
| futex op | `129` | `FUTEX_WAKE\|FUTEX_PRIVATE` |
| 반환값 `-2` | `-2` | `-2(ENOENT)` |
| 반환값 `5` (openat) | `5` | `fd=5` |

## 추적 대상 서비스

| 서비스 | 포트 | 주요 syscall 패턴 |
|--------|------|------------------|
| Node.js HTTP | 8081 | epoll_wait, accept4, read, write |
| FastAPI | 8082 | epoll_wait, read, write, futex |
| Redis | 6379 | epoll_wait, read, write, fsync |
| Python FileIO | - | openat, read, write, mmap, pipe |
| Docker | - | clone(CLONE_NEW*), mount, pivot_root |

## CSV 분석 (명령줄)

```bash
# 가장 많이 호출된 syscall Top 10
tail -n +2 output/trace_all_*.csv | cut -d',' -f8 | sort | uniq -c | sort -rn | head -10

# 프로세스별 이벤트 수
tail -n +2 output/trace_all_*.csv | cut -d',' -f6 | sort | uniq -c | sort -rn | head -10

# 에러 발생한 syscall (return < 0)
grep -E ",-[0-9]+" output/trace_all_*.csv | cut -d',' -f6,8,16 | sort | uniq -c | sort -rn | head -10
```

## 교재 (books/)

| Chapter | 내용 |
|---------|------|
| 01 | eBPF란 무엇인가 — 원리, Verifier, JIT, strace 비교 |
| 02 | 시스템콜 개념 — 종류, 호출 과정, 보안 |
| 03 | BCC 프레임워크 — Map, Perf Buffer, Helper 함수 |
| 04 | tracer.py 코드 분석 — BPF C 코드 + Python 한 줄씩 |
| 05 | 추적 대상 서비스 분석 — Node.js, FastAPI, FileIO |
| 06 | 테스트 시나리오 분석 — Redis, HTTP, Network, Docker, System |
| 07 | 오케스트레이터와 CSV 결과 분석 |
| 08 | 시스템콜 인자 디코딩 — 구현 원리와 난관 |

## 아키텍처

```
                    커널 공간                              유저 공간
┌──────────────────────────────────┐    ┌──────────────────────────────────┐
│  Tracepoint: raw_syscalls        │    │  tracer.py (Python/BCC)          │
│                                  │    │                                  │
│  sys_enter:                      │    │  이벤트 수신                      │
│   ├─ 인자 6개 수집               │    │   ├─ 파일경로 디코딩              │
│   ├─ 유저 메모리 문자열 읽기      │    │   ├─ 플래그 비트마스크 해석       │
│   └─ entry_map에 저장            │    │   ├─ unsigned→signed 변환        │
│                                  │    │   ├─ 상수명/errno 조회           │
│  sys_exit:                       │    │   └─ CSV 기록                    │
│   ├─ entry_map 조회              │    │                                  │
│   ├─ 반환값 합산                 │    │  run_all.sh / run_single.sh      │
│   └─ perf_submit → 유저 전송     │    │   ├─ 서비스 자동 시작/종료       │
│                                  │    │   ├─ 시나리오 순차 실행          │
└──────────────────────────────────┘    │   └─ 결과 요약 출력              │
                                        └──────────────────────────────────┘
```
