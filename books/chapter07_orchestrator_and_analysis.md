# Chapter 7: 오케스트레이터와 CSV 결과 분석

## 7.1 한 줄 요약

> `run_all.sh`가 서비스, tracer, 시나리오를 **자동으로 조율**하고, CSV 결과를 분석하는 방법을 배운다.

---

## 7.2 오케스트레이터 (run_all.sh) 동작 흐름

```
sudo bash run_all.sh
     │
     ▼
[0단계] 환경 확인
     │  - root 권한 확인
     │  - output 디렉토리 생성
     │
     ▼
[1단계] 서비스 시작
     │  - Node.js HTTP 서버 (백그라운드, PID 기록)
     │  - FastAPI 서버 (백그라운드, PID 기록)
     │  - 2초 대기 (서비스 기동 시간)
     │
     ▼
[2단계] Tracer 시작
     │  - tracer.py (백그라운드, 전체 추적)
     │  - 3초 대기 (BPF 컴파일 시간)
     │
     ▼
[3단계] 시나리오 순차 실행
     │  ├── redis_test.sh    (Redis 명령어 테스트)
     │  ├── python_fileio.py (파일 I/O 시나리오)
     │  ├── http_test.sh     (HTTP 부하 테스트)
     │  ├── network_test.sh  (네트워크 테스트)
     │  ├── system_test.sh   (시스템 서비스 테스트)
     │  └── docker_test.sh   (컨테이너 테스트)
     │
     ▼
[4단계] 개별 프로세스 추적 (10초씩)
     │  ├── Redis PID 추적 + Redis 부하
     │  ├── Node.js PID 추적 + HTTP 부하
     │  └── FastAPI PID 추적 + HTTP 부하
     │
     ▼
[5단계] 정리 및 결과 요약
     │  - 서비스 프로세스 종료
     │  - CSV 파일 크기/이벤트 수 출력
     │
     ▼
[완료] output/ 디렉토리에 CSV 파일 생성됨
```

### trap과 cleanup 이해하기

```bash
cleanup() {
    # 서비스 프로세스 종료
    while read -r pid name; do
        kill "$pid" 2>/dev/null
    done < "$PIDS_FILE"
}

trap cleanup EXIT
# → 스크립트가 어떻게 종료되든 (정상/Ctrl+C/에러) cleanup이 실행됨
```

**왜 중요한가?**
```
trap이 없으면:                    trap이 있으면:
  Ctrl+C로 중단 시                  Ctrl+C로 중단 시
  → Node.js 서버 계속 실행 중!       → cleanup() 호출
  → FastAPI 서버 계속 실행 중!       → 모든 서비스 자동 종료
  → 포트 8081, 8082 점유됨           → 깔끔한 정리
```

---

## 7.3 run_single.sh 사용법

개별 시나리오만 실행하고 싶을 때:

```bash
# Redis만 30초 추적
sudo bash run_single.sh redis 30

# 파일 I/O만 추적
sudo bash run_single.sh fileio 20

# 전체 시나리오 순차 실행
sudo bash run_single.sh all 60

# 사용 가능한 시나리오
# redis, http, fileio, network, docker, system, all
```

---

## 7.4 CSV 결과 분석 방법

### 기본 분석 (명령줄)

```bash
# 1. 이벤트 수 확인
wc -l output/trace_all_*.csv
# → 15001 (헤더 1줄 + 이벤트 15000개)

# 2. 가장 많이 호출된 시스템콜 Top 10
tail -n +2 output/trace_all_*.csv | \
  cut -d',' -f8 | sort | uniq -c | sort -rn | head -10
# 출력 예:
#   3500 futex
#   2100 epoll_wait
#   1800 read
#   1500 write
#   1200 openat
#   ...

# 3. 프로세스별 시스템콜 수
tail -n +2 output/trace_all_*.csv | \
  cut -d',' -f6 | sort | uniq -c | sort -rn | head -10
# 출력 예:
#   5000 node
#   3000 python3
#   2000 redis-server
#   1000 curl
#   ...

# 4. 특정 프로세스의 시스템콜 분포
grep "redis-server" output/trace_all_*.csv | \
  cut -d',' -f8 | sort | uniq -c | sort -rn
# 출력 예:
#   800 epoll_wait
#   500 read
#   500 write
#   100 openat
#   50  close
```

### Python으로 분석 (심화)

```python
import pandas as pd

# CSV 로드
df = pd.read_csv("output/trace_all_20260316_143000.csv")

# 기본 통계
print(f"총 이벤트 수: {len(df)}")
print(f"추적된 프로세스 수: {df['comm'].nunique()}")
print(f"사용된 시스템콜 수: {df['syscall_name'].nunique()}")

# 시스템콜 Top 10
print("\n=== 시스템콜 Top 10 ===")
print(df['syscall_name'].value_counts().head(10))

# 프로세스별 시스템콜 수
print("\n=== 프로세스별 이벤트 수 ===")
print(df.groupby('comm')['syscall_name'].count().sort_values(ascending=False))

# 프로세스별 시스템콜 종류 피벗 테이블
pivot = df.pivot_table(
    index='comm',
    columns='syscall_name',
    values='pid',
    aggfunc='count',
    fill_value=0
)
print("\n=== 프로세스 × 시스템콜 매트릭스 ===")
print(pivot)

# 에러 발생한 시스템콜 (반환값 < 0)
errors = df[df['return_value'] < 0]
print(f"\n=== 에러 발생 시스템콜: {len(errors)}건 ===")
print(errors[['comm','syscall_name','return_value']].value_counts().head(10))
```

### 분석에서 찾을 수 있는 인사이트 예시

```
인사이트 1: "Node.js가 Redis보다 epoll_wait를 더 많이 호출"
  → Node.js의 이벤트 루프가 더 적극적으로 폴링한다

인사이트 2: "Docker 시나리오에서 clone의 flag가 다르다"
  → 일반 fork는 clone(0), 컨테이너는 clone(CLONE_NEW*) 사용

인사이트 3: "redis-server의 read 반환값이 대부분 작다 (< 100)"
  → Redis 프로토콜의 명령어가 짧기 때문

인사이트 4: "python_fileio에서 openat의 arg0이 -100인 경우가 많다"
  → -100 = AT_FDCWD (현재 디렉토리 기준 열기)
  → 절대 경로가 아닌 상대 경로를 사용했다는 의미

인사이트 5: "curl의 connect 후 1ms 이내에 sendto 호출"
  → TCP 연결 수립 후 즉시 HTTP 요청 전송
```

---

## 7.5 반환값 해석

시스템콜의 반환값은 성공/실패를 나타낸다:

```
양수 또는 0: 성공
  read()  → 읽은 바이트 수 (0 = EOF)
  open()  → 파일 디스크립터 번호 (3, 4, 5, ...)
  fork()  → 자식 PID
  write() → 쓴 바이트 수

음수: 에러 (errno의 음수값)
  -1  (EPERM)    → 권한 없음
  -2  (ENOENT)   → 파일/디렉토리 없음
  -9  (EBADF)    → 잘못된 파일 디스크립터
  -11 (EAGAIN)   → 리소스 일시적 사용 불가 (비동기 I/O에서 흔함)
  -13 (EACCES)   → 접근 거부
  -17 (EEXIST)   → 이미 존재함
  -110 (ETIMEDOUT) → 타임아웃

주의: -11 (EAGAIN)은 에러가 아닌 경우가 많다!
  논블로킹 소켓에서 "아직 데이터 없음"을 의미
  → 정상 동작의 일부
```

---

## 7.6 핵심 정리

```
┌─────────────────────────────────────────────────┐
│  분석 핵심 포인트                                 │
│                                                  │
│  1. run_all.sh: 서비스→tracer→시나리오 자동 조율   │
│  2. trap EXIT: 비정상 종료 시에도 깔끔한 정리      │
│  3. CSV 분석: cut/sort/uniq 또는 pandas 사용      │
│  4. 핵심 지표: syscall 분포, 프로세스별 패턴,      │
│     에러율, 반환값 분석                            │
│  5. 반환값 음수 = 에러 (단, EAGAIN은 예외)         │
└─────────────────────────────────────────────────┘
```

> **이것으로 교재를 마친다.** 이 프로젝트를 통해 eBPF의 원리, 시스템콜의 동작,
> BCC 프레임워크의 사용법, 그리고 실제 서비스의 시스템콜 패턴을 이해할 수 있다.
