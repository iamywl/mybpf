# Chapter 4: tracer.py 코드 완전 분석

## 4.1 한 줄 요약

> `tracer.py`는 BCC를 이용하여 **모든 시스템콜을 프로세스별로 추적**하고 CSV로 저장하는 프로그램이다.

---

## 4.2 전체 구조 한눈에 보기

```
tracer.py
├── [1] syscall 번호→이름 매핑 (SYSCALL_TABLE)
├── [2] BPF C 프로그램 (BPF_PROGRAM)
│   ├── 데이터 구조체 (syscall_event_t)
│   ├── sys_enter 핸들러 (진입 시 인자 저장)
│   └── sys_exit 핸들러 (반환 시 이벤트 전송)
├── [3] SyscallTracer 클래스 (Python)
│   ├── BPF 준비 (_prepare_bpf)
│   ├── CSV 파일 관리 (_open_csv)
│   ├── 이벤트 처리 (_handle_event)
│   └── 메인 루프 (run)
└── [4] main() - 인자 파싱 및 실행
```

---

## 4.3 Part 1: 시스템콜 번호→이름 매핑

커널은 시스템콜을 **번호**로 관리한다 (예: read=0, write=1).
사람이 읽으려면 이름으로 변환해야 한다.

```python
SYSCALL_TABLE = {}

def load_syscall_table():
    global SYSCALL_TABLE
    header = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
    try:
        with open(header, "r") as f:
            for line in f:
                # "#define __NR_read 0" 같은 줄을 파싱
                if line.strip().startswith("#define __NR_"):
                    parts = line.split()
                    name = parts[1].replace("__NR_", "")  # "__NR_read" → "read"
                    num = int(parts[2])                     # "0"
                    SYSCALL_TABLE[num] = name               # {0: "read"}
    except FileNotFoundError:
        # 헤더 파일이 없으면 주요 syscall을 하드코딩
        SYSCALL_TABLE.update({0: "read", 1: "write", ...})
```

**동작 흐름:**
```
커널 헤더 파일:
  #define __NR_read 0       →  SYSCALL_TABLE = {
  #define __NR_write 1      →      0: "read",
  #define __NR_open 2       →      1: "write",
  #define __NR_close 3      →      2: "open",
  ...                       →      3: "close", ...
                                }

나중에 사용:
  syscall_name(0)  →  "read"
  syscall_name(42) →  "connect"
  syscall_name(999)→  "syscall_999" (알 수 없는 번호)
```

---

## 4.4 Part 2: BPF C 프로그램 (커널에서 실행)

이것이 실제로 **커널 안에서 실행되는** 코드이다.

### 4.4.1 데이터 구조체 정의

```c
struct syscall_event_t {
    u64 timestamp_ns;        // 이벤트 발생 시간 (나노초)
    u32 pid;                 // 프로세스 ID
    u32 tid;                 // 스레드 ID
    u32 uid;                 // 사용자 ID
    u32 syscall_nr;          // 시스템콜 번호 (0=read, 1=write, ...)
    u64 args[6];             // 시스템콜 인자 6개
    s64 ret;                 // 반환값 (성공=양수, 실패=음수)
    char comm[16];           // 프로세스 이름 ("node", "python3" 등)
    char filename[256];      // 파일 경로 (BPF에서 유저메모리 읽기)
};
```

이 구조체가 **커널→유저**로 전달되는 이벤트의 형태이다.
`filename` 필드는 BPF 프로그램이 유저 공간 메모리에서 읽어온 문자열이다
(Chapter 8에서 상세히 설명).

```
하나의 이벤트 예시:
┌──────────────┬─────────────────────────┐
│ timestamp_ns │ 1234567890000           │
│ pid          │ 3456                    │
│ tid          │ 3456                    │
│ uid          │ 1000                    │
│ syscall_nr   │ 257                     │
│ args[0]      │ AT_FDCWD (-100)         │
│ args[1]      │ 0x7fff12345678          │
│ args[2]      │ O_RDONLY                │
│ ret          │ 5 (fd=5, 성공!)          │
│ comm         │ "python3"               │
│ filename     │ "/etc/hostname"         │
└──────────────┴─────────────────────────┘
→ "python3 프로세스(PID 3456)가 openat("/etc/hostname") 호출하여 fd 5를 받음"
```

### 4.4.2 임시 저장소 (entry_map)

왜 임시 저장소가 필요한가?

```
문제:
  sys_enter 시점: 인자(arg0, arg1, arg2)를 알 수 있지만, 반환값은 모름
  sys_exit 시점:  반환값(ret)을 알 수 있지만, 인자는 이미 사라짐

해결:
  sys_enter에서 인자를 entry_map에 저장
  sys_exit에서 entry_map에서 꺼내서 합침
```

```c
// 진입 정보를 임시 저장하는 구조체
struct entry_info_t {
    u64 timestamp_ns;   // 진입 시간 (나중에 소요시간 계산용)
    u32 syscall_nr;     // 시스템콜 번호
    u64 arg0, arg1, arg2; // 인자들
};

// Hash Map: (PID+TID) → entry_info_t
BPF_HASH(entry_map, u64, struct entry_info_t);
```

```
시간 흐름:
  ──────────────────────────────────────→
  │                                    │
sys_enter                           sys_exit
  │                                    │
  │ entry_map에 저장:                   │ entry_map에서 꺼냄:
  │  key = pid_tgid                    │  entry = entry_map[pid_tgid]
  │  value = {시간, 인자들}             │  이벤트 = entry + ret
  │                                    │  events.perf_submit(이벤트)
  │                                    │  entry_map.delete(pid_tgid)
```

### 4.4.3 sys_enter 핸들러 (시스템콜 진입)

```c
TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    // (1) 현재 프로세스 식별
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;    // 상위 32비트 = PID

    // (2) 필터링 (특정 PID만 추적할 때)
    FILTER_PID    // → "if (pid != 타겟PID) return 0;"로 치환됨

    // (3) 진입 정보 저장
    struct entry_info_t entry = {};
    entry.timestamp_ns = bpf_ktime_get_ns();  // 현재 시간
    entry.syscall_nr = args->id;               // 시스템콜 번호
    entry.arg0 = args->args[0];                // 첫 번째 인자
    entry.arg1 = args->args[1];
    entry.arg2 = args->args[2];

    // (4) Map에 저장 (key: pid_tgid)
    entry_map.update(&pid_tgid, &entry);

    return 0;
}
```

**`args`는 어디서 오는가?**

`TRACEPOINT_PROBE`를 사용하면 BCC가 자동으로 `args` 변수를 제공한다.
`raw_syscalls:sys_enter`의 경우:
```c
args->id     // 시스템콜 번호
args->args[] // 시스템콜 인자 배열 (최대 6개)
```

### 4.4.4 sys_exit 핸들러 (시스템콜 반환)

```c
TRACEPOINT_PROBE(raw_syscalls, sys_exit) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;

    FILTER_PID

    // (1) 진입 시 저장한 정보 조회
    struct entry_info_t *entry = entry_map.lookup(&pid_tgid);
    if (!entry) return 0;  // 진입 정보가 없으면 무시 (필터된 경우)

    // (2) 완성된 이벤트 구성
    struct syscall_event_t event = {};
    event.timestamp_ns = entry->timestamp_ns;   // 진입 시간
    event.pid = pid;
    event.tid = (u32)pid_tgid;
    event.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event.syscall_nr = entry->syscall_nr;       // 진입 시 저장한 syscall 번호
    event.arg0 = entry->arg0;                   // 진입 시 저장한 인자들
    event.arg1 = entry->arg1;
    event.arg2 = entry->arg2;
    event.ret = args->ret;                      // ★ 반환값은 여기서만 알 수 있음!
    event.is_exit = 1;
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // (3) 유저 공간으로 이벤트 전송
    events.perf_submit(args, &event, sizeof(event));

    // (4) 임시 저장소 정리
    entry_map.delete(&pid_tgid);
    return 0;
}
```

**전체 흐름을 그림으로:**

```
프로세스가 read(fd=3, buf, 1024) 호출
     │
     ▼
[sys_enter 실행]
  pid_tgid = 3456_3456
  entry = {time=T1, nr=0, arg0=3, arg1=buf주소, arg2=1024}
  entry_map[3456_3456] = entry
     │
     │  (커널이 실제 read 작업 수행...)
     │
     ▼
[sys_exit 실행]
  entry = entry_map[3456_3456]  // 아까 저장한 정보 꺼냄
  event = {
    time=T1, pid=3456, comm="python3",
    syscall=0("read"), arg0=3, arg1=buf, arg2=1024,
    ret=512  ← "512바이트 읽음"
  }
  events.perf_submit(event)     // Python으로 전송!
  entry_map.delete(3456_3456)   // 정리
     │
     ▼
[Python callback]
  CSV에 한 줄 기록!
```

---

## 4.5 Part 3: Python 코드 (유저 공간)

### 4.5.1 BPF 준비 (_prepare_bpf)

```python
def _prepare_bpf(self):
    code = BPF_PROGRAM  # C 코드 문자열

    # PID 필터 적용 (문자열 치환)
    if self.args.pid:
        # "FILTER_PID"를 실제 필터 코드로 교체
        code = code.replace("FILTER_PID",
            f"if (pid != {self.args.pid}) return 0;")
    else:
        # 필터 없으면 빈 문자열로 (모든 프로세스 추적)
        code = code.replace("FILTER_PID", "")

    return code
```

**왜 문자열 치환을 사용하는가?**

BPF 프로그램은 컴파일 시점에 상수가 결정되어야 한다.
Python 변수를 C 코드에 직접 넣을 수 없으므로, 문자열 치환으로 "템플릿"을 완성한다.

```
치환 전 (템플릿):           치환 후 (PID=3456 필터):
  FILTER_PID          →     if (pid != 3456) return 0;

치환 후 (필터 없음):
  FILTER_PID          →     (빈 문자열 - 아무 필터 안 함)
```

### 4.5.2 이벤트 처리 (_handle_event)

```python
def _handle_event(self, cpu, data, size):
    # (1) 커널에서 보낸 이벤트 파싱
    event = self.bpf["events"].event(data)
    # → syscall_event_t 구조체가 Python 객체로 변환됨
    # → event.pid, event.comm, event.syscall_nr 등으로 접근

    # (2) 프로세스 이름 디코딩
    comm = event.comm.decode("utf-8", errors="replace")
    # → 커널에서 온 바이트열을 문자열로 변환
    # → b"python3\x00..." → "python3"

    # (3) COMM 필터 (유저스페이스에서 처리)
    if self.args.comm and self.args.comm not in comm:
        return
    # → --comm redis 옵션 시, "redis"가 포함된 프로세스만 기록

    # (4) 시스템콜 이름 변환
    sc_name = syscall_name(event.syscall_nr)
    # → 0 → "read", 257 → "openat"

    # (5) CSV에 한 줄 기록
    self.csv_writer.writerow([
        ts,                  # "2026-03-16 14:30:00.123456"
        elapsed,             # 경과 시간 (나노초)
        event.pid,           # 3456
        event.tid,           # 3456
        event.uid,           # 1000
        comm,                # "python3"
        event.syscall_nr,    # 257
        sc_name,             # "openat"
        event.arg0,          # 인자값들
        event.arg1,
        event.arg2,
        event.ret,           # 반환값
    ])
```

### 4.5.3 메인 루프 (run)

```python
def run(self):
    # (1) 초기화
    load_syscall_table()                    # syscall 번호→이름 매핑 로드
    code = self._prepare_bpf()              # C 코드 준비 (필터 적용)
    self.bpf = BPF(text=code)               # ★ 컴파일 + 검증 + 로드 + 부착!
    self._open_csv()                        # CSV 파일 오픈

    # (2) perf buffer 설정
    self.bpf["events"].open_perf_buffer(
        self._handle_event,                 # 콜백 함수 등록
        page_cnt=256                        # 버퍼 크기 (256 페이지)
    )

    # (3) 이벤트 수신 루프
    while self.running:
        self.bpf.perf_buffer_poll(timeout=100)  # 100ms마다 이벤트 확인

        # 시간 제한 체크
        if self.args.duration:
            if time.time() - self.start_time >= self.args.duration:
                break

    # (4) 정리
    self.csv_file.close()
```

**`perf_buffer_poll()` 동작:**
```
while True:
    bpf.perf_buffer_poll(timeout=100)
    # → 최대 100ms 대기
    # → 이벤트가 있으면 _handle_event() 콜백 호출
    # → 이벤트가 없으면 100ms 후 루프 계속
    # → Ctrl+C 또는 duration 도달 시 종료
```

---

## 4.6 CSV 출력 형식

```csv
timestamp,elapsed_ns,pid,tid,uid,comm,syscall_nr,syscall_name,arg0,arg1,arg2,return_value
2026-03-16 14:30:00.123,0,3456,3456,1000,python3,257,openat,4294967196,140234567890,0,5
2026-03-16 14:30:00.124,1000000,3456,3456,1000,python3,0,read,5,140234567000,4096,512
2026-03-16 14:30:00.125,2000000,3456,3456,1000,python3,3,close,5,0,0,0
```

각 컬럼의 의미:
```
timestamp     : 이벤트 발생 시각 (사람이 읽을 수 있는 형식)
elapsed_ns    : 추적 시작 이후 경과 시간 (나노초)
pid           : 프로세스 ID
tid           : 스레드 ID (멀티스레드 프로그램에서 중요)
uid           : 사용자 ID (0=root, 1000=일반 사용자)
comm          : 프로세스 이름 (최대 16자)
syscall_nr    : 시스템콜 번호
syscall_name  : 시스템콜 이름 (번호를 변환한 것)
arg0~arg2     : 시스템콜 인자 (처음 3개)
return_value  : 반환값 (양수=성공, 음수=에러코드)
```

---

## 4.7 핵심 정리

```
tracer.py 실행 흐름 전체 요약:

[시작]
  │
  ├─ syscall 번호→이름 테이블 로드 (330+개)
  ├─ C 코드에 PID 필터 적용 (문자열 치환)
  ├─ BPF(text=code) → 컴파일, 검증, JIT, 부착
  ├─ CSV 파일 생성 + 헤더 작성
  │
  ▼
[메인 루프]
  │
  ├─ 시스템콜 발생! (어떤 프로세스든)
  │   ├─ sys_enter: 인자를 entry_map에 저장
  │   └─ sys_exit: entry_map에서 꺼내 + 반환값 합쳐서 perf_submit
  │
  ├─ Python callback 실행
  │   ├─ 이벤트 파싱 (구조체 → Python 객체)
  │   ├─ COMM 필터링
  │   ├─ syscall 번호 → 이름 변환
  │   └─ CSV에 한 줄 기록
  │
  └─ duration 초 경과 또는 Ctrl+C → 종료
```

> **다음 Chapter에서는** 추적 대상 서비스들의 코드를 분석한다.
