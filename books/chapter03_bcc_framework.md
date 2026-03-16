# Chapter 3: BCC 프레임워크 이해하기

## 3.1 한 줄 요약

> BCC(BPF Compiler Collection)는 **Python으로 eBPF 프로그램을 쉽게 작성**할 수 있게 해주는 프레임워크이다.

---

## 3.2 BCC 없이 eBPF를 만든다면?

eBPF를 직접(raw) 작성하려면:

```
1. C로 BPF 프로그램 작성
2. clang/LLVM으로 BPF 바이트코드로 컴파일
3. bpf() 시스템콜로 직접 프로그램 로드
4. perf_event_open()으로 이벤트 연결
5. mmap()으로 커널↔유저 데이터 공유 설정
6. 데이터를 직접 파싱하고 출력
```

→ 50줄짜리 추적 프로그램을 만들려면 500줄 이상의 코드가 필요하다.

### BCC가 해주는 일

```
BCC 없이 (어려움):                  BCC 사용 (쉬움):
┌───────────────────┐            ┌───────────────────┐
│ C 소스 코드 작성    │            │ C 소스 코드를       │
│     ↓              │            │ Python 문자열에 넣기 │
│ clang 컴파일       │            │     ↓              │
│     ↓              │            │ BPF(text=code)     │
│ bpf() 시스템콜     │    ===→    │ (자동으로 전부 처리!) │
│     ↓              │            │     ↓              │
│ perf_event 설정    │            │ 이벤트 콜백 함수 등록 │
│     ↓              │            │     ↓              │
│ mmap 공유 메모리    │            │ 결과 출력!          │
│     ↓              │            └───────────────────┘
│ 데이터 파싱        │
└───────────────────┘
```

---

## 3.3 BCC의 구조

BCC 프로그램은 항상 **두 부분**으로 구성된다:

```
┌───────────────────────────────────────────────┐
│              BCC 프로그램 구조                   │
│                                               │
│  ┌─────────────────────────┐                  │
│  │  Part 1: C 코드          │  ← 커널에서 실행  │
│  │  (BPF 프로그램)          │     (데이터 수집)  │
│  │  "어떤 이벤트에서         │                  │
│  │   무슨 데이터를 모을까?"   │                  │
│  └─────────────┬───────────┘                  │
│                │ perf buffer                   │
│  ┌─────────────▼───────────┐                  │
│  │  Part 2: Python 코드     │  ← 유저에서 실행  │
│  │  (결과 처리)             │     (데이터 처리)  │
│  │  "받은 데이터를           │                  │
│  │   어떻게 보여줄까?"       │                  │
│  └─────────────────────────┘                  │
└───────────────────────────────────────────────┘
```

### 실제 예제: "hello world"

```python
from bcc import BPF

# Part 1: C 코드 (커널에서 실행)
bpf_code = """
int hello(void *ctx) {
    bpf_trace_printk("Hello from kernel!\\n");
    return 0;
}
"""

# Part 2: Python 코드 (유저에서 실행)
b = BPF(text=bpf_code)                          # C 코드를 컴파일 + 로드
b.attach_kprobe(event="__x64_sys_clone", fn_name="hello")  # clone syscall에 부착
b.trace_print()                                  # 결과 출력
```

실행하면:
```
node-1234  [002] .... 1234.567: hello: Hello from kernel!
redis-5678 [001] .... 1234.890: hello: Hello from kernel!
```
→ 프로세스가 `clone` (새 프로세스 생성) 할 때마다 메시지가 출력된다!

---

## 3.4 BCC의 핵심 개념들

### 3.4.1 Tracepoint

커널이 **미리 정의해둔 안정적인 이벤트 지점**이다.

```bash
# 사용 가능한 tracepoint 목록 보기
sudo ls /sys/kernel/debug/tracing/events/

# syscall 관련 tracepoint
sudo ls /sys/kernel/debug/tracing/events/raw_syscalls/
# → sys_enter  sys_exit
```

우리 프로젝트에서 사용하는 tracepoint:
```
raw_syscalls:sys_enter  ← 모든 시스템콜 진입 시
raw_syscalls:sys_exit   ← 모든 시스템콜 반환 시
```

**장점:** 커널 버전이 바뀌어도 tracepoint는 안정적으로 유지된다.
(kprobe는 커널 내부 함수명이 바뀌면 깨질 수 있음)

### 3.4.2 BPF Map (데이터 저장소)

BPF 프로그램은 일반 변수를 유저 공간과 공유할 수 없다.
대신 **BPF Map**이라는 특별한 자료구조를 사용한다.

```
커널 공간                              유저 공간
┌──────────────┐                     ┌──────────────┐
│ BPF 프로그램  │                     │ Python 코드   │
│              │                     │              │
│  map.update()│ ──┐                 │              │
│              │   │   ┌─────────┐   │  map.items() │
│  map.lookup()│ ──┼──→│ BPF Map │←──┤              │
│              │   │   └─────────┘   │              │
│  map.delete()│ ──┘                 │              │
└──────────────┘                     └──────────────┘
```

BCC에서 자주 사용하는 Map 종류:

```python
# Hash Map: key-value 저장
BPF_HASH(my_map, u32, u64);        # C에서 선언
# → Python에서: b["my_map"][key] 로 접근

# Array: 인덱스 기반 배열
BPF_ARRAY(my_array, u64, 256);

# Histogram: 분포 저장 (로그 스케일)
BPF_HISTOGRAM(dist);

# Perf Output: 이벤트 스트림 전송 (★ 우리가 사용!)
BPF_PERF_OUTPUT(events);
```

### 3.4.3 Perf Buffer (이벤트 전송)

실시간으로 커널 → 유저로 이벤트를 전송하는 채널이다.

```
커널에서:
  events.perf_submit(args, &event, sizeof(event));
  // "이 이벤트 데이터를 유저 공간으로 보내줘!"

유저(Python)에서:
  b["events"].open_perf_buffer(callback_fn)
  b.perf_buffer_poll()
  // "커널에서 이벤트가 오면 callback_fn을 호출해줘!"
```

이것은 **생산자-소비자(Producer-Consumer) 패턴**이다:
```
커널 (생산자)                    유저 (소비자)
  │                              │
  │ event1 ──→ ┌──────────┐      │
  │ event2 ──→ │ Ring      │ ──→ │ callback(event1)
  │ event3 ──→ │ Buffer    │ ──→ │ callback(event2)
  │            └──────────┘ ──→ │ callback(event3)
```

---

## 3.5 BCC Helper 함수들

BPF 프로그램에서 사용할 수 있는 커널 helper 함수들:

```c
// 현재 프로세스의 PID/TID 가져오기
u64 pid_tgid = bpf_get_current_pid_tgid();
u32 pid = pid_tgid >> 32;       // 상위 32비트 = PID (프로세스 ID)
u32 tid = (u32)pid_tgid;        // 하위 32비트 = TID (스레드 ID)

// 현재 프로세스 이름 가져오기
char comm[16];
bpf_get_current_comm(&comm, sizeof(comm));
// → "node", "python3", "redis-server" 등

// 현재 시간 (나노초 단위)
u64 ts = bpf_ktime_get_ns();

// 현재 UID/GID 가져오기
u64 uid_gid = bpf_get_current_uid_gid();
u32 uid = uid_gid & 0xFFFFFFFF;  // 하위 32비트 = UID
```

### PID vs TID 이해하기

```
프로세스 (PID=1000)
├── 메인 스레드 (TID=1000)   ← PID와 TID가 같음
├── 워커 스레드 (TID=1001)   ← PID는 같고 TID만 다름
└── 워커 스레드 (TID=1002)

bpf_get_current_pid_tgid() 반환값:
  상위 32비트 (TGID/PID): 1000
  하위 32비트 (TID):      1001 (현재 실행 중인 스레드)
```

---

## 3.6 BCC 프로그램 실행 흐름

```
Python 코드 실행
     │
     ▼
BPF(text=c_code)
     │
     ├──→ [1] C 코드를 LLVM으로 컴파일 → BPF 바이트코드
     ├──→ [2] Verifier에게 전달 → 안전성 검증
     ├──→ [3] JIT 컴파일 → 네이티브 코드
     └──→ [4] Tracepoint에 부착 (자동!)
              │
              ▼
         커널 이벤트 발생 (syscall 호출)
              │
              ▼
         BPF 프로그램 실행 (커널 내)
              │
              ▼
         perf_submit() → Ring Buffer
              │
              ▼
         Python callback 호출 (유저)
              │
              ▼
         CSV 파일에 기록
```

---

## 3.7 자주 하는 실수와 주의사항

### 실수 1: 문자열 비교

```c
// ❌ 틀림 - BPF에서 strcmp() 사용 불가
if (strcmp(comm, "node") == 0) { ... }

// ✅ 올바름 - 유저스페이스에서 필터링 (커널 5.10+에서는 bpf_strncmp 사용 가능)
// 우리 프로젝트에서는 Python 쪽에서 comm을 필터링한다
```

### 실수 2: 무한 루프

```c
// ❌ Verifier가 거부함
while (1) {
    do_something();
}

// ✅ 반복 횟수가 정해져야 함
for (int i = 0; i < 100; i++) {
    do_something();
}
```

### 실수 3: 큰 데이터

```c
// ❌ BPF 스택은 512바이트 제한
char buffer[1024];  // 스택 오버플로우!

// ✅ BPF_PERCPU_ARRAY 사용하거나 작은 크기로
char buffer[256];
```

---

## 3.8 핵심 정리

```
┌─────────────────────────────────────────────────┐
│  BCC 핵심 포인트                                  │
│                                                  │
│  1. C (커널) + Python (유저) 2파트 구조            │
│  2. BPF(text=code) 한 줄로 컴파일+로드+부착        │
│  3. BPF Map으로 커널↔유저 데이터 교환              │
│  4. Perf Buffer로 실시간 이벤트 스트리밍            │
│  5. TRACEPOINT_PROBE로 커널 이벤트에 훅            │
└─────────────────────────────────────────────────┘
```

> **다음 Chapter에서는** 실제 우리 프로젝트의 `tracer.py` 코드를 한 줄씩 분석한다.
