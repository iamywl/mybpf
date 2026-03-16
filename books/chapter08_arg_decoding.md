# Chapter 8: 시스템콜 인자 디코딩 — 구현 원리와 난관

## 8.1 한 줄 요약

> raw 숫자를 사람이 읽을 수 있는 플래그/경로/상수명으로 변환하는 것은
> **커널-유저 경계**, **비트 연산**, **타입 시스템**에 대한 이해가 필요한 작업이다.

---

## 8.2 왜 디코딩이 필요한가?

eBPF로 추적한 raw 데이터를 보자:

```csv
openat,18446744073709551516,824636547712,524288,20
```

이것만 보고 무슨 일이 일어났는지 알 수 있는가? **불가능하다.**

디코딩 후:
```csv
openat,AT_FDCWD,"/etc/hostname",O_RDONLY|O_CLOEXEC,fd=20
```

→ "현재 디렉토리 기준으로 /etc/hostname을 읽기 전용 + 자동닫기 모드로 열었고, fd=20을 받음"

---

## 8.3 해결해야 할 3가지 핵심 문제

```
┌────────────────────────────────────────────────────┐
│  문제 1: 파일 경로가 메모리 주소로만 보인다           │
│  문제 2: 플래그 값이 의미 없는 숫자이다               │
│  문제 3: 같은 위치의 인자라도 syscall마다 의미가 다르다 │
└────────────────────────────────────────────────────┘
```

---

## 8.4 문제 1: 파일 경로 읽기 (커널↔유저 메모리 경계)

### 왜 어려운가?

시스템콜의 문자열 인자(파일 경로 등)는 **유저 공간 메모리의 주소**로 전달된다.

```
프로세스 A (PID=1234)가 openat("/etc/hostname") 호출:

  프로세스 A의 가상 메모리:
    0x7fff12345678:  [/] [e] [t] [c] [/] [h] [o] [s] [t] [n] [a] [m] [e] [\0]
                      ↑
                      이 주소(0x7fff12345678)가 시스템콜 인자로 전달됨

  BPF 프로그램은 커널 안에서 실행되므로:
    args->args[1] = 0x7fff12345678
    → 이 주소는 프로세스 A의 가상 메모리를 가리킨다
    → BPF에서는 이 주소의 문자열을 읽을 수 있다! (커널이니까)

  Python은 유저 공간의 별도 프로세스이므로:
    event.arg1 = 0x7fff12345678
    → 이 주소는 tracer 프로세스의 메모리가 아니다
    → 읽을 방법이 없다!
```

### 해결: BPF에서 읽어서 이벤트에 포함

```
해결 전:
  BPF(커널) → [주소만 전달] → Python(유저)
                                 ↓
                         "0x7fff12345678" (의미 없음)

해결 후:
  BPF(커널) → [주소에서 문자열 읽기] → [문자열을 이벤트에 포함] → Python(유저)
                                                                    ↓
                                                        "/etc/hostname" (의미 있음!)
```

### 구현 코드

**BPF C 코드 (커널에서 실행):**
```c
// bpf_probe_read_user_str: 유저 공간 메모리에서 문자열을 안전하게 읽는 헬퍼
bpf_probe_read_user_str(
    entry->filename,       // 목적지: 이벤트 구조체의 filename 필드
    MAX_FILENAME_LEN,      // 최대 256바이트
    (void *)str_ptr        // 출처: 유저 공간의 메모리 주소
);
```

**왜 `bpf_probe_read_user_str`인가?**

일반적인 메모리 복사(`memcpy`)를 사용할 수 없다:
```c
// ❌ 이렇게 하면 안 된다!
memcpy(entry->filename, (char *)str_ptr, 256);
// → BPF verifier가 거부함
// → 유저 메모리 접근 시 페이지 폴트 발생 가능
// → 커널 패닉 위험!

// ✅ BPF 헬퍼 사용
bpf_probe_read_user_str(entry->filename, 256, (void *)str_ptr);
// → 안전한 유저 메모리 접근 (페이지 폴트 방지)
// → 접근 불가 시 에러 반환 (크래시 없음)
// → NULL 종단 보장
```

### 추가 난관: syscall마다 문자열 위치가 다르다

```
open(pathname, flags)              → arg0이 문자열
openat(dirfd, pathname, flags)     → arg1이 문자열
execve(filename, argv, envp)       → arg0이 문자열
unlinkat(dirfd, pathname, flags)   → arg1이 문자열
mkdir(pathname, mode)              → arg0이 문자열
```

→ `switch(syscall_nr)`로 분기하여 올바른 인자에서 문자열을 읽도록 구현:

```c
static __always_inline void read_filename(struct entry_info_t *entry,
                                           u32 nr, u64 *sysargs) {
    u64 str_ptr = 0;
    switch (nr) {
        // arg0이 문자열인 syscall들
        case 2:   // open
        case 59:  // execve
        case 83:  // mkdir
        case 87:  // unlink
            str_ptr = sysargs[0];
            break;

        // arg1이 문자열인 syscall들
        case 257: // openat
        case 263: // unlinkat
        case 262: // newfstatat
            str_ptr = sysargs[1];
            break;
    }
    if (str_ptr != 0)
        bpf_probe_read_user_str(entry->filename, MAX_FILENAME_LEN, (void *)str_ptr);
}
```

---

## 8.5 문제 2: 비트마스크 플래그 디코딩

### 비트마스크란?

여러 옵션을 하나의 정수에 **비트 OR 연산**으로 조합하는 방식이다:

```
O_WRONLY  = 0000 0000 0001  (1)
O_CREAT   = 0000 0100 0000  (64)
O_TRUNC   = 0010 0000 0000  (512)

O_WRONLY | O_CREAT | O_TRUNC:
            0010 0100 0001  (577)
```

577이라는 숫자를 보고 원래 플래그를 복원하려면, 각 비트를 검사해야 한다:

```python
def decode_bitmask(value, flag_table):
    flags = []
    for bit, name in flag_table.items():
        if value & bit == bit:    # 해당 비트가 켜져 있으면
            flags.append(name)
            value &= ~bit         # 처리한 비트 끄기
    return "|".join(flags)
```

### O_RDONLY의 함정

`O_RDONLY = 0` 이다. 값이 0이면 비트 검사로 찾을 수 없다:

```python
# ❌ 이렇게 하면 O_RDONLY를 놓친다
0 & 0 == 0  → False!  # O_RDONLY를 감지 못함

# ✅ access mode(하위 2비트)를 먼저 분리해서 처리
access_mode = flags_val & 0o3  # 하위 2비트만 추출
# 0 = O_RDONLY, 1 = O_WRONLY, 2 = O_RDWR
```

### socket type의 혼합 구조

socket의 type 인자는 **기본 타입 + 플래그**가 혼합되어 있다:

```
SOCK_STREAM  = 1          (하위 비트: 타입)
SOCK_CLOEXEC = 0o2000000  (상위 비트: 플래그)

socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)
→ arg1 = 1 | 524288 = 524289

디코딩:
  524289 & 0xf = 1       → SOCK_STREAM (하위 4비트)
  524289 & ~0xf = 524288  → SOCK_CLOEXEC (나머지 비트)
  결과: "SOCK_STREAM|SOCK_CLOEXEC"
```

---

## 8.6 문제 3: unsigned/signed 변환 문제

### AT_FDCWD 문제

```c
// 커널 정의
#define AT_FDCWD  -100
```

그런데 BPF에서 `args->args[0]`는 `u64`(unsigned) 타입이다:

```
signed:    -100
binary:    1111...1111 1001 1100  (64비트 2의 보수)
unsigned:  18,446,744,073,709,551,516  (u64로 해석)
```

→ Python에서 이 unsigned 값을 다시 signed로 변환해야 한다:

```python
def to_signed64(val):
    if val >= (1 << 63):        # 최상위 비트가 1이면 음수
        return val - (1 << 64)  # 2^64을 빼서 signed로
    return val

# 18446744073709551516 → -100 → AT_FDCWD
```

### 추가 주의: 32비트 truncation

일부 경로로 전달될 때 상위 32비트가 잘리는 경우가 있다:
```
64비트: 0xFFFFFFFFFFFFFF9C (= -100)
32비트: 0xFFFFFF9C         (= 4294967196)

둘 다 AT_FDCWD를 의미하므로 양쪽 모두 처리해야 한다.
```

---

## 8.7 문제 4: BPF 스택 크기 제한

### 문제

BPF 프로그램은 스택을 **512바이트**만 사용할 수 있다.

```
기존 event 구조체: ~73바이트 → 여유 있음

filename[256] 추가 후: ~352바이트 → 512 내이지만 빡빡
entry_info_t도 ~320바이트 → 둘 다 스택에 잡으면 초과!
```

### 해결

```
entry_info_t → BPF_HASH(맵)에 저장 → 스택 사용 안 함
               entry_map.update(&key, &entry)  ← 맵 메모리에 저장됨

syscall_event_t → 스택에 잠깐만 존재 (perf_submit 직전)
                  struct syscall_event_t event = {};  ← ~352바이트
                  events.perf_submit(...)              ← 전송 후 사라짐
```

**핵심 원리:** BPF_HASH의 데이터는 스택이 아닌 **맵 메모리**(커널 힙)에 저장된다.
따라서 entry_info_t가 아무리 커도 스택 제한에 걸리지 않는다.

---

## 8.8 전체 디코딩 아키텍처

```
                    커널 공간                              유저 공간
┌──────────────────────────────────┐    ┌──────────────────────────────────┐
│                                  │    │                                  │
│  sys_enter:                      │    │  _handle_event():                │
│   ├─ 인자 6개 저장 (raw u64)     │    │   ├─ event 수신                  │
│   ├─ syscall 번호로 분기         │    │   ├─ filename 디코딩 (bytes→str)  │
│   ├─ 문자열 인자 읽기            │    │   ├─ decode_args() 호출           │
│   │  (bpf_probe_read_user_str)  │    │   │   ├─ syscall별 분기           │
│   └─ entry_map에 저장           │    │   │   ├─ 비트마스크 디코딩         │
│                                  │    │   │   ├─ unsigned→signed 변환     │
│  sys_exit:                       │    │   │   ├─ 상수명 조회              │
│   ├─ entry_map에서 조회         │    │   │   └─ 문자열 인용              │
│   ├─ event 구성                 │    │   ├─ decode_ret() 호출            │
│   ├─ filename 복사              │    │   │   ├─ 양수: fd/bytes/pid 등    │
│   └─ perf_submit (이벤트 전송)  │    │   │   └─ 음수: errno 이름         │
│                                  │    │   └─ CSV에 디코딩된 값 기록       │
│  BPF가 담당하는 것:              │    │                                  │
│   - 유저 메모리 문자열 읽기     │    │  Python이 담당하는 것:            │
│   - raw 인자 수집               │    │   - 플래그 비트마스크 해석       │
│   - 커널→유저 이벤트 전송       │    │   - 상수/열거값 이름 변환       │
│                                  │    │   - signed/unsigned 처리        │
└──────────────────────────────────┘    └──────────────────────────────────┘
```

**왜 이렇게 역할을 나누었는가?**

| 작업 | BPF에서? | Python에서? | 이유 |
|------|---------|------------|------|
| 문자열 읽기 | ✅ | ❌ | 대상 프로세스 메모리에 접근 가능한 곳은 커널뿐 |
| 플래그 디코딩 | ❌ | ✅ | BPF에서 문자열 조작은 불가 (제한된 C) |
| 비트마스크 해석 | ❌ | ✅ | 복잡한 로직은 Python이 적합 |
| unsigned→signed | ❌ | ✅ | BPF의 u64는 변경 불가, Python에서 해석 |

---

## 8.9 디코딩 대상 syscall 목록 (약 40종)

```
파일 관련:      openat, open, creat, read, write, close, lseek,
                pread64, pwrite64, stat, fstat, lstat, newfstatat,
                access, faccessat, chmod, fchmod, fchmodat,
                chown, fchown, fchownat, mkdir, mkdirat,
                rmdir, unlink, unlinkat, rename, renameat,
                readlink, readlinkat, symlink, getdents64, getcwd

네트워크 관련:  socket, connect, bind, listen, accept, accept4,
                sendto, recvfrom, sendmsg, recvmsg, socketpair,
                setsockopt, getsockopt

프로세스 관련:  clone, execve, exit, exit_group, kill, wait4,
                rt_sigaction, rt_sigprocmask

메모리 관련:    mmap, mprotect, munmap, brk

동기화 관련:    futex, flock

I/O 제어:       ioctl, fcntl, dup, dup2, pipe, pipe2,
                epoll_ctl, epoll_wait, epoll_create1, select, poll

기타:           nanosleep, umask
```

---

## 8.10 핵심 정리

```
┌─────────────────────────────────────────────────────────┐
│  인자 디코딩의 5가지 핵심 교훈                            │
│                                                          │
│  1. 문자열은 커널(BPF)에서 읽어야 한다                    │
│     → bpf_probe_read_user_str() 사용                     │
│                                                          │
│  2. 비트마스크는 각 비트를 순회하며 해석한다               │
│     → 단, O_RDONLY=0 같은 예외에 주의                     │
│                                                          │
│  3. unsigned↔signed 변환이 필수이다                       │
│     → AT_FDCWD(-100) = u64(18446744073709551516)         │
│                                                          │
│  4. 같은 arg0이라도 syscall마다 의미가 다르다              │
│     → syscall 이름으로 분기하여 개별 디코딩                │
│                                                          │
│  5. BPF와 Python의 역할을 올바르게 분배해야 한다           │
│     → 메모리 접근은 BPF, 해석 로직은 Python               │
└─────────────────────────────────────────────────────────┘
```
