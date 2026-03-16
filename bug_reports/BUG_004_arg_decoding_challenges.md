# BUG-004: 시스템콜 인자 디코딩 구현 과정의 난관들

## 상태: 해결됨

## 발생일: 2026-03-16

## 문제 개요

최초 tracer.py는 시스템콜 인자를 raw 숫자 그대로 CSV에 기록했다.
사람이 읽을 수 없는 데이터였기 때문에, 인자를 플래그명/경로/상수명으로
디코딩하는 기능을 추가해야 했다.

---

## 난관 1: 파일 경로가 메모리 주소로만 보이는 문제

### 증상
```csv
openat,18446744073709551516,824636547712,524288
```
- arg1이 `824636547712`인데, 이것은 유저 공간의 메모리 주소이다.
- 실제 파일 경로 문자열은 해당 주소에 저장되어 있다.
- Python(유저스페이스)에서는 **다른 프로세스**의 메모리 주소를 읽을 수 없다.

### 원인 분석
```
프로세스 A가 openat("/etc/hostname") 호출 시:

  프로세스 A의 메모리:
    0x7fff12345678:  "/etc/hostname\0"
                      ↑
                      이 주소가 arg1로 전달됨

  BPF 프로그램 (커널):
    args->args[1] = 0x7fff12345678   ← 주소만 알 수 있음
    → 이 시점에서 문자열을 읽어야 함!

  Python (유저스페이스):
    event.arg1 = 0x7fff12345678      ← 이미 다른 프로세스의 주소
    → 읽을 방법이 없다!
```

### 해결 방법
BPF C 코드 내에서 `bpf_probe_read_user_str()` 헬퍼를 사용하여
커널 레벨에서 유저 메모리의 문자열을 직접 읽어 이벤트 구조체에 복사한다.

```c
// BPF 프로그램 안에서 (커널 공간):
bpf_probe_read_user_str(entry->filename, MAX_FILENAME_LEN, (void *)str_ptr);
// → 유저 공간의 str_ptr 주소에서 문자열을 읽어 entry->filename에 저장
```

### 추가 난관: 어떤 syscall의 몇 번째 인자가 문자열인지 판별
- `openat(dirfd, pathname, flags)` → arg1이 문자열
- `open(pathname, flags)` → arg0이 문자열
- `execve(filename, argv, envp)` → arg0이 문자열
- `mkdir(pathname, mode)` → arg0이 문자열
- `unlinkat(dirfd, pathname, flags)` → arg1이 문자열

**모든 syscall이 같은 위치에 문자열 인자를 가지는 게 아니다!**

→ `switch(syscall_nr)`로 syscall 번호에 따라 문자열 위치를 분기하는 `read_filename()` 함수를 구현하여 해결.

---

## 난관 2: AT_FDCWD가 unsigned 64비트로 전달되는 문제

### 증상
```csv
openat,18446744073709551516,...
```
- `AT_FDCWD`는 커널에서 `-100`으로 정의되어 있다.
- 그런데 BPF 이벤트에서는 `u64`(unsigned 64비트)로 전달된다.
- `-100`이 unsigned 64비트로 표현되면: `18446744073709551516` (= 2^64 - 100)

### 원인 분석
```
커널 정의:
  #define AT_FDCWD  -100

BPF에서 args->args[0]는 u64 타입:
  (s64)-100  →  (u64)18446744073709551516

  비트 표현: 0xFFFFFFFFFFFFFF9C
             └── 이것이 -100의 2의 보수
```

### 해결 방법
```python
def to_signed64(val):
    """unsigned 64bit → signed 64bit 변환"""
    if val >= (1 << 63):
        return val - (1 << 64)
    return val

def decode_dirfd(val):
    signed = to_signed64(val)
    if signed == -100:
        return "AT_FDCWD"
    # 32비트 truncated 케이스도 처리
    if val == 0xFFFFFF9C or val == 4294967196:
        return "AT_FDCWD"
```

### 추가 발견: 32비트/64비트 혼재
일부 시스템/아키텍처에서 AT_FDCWD가 32비트로 truncate되어
`4294967196` (= 2^32 - 100 = 0xFFFFFF9C)으로 전달되는 경우도 있다.
두 경우 모두 처리하도록 구현하였다.

---

## 난관 3: open flags가 비트마스크인 문제

### 증상
```csv
openat,...,524288
openat,...,577
```
- `524288`이나 `577`이 무슨 뜻인지 알 수 없다.

### 원인 분석
open flags는 **비트마스크 OR 연산**으로 조합된다:
```
O_RDONLY    = 0o0       = 0
O_WRONLY    = 0o1       = 1
O_RDWR      = 0o2       = 2
O_CREAT     = 0o100     = 64
O_TRUNC     = 0o1000    = 512
O_CLOEXEC   = 0o2000000 = 524288

524288 = O_CLOEXEC (단일 플래그)
577 = 1 + 64 + 512 = O_WRONLY | O_CREAT | O_TRUNC
```

### 해결의 어려운 점
O_RDONLY = 0 이기 때문에 단순 비트마스크 체크로는 감지할 수 없다.
```python
# 이렇게 하면 O_RDONLY를 놓친다:
for bit, name in flags.items():
    if value & bit:  # O_RDONLY(0)는 0 & 0 = 0 → False!
        ...
```

### 해결 방법
access mode(하위 2비트)를 먼저 분리하고, 나머지 비트를 순회:
```python
def decode_open_flags(flags_val):
    access_mode = flags_val & 0o3            # 하위 2비트 분리
    access_names = {0: "O_RDONLY", 1: "O_WRONLY", 2: "O_RDWR"}
    result = [access_names[access_mode]]     # access mode 먼저 추가

    remaining = flags_val & ~0o3             # 나머지 비트
    for bit, name in O_FLAGS.items():
        if bit <= 2: continue
        if remaining & bit:
            result.append(name)
    return "|".join(result)
```

---

## 난관 4: BPF 스택 크기 제한 (512 바이트)

### 증상
filename 필드(256바이트)를 event 구조체에 추가하자 구조체 크기가 커져서
BPF verifier가 스택 초과 에러를 낼 가능성이 있었다.

### 원인 분석
```
BPF 프로그램의 스택 제한: 512 바이트

기존 구조체:
  timestamp(8) + pid(4) + tid(4) + uid(4) + syscall_nr(4) +
  arg0~2(24) + ret(8) + comm(16) + is_exit(1) = 73 바이트 → OK

새 구조체:
  timestamp(8) + pid(4) + tid(4) + uid(4) + syscall_nr(4) +
  args[6](48) + ret(8) + comm(16) + filename(256) = 352 바이트 → 위험

entry_info_t도 비슷한 크기 → 스택에 두 개 잡으면 초과!
```

### 해결 방법
1. `entry_info_t`는 BPF_HASH에 저장되므로 스택이 아닌 맵 메모리를 사용
2. `syscall_event_t`는 `perf_submit` 직전에만 잠깐 스택에 존재
3. `is_exit` 필드를 제거하여 크기 절약 (exit만 전송하므로 불필요)
4. 필요 시 `BPF_PERCPU_ARRAY`를 사용하여 스택 우회 가능

현재 구현에서는 entry_info_t를 BPF_HASH에 저장하기 때문에
스택에는 event 구조체(~352바이트)만 존재하여 512바이트 내에 수용된다.

---

## 난관 5: syscall마다 인자 의미가 다른 문제

### 문제
동일한 arg0이라도 syscall에 따라 완전히 다른 의미를 가진다:
```
read(fd=3, ...)          → arg0 = 파일 디스크립터
socket(AF_INET, ...)     → arg0 = 소켓 도메인
openat(AT_FDCWD, ...)    → arg0 = 디렉토리 fd
clone(CLONE_FLAGS, ...)  → arg0 = 비트마스크 플래그
kill(pid=1234, ...)      → arg0 = 프로세스 ID
mmap(addr=NULL, ...)     → arg0 = 메모리 주소
```

### 해결 방법
`decode_args()` 함수에서 syscall 이름별로 분기하여 각 인자를 개별 디코딩.
약 40종의 주요 syscall에 대해 전용 디코딩 로직을 구현하였다.

```python
def decode_args(sc_name, syscall_nr, arg0, arg1, arg2, filename):
    if sc_name == "openat":
        a0 = decode_dirfd(arg0)           # AT_FDCWD
        a1 = f'"{filename}"'              # 파일 경로
        a2 = decode_open_flags(arg2)      # O_RDONLY|O_CLOEXEC
    elif sc_name == "socket":
        a0 = AF_NAMES[arg0]              # AF_INET
        a1 = SOCK_TYPES[arg1 & 0xf]      # SOCK_STREAM
        ...
    elif sc_name == "clone":
        a0 = decode_bitmask(arg0, CLONE_FLAGS)  # CLONE_VM|...
        ...
```

---

## 난관 6: 비트마스크 vs 단일 값 구분

### 문제
인자가 비트마스크(OR 조합)인 경우와 단일 열거값인 경우를 구분해야 한다:
```
비트마스크:  O_WRONLY | O_CREAT | O_TRUNC  (OR 조합)
단일 값:    AF_INET = 2                    (하나만 선택)
혼합:       SOCK_STREAM | SOCK_CLOEXEC     (기본값 + 플래그)
```

### 해결 방법
- **비트마스크**: `decode_bitmask()` 함수로 각 비트를 검사
- **단일 값**: 딕셔너리 직접 조회 (`AF_NAMES.get(val)`)
- **혼합** (socket type): 하위 비트와 상위 비트를 분리
```python
# socket type: 하위 4비트 = 타입, 상위 = 플래그
sock_base = arg1 & 0xf      # SOCK_STREAM (1)
sock_flags = arg1 & ~0xf    # SOCK_CLOEXEC (0o2000000)
```

---

## 난관 7: 반환값의 이중 의미

### 문제
같은 양수 반환값이라도 syscall에 따라 의미가 다르다:
```
openat() → 5     : fd=5 (파일 디스크립터)
read()   → 512   : 512 bytes (읽은 바이트 수)
clone()  → 1234  : child_pid=1234 (자식 PID)
mmap()   → 0x7f... : 매핑된 메모리 주소
```

음수 반환값은 항상 에러이지만, 에러코드도 디코딩이 필요:
```
-2  → ENOENT (파일 없음)
-11 → EAGAIN (일시적 사용 불가, 비동기 I/O에서는 정상)
-13 → EACCES (접근 거부)
```

### 해결 방법
`decode_ret()` 함수에서 syscall 이름 기반으로 양수 해석을 분기하고,
음수는 공통 errno 테이블에서 조회:
```python
def decode_ret(ret_val, sc_name):
    if ret_val >= 0:
        if sc_name in ("openat", "open", "socket"):
            return f"fd={ret_val}"
        elif sc_name in ("read", "write"):
            return f"{ret_val}bytes"
        ...
    else:
        return f"{ret_val}({ERRNO_NAMES.get(ret_val, '')})"
```

---

## 결과 비교

### 이전 (raw 값, 해석 불가)
```csv
openat,18446744073709551516,824636547712,524288,20
```

### 이후 (디코딩됨, 즉시 이해 가능)
```csv
openat,AT_FDCWD,"/etc/hostname",O_RDONLY|O_CLOEXEC,fd=20
```
