# BUG-001: sudo 권한 없이 eBPF tracer 실행 불가

## 상태: 해결됨 (workaround)

## 발생일: 2026-03-16

## 문제 설명
eBPF 프로그램은 `CAP_SYS_ADMIN` 또는 `CAP_BPF` 커널 capability가 필요하며,
일반 사용자 계정(c1_master1)에서는 sudo 비밀번호 입력 없이 실행할 수 없음.

## 환경
- 커널: 6.8.0-101-generic
- `kernel.unprivileged_bpf_disabled = 2` (제한적 비특권 BPF 비활성)
- 사용자: c1_master1 (sudo 그룹 소속, 패스워드 필요)

## 에러 메시지
```
sudo: a terminal is required to read the password
```

## 원인 분석
1. BCC의 `BPF()` 클래스는 내부적으로 `bpf()` 시스템콜을 사용
2. `bpf()` 시스템콜은 `CAP_SYS_ADMIN` 필요 (커널 5.8+ 에서는 `CAP_BPF`)
3. `unprivileged_bpf_disabled=2`로 비특권 사용자 BPF 완전 차단

## 해결 방법
터미널에서 직접 sudo로 실행:
```bash
sudo bash run_all.sh          # 전체 실행
sudo bash run_single.sh redis  # 개별 시나리오
```

## 대안 (향후 적용 가능)
1. NOPASSWD sudoers 설정:
   ```
   c1_master1 ALL=(ALL) NOPASSWD: /usr/bin/python3 /home/c1_master1/myBPF/tracer.py
   ```
2. capability 부여:
   ```bash
   sudo setcap cap_sys_admin,cap_bpf+ep /usr/bin/python3.12
   ```
   (보안상 비권장)
