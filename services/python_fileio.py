"""
Python File I/O 집중 서비스 - eBPF 추적 대상
다양한 파일/디렉토리 시스템콜을 발생시킴
Usage: python3 services/python_fileio.py
"""
import os
import sys
import time
import tempfile
import shutil
import mmap
import struct
import json

WORK_DIR = "/tmp/ebpf_fileio_test"


def scenario_basic_file_io():
    """기본 파일 읽기/쓰기 (open, read, write, close)"""
    print("[FileIO] Scenario 1: Basic file I/O")

    filepath = os.path.join(WORK_DIR, "basic_test.txt")

    # 쓰기
    with open(filepath, "w") as f:
        for i in range(1000):
            f.write(f"Line {i}: This is test data for eBPF tracing\n")

    # 읽기
    with open(filepath, "r") as f:
        data = f.read()

    # 추가 쓰기
    with open(filepath, "a") as f:
        f.write("Appended data\n")

    print(f"  Written/Read {len(data)} bytes")


def scenario_directory_ops():
    """디렉토리 조작 (mkdir, rmdir, getdents, chdir)"""
    print("[FileIO] Scenario 2: Directory operations")

    base = os.path.join(WORK_DIR, "dir_test")
    os.makedirs(base, exist_ok=True)

    # 많은 서브디렉토리 생성
    for i in range(20):
        d = os.path.join(base, f"subdir_{i:03d}")
        os.makedirs(d, exist_ok=True)
        # 각 디렉토리에 파일 생성
        with open(os.path.join(d, "data.txt"), "w") as f:
            f.write(f"Data in subdir {i}\n")

    # 디렉토리 탐색
    count = 0
    for root, dirs, files in os.walk(base):
        count += len(files)

    # 정리
    shutil.rmtree(base)
    print(f"  Created/Scanned/Deleted {count} files in 20 subdirs")


def scenario_mmap_ops():
    """메모리 매핑 파일 (mmap, munmap, msync)"""
    print("[FileIO] Scenario 3: Memory-mapped file I/O")

    filepath = os.path.join(WORK_DIR, "mmap_test.bin")

    # 큰 파일 생성
    size = 1024 * 1024  # 1MB
    with open(filepath, "wb") as f:
        f.write(b'\x00' * size)

    # mmap으로 읽기/쓰기
    with open(filepath, "r+b") as f:
        mm = mmap.mmap(f.fileno(), size)
        # 데이터 쓰기
        for i in range(0, size, 4):
            struct.pack_into('I', mm, i, i)
        mm.flush()
        # 데이터 읽기
        mm.seek(0)
        _ = mm.read(1024)
        mm.close()

    os.unlink(filepath)
    print(f"  mmap'd and processed {size} bytes")


def scenario_symlink_and_stat():
    """심볼릭 링크와 stat (symlink, lstat, readlink, stat)"""
    print("[FileIO] Scenario 4: Symlinks and stat")

    target = os.path.join(WORK_DIR, "stat_target.txt")
    link = os.path.join(WORK_DIR, "stat_link.txt")

    with open(target, "w") as f:
        f.write("Target file content\n")

    if os.path.exists(link):
        os.unlink(link)
    os.symlink(target, link)

    # stat 호출
    st = os.stat(target)
    lst = os.lstat(link)
    rl = os.readlink(link)

    os.unlink(link)
    os.unlink(target)
    print(f"  target size={st.st_size}, link points to: {rl}")


def scenario_permission_ops():
    """파일 권한 (chmod, chown, umask)"""
    print("[FileIO] Scenario 5: Permission operations")

    filepath = os.path.join(WORK_DIR, "perm_test.txt")
    with open(filepath, "w") as f:
        f.write("Permission test\n")

    os.chmod(filepath, 0o644)
    os.chmod(filepath, 0o755)
    os.chmod(filepath, 0o600)

    # access 확인
    os.access(filepath, os.R_OK)
    os.access(filepath, os.W_OK)
    os.access(filepath, os.X_OK)

    os.unlink(filepath)
    print("  Changed permissions 3 times, checked access 3 times")


def scenario_temp_files():
    """임시 파일 대량 생성/삭제 (openat, unlinkat, close)"""
    print("[FileIO] Scenario 6: Temp file storm")

    files = []
    for i in range(100):
        fd, path = tempfile.mkstemp(dir=WORK_DIR, prefix=f"storm_{i:03d}_")
        os.write(fd, f"Temp file {i}\n".encode())
        os.close(fd)
        files.append(path)

    for path in files:
        os.unlink(path)

    print(f"  Created and deleted {len(files)} temp files")


def scenario_pipe_ops():
    """파이프 (pipe, read, write, close)"""
    print("[FileIO] Scenario 7: Pipe operations")

    r, w = os.pipe()
    pid = os.fork()

    if pid == 0:
        # 자식: 쓰기
        os.close(r)
        for i in range(100):
            os.write(w, f"msg_{i}\n".encode())
        os.close(w)
        os._exit(0)
    else:
        # 부모: 읽기
        os.close(w)
        data = b""
        while True:
            chunk = os.read(r, 4096)
            if not chunk:
                break
            data += chunk
        os.close(r)
        os.waitpid(pid, 0)
        print(f"  Received {len(data)} bytes via pipe from child")


def scenario_json_processing():
    """JSON 직렬화/역직렬화 → 다양한 read/write/brk"""
    print("[FileIO] Scenario 8: JSON processing")

    data = {
        "users": [
            {"id": i, "name": f"user_{i}", "scores": list(range(100))}
            for i in range(200)
        ]
    }

    filepath = os.path.join(WORK_DIR, "large_data.json")
    with open(filepath, "w") as f:
        json.dump(data, f, indent=2)

    with open(filepath, "r") as f:
        loaded = json.load(f)

    os.unlink(filepath)
    print(f"  Serialized/deserialized {len(loaded['users'])} users")


def main():
    print(f"[FileIO] Starting PID={os.getpid()}")
    os.makedirs(WORK_DIR, exist_ok=True)

    scenarios = [
        scenario_basic_file_io,
        scenario_directory_ops,
        scenario_mmap_ops,
        scenario_symlink_and_stat,
        scenario_permission_ops,
        scenario_temp_files,
        scenario_pipe_ops,
        scenario_json_processing,
    ]

    for i, scenario in enumerate(scenarios, 1):
        print(f"\n--- Scenario {i}/{len(scenarios)} ---")
        scenario()
        time.sleep(0.5)  # 시나리오 간 구분

    # 정리
    shutil.rmtree(WORK_DIR, ignore_errors=True)
    print(f"\n[FileIO] All {len(scenarios)} scenarios completed")


if __name__ == "__main__":
    main()
