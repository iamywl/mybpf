"""
FastAPI 서버 - eBPF 추적 대상
Port: 8082
Usage: uvicorn services.fastapi_server:app --host 0.0.0.0 --port 8082
  또는: python3 services/fastapi_server.py
"""
import os
import sys
import time
import socket
import tempfile
import subprocess
import hashlib

# uvicorn이 없으면 간단한 HTTP 서버로 대체
try:
    from fastapi import FastAPI
    from fastapi.responses import PlainTextResponse, JSONResponse
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False

if HAS_FASTAPI:
    app = FastAPI(title="eBPF Trace Target - FastAPI")

    @app.get("/")
    def root():
        """단순 응답 → read/write syscall"""
        return {"status": "ok", "pid": os.getpid(), "server": "fastapi"}

    @app.get("/file-ops")
    def file_ops():
        """파일 I/O → openat, read, write, close, unlink"""
        tmpfile = tempfile.NamedTemporaryFile(delete=False, prefix="ebpf_fastapi_")
        tmpfile.write(b"FastAPI eBPF test data\n" * 500)
        tmpfile.close()

        with open(tmpfile.name, "r") as f:
            data = f.read()

        os.unlink(tmpfile.name)
        return {"file": tmpfile.name, "size": len(data), "deleted": True}

    @app.get("/network-info")
    def network_info():
        """네트워크 syscall → socket, connect, getaddrinfo"""
        hostname = socket.gethostname()
        try:
            addr = socket.getaddrinfo("localhost", 80)
            return {"hostname": hostname, "addr_count": len(addr)}
        except Exception as e:
            return {"hostname": hostname, "error": str(e)}

    @app.get("/hash-compute")
    def hash_compute():
        """CPU 바운드 → 많은 brk, futex"""
        data = os.urandom(1024 * 1024)  # 1MB random
        h = hashlib.sha256(data).hexdigest()
        return {"hash": h, "input_size": len(data)}

    @app.get("/subprocess")
    def run_subprocess():
        """프로세스 생성 → clone, execve, wait4, pipe"""
        result = subprocess.run(["ls", "-la", "/tmp"], capture_output=True, text=True)
        return {
            "stdout_lines": len(result.stdout.splitlines()),
            "returncode": result.returncode
        }

    @app.get("/dir-listing")
    def dir_listing():
        """디렉토리 탐색 → getdents64, openat, fstat"""
        entries = []
        for entry in os.scandir("/etc"):
            entries.append({
                "name": entry.name,
                "is_dir": entry.is_dir(),
                "is_file": entry.is_file()
            })
        return {"count": len(entries), "entries": entries[:20]}

    @app.get("/sleep-test")
    def sleep_test():
        """타이머 → nanosleep, clock_gettime"""
        start = time.time()
        time.sleep(0.1)
        elapsed = time.time() - start
        return {"slept_ms": round(elapsed * 1000, 2)}


if __name__ == "__main__":
    if HAS_FASTAPI:
        import uvicorn
        print(f"[FastAPI] Starting server PID={os.getpid()} on :8082")
        uvicorn.run(app, host="0.0.0.0", port=8082, log_level="warning")
    else:
        print("[!] FastAPI not available, install with: pip3 install fastapi uvicorn")
        sys.exit(1)
