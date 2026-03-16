/**
 * Node.js HTTP 서버 - eBPF 추적 대상
 * Port: 8081
 */
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = 8081;
const TEMP_DIR = '/tmp/node_ebpf_test';

// 임시 디렉토리 생성
if (!fs.existsSync(TEMP_DIR)) {
    fs.mkdirSync(TEMP_DIR, { recursive: true });
}

const server = http.createServer((req, res) => {
    const url = req.url;

    if (url === '/' || url === '/health') {
        // 단순 응답 → read/write syscall
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: 'ok', pid: process.pid, timestamp: Date.now() }));

    } else if (url === '/file-write') {
        // 파일 쓰기 → open, write, close syscall
        const filename = path.join(TEMP_DIR, `write_${Date.now()}.txt`);
        fs.writeFileSync(filename, 'Hello from Node.js eBPF test!\n'.repeat(100));
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`Written to ${filename}\n`);

    } else if (url === '/file-read') {
        // 파일 읽기 → openat, read, close syscall
        try {
            const data = fs.readFileSync('/etc/hostname', 'utf8');
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            res.end(data);
        } catch (e) {
            res.writeHead(500);
            res.end(e.message);
        }

    } else if (url === '/cpu-intensive') {
        // CPU 집중 작업 → sched_yield, futex 등
        let sum = 0;
        for (let i = 0; i < 1000000; i++) {
            sum += Math.sqrt(i) * Math.sin(i);
        }
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`CPU result: ${sum}\n`);

    } else if (url === '/spawn-process') {
        // 자식 프로세스 생성 → clone, execve, wait4
        const { execSync } = require('child_process');
        const result = execSync('uname -a').toString();
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(result);

    } else if (url === '/memory') {
        // 메모리 할당 → mmap, munmap, brk
        const buffers = [];
        for (let i = 0; i < 50; i++) {
            buffers.push(Buffer.alloc(1024 * 1024)); // 1MB
        }
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`Allocated ${buffers.length} MB\n`);

    } else {
        res.writeHead(404);
        res.end('Not Found\n');
    }
});

server.listen(PORT, () => {
    console.log(`[Node.js] HTTP server PID=${process.pid} listening on :${PORT}`);
});
