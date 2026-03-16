#!/usr/bin/env python3
"""
eBPF Syscall Tracer - BCC 기반
모든 시스템콜을 프로세스별로 추적하여 CSV로 저장
인자값을 플래그/경로/상수명으로 디코딩하여 기록

Usage: sudo python3 tracer.py [--pid PID] [--comm NAME] [--duration SEC] [--output FILE]
"""

import argparse
import csv
import ctypes
import os
import signal
import socket
import stat
import sys
import time
from bcc import BPF
from datetime import datetime

# ============================================================
# x86_64 syscall number → name mapping
# ============================================================
SYSCALL_TABLE = {}

def load_syscall_table():
    """커널 헤더에서 syscall 번호-이름 매핑 로드"""
    global SYSCALL_TABLE
    header = "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"
    try:
        with open(header, "r") as f:
            for line in f:
                line = line.strip()
                if line.startswith("#define __NR_"):
                    parts = line.split()
                    if len(parts) >= 3:
                        name = parts[1].replace("__NR_", "")
                        try:
                            num = int(parts[2])
                            SYSCALL_TABLE[num] = name
                        except ValueError:
                            pass
    except FileNotFoundError:
        SYSCALL_TABLE.update({
            0: "read", 1: "write", 2: "open", 3: "close",
            4: "stat", 5: "fstat", 6: "lstat", 7: "poll",
            8: "lseek", 9: "mmap", 10: "mprotect", 11: "munmap",
            12: "brk", 13: "rt_sigaction", 14: "rt_sigprocmask",
            16: "ioctl", 17: "pread64", 18: "pwrite64",
            19: "readv", 20: "writev", 21: "access", 22: "pipe",
            23: "select", 24: "sched_yield", 25: "mremap",
            32: "dup", 33: "dup2", 35: "nanosleep",
            39: "getpid", 41: "socket", 42: "connect",
            43: "accept", 44: "sendto", 45: "recvfrom",
            46: "sendmsg", 47: "recvmsg", 49: "bind",
            50: "listen", 51: "getsockname", 53: "socketpair",
            56: "clone", 57: "fork", 58: "vfork", 59: "execve",
            60: "exit", 61: "wait4", 62: "kill",
            72: "fcntl", 73: "flock", 74: "fsync",
            78: "getdents", 79: "getcwd", 80: "chdir",
            82: "rename", 83: "mkdir", 84: "rmdir",
            85: "creat", 86: "link", 87: "unlink",
            89: "readlink", 90: "chmod", 91: "fchmod",
            92: "chown", 95: "umask",
            202: "futex", 217: "getdents64",
            231: "exit_group", 257: "openat", 262: "newfstatat",
            288: "accept4", 290: "sendmmsg", 291: "recvmmsg",
            292: "epoll_pwait", 293: "epoll_create1",
        })

def syscall_name(nr):
    return SYSCALL_TABLE.get(nr, f"syscall_{nr}")


# ============================================================
# 플래그/상수 디코딩 테이블
# ============================================================

# open(2) flags
O_FLAGS = {
    0o0:        "O_RDONLY",
    0o1:        "O_WRONLY",
    0o2:        "O_RDWR",
    0o100:      "O_CREAT",
    0o200:      "O_EXCL",
    0o400:      "O_NOCTTY",
    0o1000:     "O_TRUNC",
    0o2000:     "O_APPEND",
    0o4000:     "O_NONBLOCK",
    0o10000:    "O_DSYNC",
    0o20000:    "O_ASYNC",
    0o40000:    "O_DIRECT",
    0o100000:   "O_LARGEFILE",
    0o200000:   "O_DIRECTORY",
    0o400000:   "O_NOFOLLOW",
    0o1000000:  "O_NOATIME",
    0o2000000:  "O_CLOEXEC",
    0o4000000:  "O_PATH",
    0o10000000: "O_TMPFILE",
}

# mmap prot flags
PROT_FLAGS = {
    0x0: "PROT_NONE",
    0x1: "PROT_READ",
    0x2: "PROT_WRITE",
    0x4: "PROT_EXEC",
}

# mmap map flags
MAP_FLAGS = {
    0x01:    "MAP_SHARED",
    0x02:    "MAP_PRIVATE",
    0x10:    "MAP_FIXED",
    0x20:    "MAP_ANONYMOUS",
    0x40:    "MAP_32BIT",
    0x100:   "MAP_GROWSDOWN",
    0x800:   "MAP_DENYWRITE",
    0x1000:  "MAP_EXECUTABLE",
    0x2000:  "MAP_LOCKED",
    0x4000:  "MAP_NORESERVE",
    0x8000:  "MAP_POPULATE",
    0x10000: "MAP_NONBLOCK",
    0x20000: "MAP_STACK",
    0x40000: "MAP_HUGETLB",
}

# clone flags
CLONE_FLAGS = {
    0x00000100: "CLONE_VM",
    0x00000200: "CLONE_FS",
    0x00000400: "CLONE_FILES",
    0x00000800: "CLONE_SIGHAND",
    0x00002000: "CLONE_PTRACE",
    0x00004000: "CLONE_VFORK",
    0x00008000: "CLONE_PARENT",
    0x00010000: "CLONE_THREAD",
    0x00020000: "CLONE_NEWNS",
    0x00040000: "CLONE_SYSVSEM",
    0x00080000: "CLONE_SETTLS",
    0x00100000: "CLONE_PARENT_SETTID",
    0x00200000: "CLONE_CHILD_CLEARTID",
    0x00400000: "CLONE_DETACHED",
    0x01000000: "CLONE_UNTRACED",
    0x02000000: "CLONE_CHILD_SETTID",
    0x04000000: "CLONE_NEWCGROUP",
    0x08000000: "CLONE_NEWUTS",
    0x10000000: "CLONE_NEWIPC",
    0x20000000: "CLONE_NEWUSER",
    0x40000000: "CLONE_NEWPID",
    0x80000000: "CLONE_NEWNET",
}

# socket domain/family
AF_NAMES = {
    0:  "AF_UNSPEC",
    1:  "AF_UNIX",
    2:  "AF_INET",
    10: "AF_INET6",
    16: "AF_NETLINK",
    17: "AF_PACKET",
}

# socket type
SOCK_TYPES = {
    1: "SOCK_STREAM",
    2: "SOCK_DGRAM",
    3: "SOCK_RAW",
    5: "SOCK_SEQPACKET",
}

SOCK_FLAGS = {
    0o4000:   "SOCK_NONBLOCK",
    0o2000000: "SOCK_CLOEXEC",
}

# signal numbers
SIGNAL_NAMES = {
    1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL",
    5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE",
    9: "SIGKILL", 10: "SIGUSR1", 11: "SIGSEGV", 12: "SIGUSR2",
    13: "SIGPIPE", 14: "SIGALRM", 15: "SIGTERM", 17: "SIGCHLD",
    18: "SIGCONT", 19: "SIGSTOP", 20: "SIGTSTP", 21: "SIGTTIN",
    22: "SIGTTOU", 23: "SIGURG", 24: "SIGXCPU", 25: "SIGXFSZ",
    26: "SIGVTALRM", 27: "SIGPROF", 28: "SIGWINCH",
    29: "SIGIO", 31: "SIGSYS",
}

# mprotect flags (same as PROT)
# fcntl commands
FCNTL_CMDS = {
    0: "F_DUPFD", 1: "F_GETFD", 2: "F_SETFD", 3: "F_GETFL",
    4: "F_SETFL", 5: "F_GETLK", 6: "F_SETLK", 7: "F_SETLKW",
    8: "F_SETOWN", 9: "F_GETOWN",
    1024: "F_SETLEASE", 1025: "F_GETLEASE",
    1026: "F_NOTIFY",
    1030: "F_DUPFD_CLOEXEC",
}

# lseek whence
SEEK_NAMES = {
    0: "SEEK_SET",
    1: "SEEK_CUR",
    2: "SEEK_END",
    3: "SEEK_DATA",
    4: "SEEK_HOLE",
}

# futex operations
FUTEX_OPS = {
    0:   "FUTEX_WAIT",
    1:   "FUTEX_WAKE",
    2:   "FUTEX_FD",
    3:   "FUTEX_REQUEUE",
    4:   "FUTEX_CMP_REQUEUE",
    5:   "FUTEX_WAKE_OP",
    6:   "FUTEX_LOCK_PI",
    7:   "FUTEX_UNLOCK_PI",
    8:   "FUTEX_TRYLOCK_PI",
    9:   "FUTEX_WAIT_BITSET",
    10:  "FUTEX_WAKE_BITSET",
    128: "FUTEX_PRIVATE_FLAG",
}

# access mode
ACCESS_MODES = {
    0: "F_OK",
    1: "X_OK",
    2: "W_OK",
    4: "R_OK",
}

# epoll_ctl operations
EPOLL_OPS = {
    1: "EPOLL_CTL_ADD",
    2: "EPOLL_CTL_DEL",
    3: "EPOLL_CTL_MOD",
}

# epoll events
EPOLL_EVENTS = {
    0x001: "EPOLLIN",
    0x002: "EPOLLPRI",
    0x004: "EPOLLOUT",
    0x008: "EPOLLERR",
    0x010: "EPOLLHUP",
    0x020: "EPOLLRDNORM",
    0x040: "EPOLLRDBAND",
    0x080: "EPOLLWRNORM",
    0x200: "EPOLLMSG",
    0x2000000000: "EPOLLET",
    0x4000000000: "EPOLLONESHOT",
}

# errno 이름
ERRNO_NAMES = {
    -1: "EPERM", -2: "ENOENT", -3: "ESRCH", -4: "EINTR",
    -5: "EIO", -6: "ENXIO", -9: "EBADF", -10: "ECHILD",
    -11: "EAGAIN", -12: "ENOMEM", -13: "EACCES", -14: "EFAULT",
    -16: "EBUSY", -17: "EEXIST", -19: "ENODEV", -20: "ENOTDIR",
    -21: "EISDIR", -22: "EINVAL", -23: "ENFILE", -24: "EMFILE",
    -28: "ENOSPC", -30: "EROFS", -32: "EPIPE", -36: "ENAMETOOLONG",
    -38: "ENOSYS", -39: "ENOTEMPTY", -61: "ENODATA",
    -95: "EOPNOTSUPP", -98: "EADDRINUSE", -99: "EADDRNOTAVAIL",
    -104: "ECONNRESET", -110: "ETIMEDOUT", -111: "ECONNREFUSED",
    -115: "EINPROGRESS",
}

# ioctl 주요 명령어
IOCTL_CMDS = {
    0x5401: "TCGETS",
    0x5402: "TCSETS",
    0x5403: "TCSETSW",
    0x5404: "TCSETSF",
    0x5413: "TIOCGWINSZ",
    0x5414: "TIOCSWINSZ",
    0x5421: "FIONBIO",
    0x541B: "FIONREAD",
    0x8912: "SIOCGIFCONF",
    0x8913: "SIOCGIFFLAGS",
    0x8914: "SIOCSIFFLAGS",
    0x8915: "SIOCGIFADDR",
    0x8927: "SIOCGIFHWADDR",
}


def decode_bitmask(value, flag_table):
    """비트마스크 플래그를 이름 목록으로 변환"""
    if value == 0:
        return flag_table.get(0, "0")
    flags = []
    remaining = value
    for bit, name in sorted(flag_table.items(), key=lambda x: x[0], reverse=True):
        if bit == 0:
            continue
        if remaining & bit == bit:
            flags.append(name)
            remaining &= ~bit
    if remaining:
        flags.append(f"0x{remaining:x}")
    return "|".join(flags) if flags else str(value)


def decode_open_flags(flags_val):
    """open/openat flags 디코딩"""
    access_mode = flags_val & 0o3
    access_names = {0: "O_RDONLY", 1: "O_WRONLY", 2: "O_RDWR"}
    result = [access_names.get(access_mode, f"0x{access_mode:x}")]

    remaining = flags_val & ~0o3
    for bit, name in sorted(O_FLAGS.items(), key=lambda x: x[0]):
        if bit <= 2:
            continue
        if remaining & bit:
            result.append(name)
            remaining &= ~bit
    if remaining:
        result.append(f"0x{remaining:x}")
    return "|".join(result)


def to_signed64(val):
    """unsigned 64bit → signed 64bit 변환"""
    if val >= (1 << 63):
        return val - (1 << 64)
    return val


def decode_dirfd(val):
    """dirfd 값 디코딩 (AT_FDCWD 등)"""
    signed = to_signed64(val)
    if signed == -100:
        return "AT_FDCWD"
    # 32비트 unsigned로 넘어온 AT_FDCWD: 0xFFFFFF9C = 4294967196
    if val == 0xFFFFFF9C or val == 4294967196:
        return "AT_FDCWD"
    if signed >= 0:
        return f"fd={int(signed)}"
    return str(signed)


def decode_futex_op(val):
    """futex 연산 디코딩"""
    op = val & 0x7f
    private = val & 128
    op_name = FUTEX_OPS.get(op, f"op={op}")
    if private:
        op_name += "|FUTEX_PRIVATE"
    return op_name


def decode_mode(val):
    """파일 권한 모드 디코딩 (예: 0755)"""
    return f"0{val:o}"


def decode_ret(ret_val, sc_name):
    """반환값을 의미 있는 형태로 디코딩"""
    if ret_val >= 0:
        if sc_name in ("open", "openat", "creat", "socket", "accept",
                        "accept4", "dup", "dup2", "epoll_create1"):
            return f"fd={ret_val}"
        elif sc_name in ("read", "write", "pread64", "pwrite64",
                          "sendto", "recvfrom", "sendmsg", "recvmsg",
                          "readv", "writev", "getdents64", "getdents"):
            return f"{ret_val}bytes"
        elif sc_name in ("clone", "fork", "vfork"):
            return f"child_pid={ret_val}" if ret_val > 0 else "in_child(0)"
        elif sc_name == "mmap":
            return f"0x{ret_val:x}"
        elif sc_name == "brk":
            return f"0x{ret_val:x}"
        elif sc_name == "lseek":
            return f"offset={ret_val}"
        else:
            return str(ret_val)
    else:
        # 에러코드
        errno_name = ERRNO_NAMES.get(ret_val, "")
        if errno_name:
            return f"{ret_val}({errno_name})"
        return str(ret_val)


# ============================================================
# syscall별 인자 디코딩 함수
# ============================================================

def decode_args(sc_name, syscall_nr, arg0, arg1, arg2, filename):
    """시스템콜별로 인자를 사람이 읽을 수 있는 형태로 디코딩"""
    a0, a1, a2 = str(arg0), str(arg1), str(arg2)
    fname = filename.rstrip('\x00') if filename else ""

    if sc_name in ("openat",):
        a0 = decode_dirfd(arg0)
        a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
        a2 = decode_open_flags(arg2)

    elif sc_name in ("open", "creat"):
        a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
        a1 = decode_open_flags(arg1)
        a2 = decode_mode(arg2)

    elif sc_name == "read":
        a0 = f"fd={arg0}"
        a1 = f"buf=0x{arg1:x}"
        a2 = f"count={arg2}"

    elif sc_name == "write":
        a0 = f"fd={arg0}"
        a1 = f"buf=0x{arg1:x}"
        a2 = f"count={arg2}"

    elif sc_name == "close":
        a0 = f"fd={arg0}"
        a1 = ""
        a2 = ""

    elif sc_name in ("stat", "lstat"):
        a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
        a1 = f"statbuf=0x{arg1:x}"
        a2 = ""

    elif sc_name == "fstat":
        a0 = f"fd={arg0}"
        a1 = f"statbuf=0x{arg1:x}"
        a2 = ""

    elif sc_name == "newfstatat":
        a0 = decode_dirfd(arg0)
        a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
        a2 = f"statbuf=0x{arg2:x}"

    elif sc_name == "lseek":
        a0 = f"fd={arg0}"
        a1 = f"offset={to_signed64(arg1)}"
        a2 = SEEK_NAMES.get(arg2, str(arg2))

    elif sc_name == "mmap":
        a0 = f"addr=0x{arg0:x}" if arg0 else "addr=NULL"
        a1 = f"len={arg1}"
        a2 = decode_bitmask(arg2, PROT_FLAGS)

    elif sc_name == "mprotect":
        a0 = f"addr=0x{arg0:x}"
        a1 = f"len={arg1}"
        a2 = decode_bitmask(arg2, PROT_FLAGS)

    elif sc_name == "munmap":
        a0 = f"addr=0x{arg0:x}"
        a1 = f"len={arg1}"
        a2 = ""

    elif sc_name == "brk":
        a0 = f"addr=0x{arg0:x}" if arg0 else "addr=NULL"
        a1 = ""
        a2 = ""

    elif sc_name == "socket":
        a0 = AF_NAMES.get(arg0, f"AF_{arg0}")
        sock_base = arg1 & 0xf
        sock_flags = arg1 & ~0xf
        type_name = SOCK_TYPES.get(sock_base, f"type={sock_base}")
        if sock_flags:
            flag_parts = []
            for bit, name in SOCK_FLAGS.items():
                if sock_flags & bit:
                    flag_parts.append(name)
            if flag_parts:
                type_name += "|" + "|".join(flag_parts)
        a1 = type_name
        a2 = f"proto={arg2}"

    elif sc_name == "connect":
        a0 = f"fd={arg0}"
        a1 = f"addr=0x{arg1:x}"
        a2 = f"addrlen={arg2}"

    elif sc_name in ("accept", "accept4"):
        a0 = f"fd={arg0}"
        a1 = f"addr=0x{arg1:x}"
        a2 = f"addrlen=0x{arg2:x}"

    elif sc_name == "bind":
        a0 = f"fd={arg0}"
        a1 = f"addr=0x{arg1:x}"
        a2 = f"addrlen={arg2}"

    elif sc_name == "listen":
        a0 = f"fd={arg0}"
        a1 = f"backlog={arg1}"
        a2 = ""

    elif sc_name in ("sendto",):
        a0 = f"fd={arg0}"
        a1 = f"buf=0x{arg1:x}"
        a2 = f"len={arg2}"

    elif sc_name in ("recvfrom",):
        a0 = f"fd={arg0}"
        a1 = f"buf=0x{arg1:x}"
        a2 = f"len={arg2}"

    elif sc_name in ("sendmsg", "recvmsg"):
        a0 = f"fd={arg0}"
        a1 = f"msg=0x{arg1:x}"
        a2 = f"flags={arg2}"

    elif sc_name == "clone":
        a0 = decode_bitmask(arg0, CLONE_FLAGS)
        a1 = f"stack=0x{arg1:x}" if arg1 else "stack=NULL"
        a2 = f"parent_tid=0x{arg2:x}"

    elif sc_name == "execve":
        a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
        a1 = f"argv=0x{arg1:x}"
        a2 = f"envp=0x{arg2:x}"

    elif sc_name == "kill":
        a0 = f"pid={to_signed64(arg0)}"
        a1 = SIGNAL_NAMES.get(arg1, f"sig={arg1}")
        a2 = ""

    elif sc_name in ("rt_sigaction",):
        a0 = SIGNAL_NAMES.get(arg0, f"sig={arg0}")
        a1 = f"act=0x{arg1:x}"
        a2 = f"oldact=0x{arg2:x}"

    elif sc_name == "rt_sigprocmask":
        how_names = {0: "SIG_BLOCK", 1: "SIG_UNBLOCK", 2: "SIG_SETMASK"}
        a0 = how_names.get(arg0, f"how={arg0}")
        a1 = f"set=0x{arg1:x}"
        a2 = f"oldset=0x{arg2:x}"

    elif sc_name == "ioctl":
        a0 = f"fd={arg0}"
        a1 = IOCTL_CMDS.get(arg1, f"cmd=0x{arg1:x}")
        a2 = f"arg=0x{arg2:x}" if arg2 else ""

    elif sc_name == "fcntl":
        a0 = f"fd={arg0}"
        a1 = FCNTL_CMDS.get(arg1, f"cmd={arg1}")
        a2 = f"arg={arg2}" if arg2 else ""

    elif sc_name == "futex":
        a0 = f"uaddr=0x{arg0:x}"
        a1 = decode_futex_op(arg1)
        a2 = f"val={arg2}"

    elif sc_name in ("dup",):
        a0 = f"oldfd={arg0}"
        a1 = ""
        a2 = ""

    elif sc_name in ("dup2", "dup3"):
        a0 = f"oldfd={arg0}"
        a1 = f"newfd={arg1}"
        a2 = ""

    elif sc_name == "pipe" or sc_name == "pipe2":
        a0 = f"pipefd=0x{arg0:x}"
        a1 = decode_open_flags(arg1) if sc_name == "pipe2" and arg1 else ""
        a2 = ""

    elif sc_name == "getdents64" or sc_name == "getdents":
        a0 = f"fd={arg0}"
        a1 = f"dirent=0x{arg1:x}"
        a2 = f"count={arg2}"

    elif sc_name in ("mkdir", "rmdir", "unlink", "chdir"):
        a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
        a1 = decode_mode(arg1) if sc_name == "mkdir" else ""
        a2 = ""

    elif sc_name == "mkdirat":
        a0 = decode_dirfd(arg0)
        a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
        a2 = decode_mode(arg2)

    elif sc_name in ("unlinkat",):
        a0 = decode_dirfd(arg0)
        a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
        a2 = f"flags={arg2}"

    elif sc_name in ("renameat", "renameat2"):
        a0 = decode_dirfd(arg0)
        a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
        a2 = decode_dirfd(arg2)

    elif sc_name == "access":
        a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
        a1 = decode_bitmask(arg1, ACCESS_MODES)
        a2 = ""

    elif sc_name == "faccessat":
        a0 = decode_dirfd(arg0)
        a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
        a2 = decode_bitmask(arg2, ACCESS_MODES)

    elif sc_name == "chmod" or sc_name == "fchmod":
        if sc_name == "chmod":
            a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
        else:
            a0 = f"fd={arg0}"
        a1 = decode_mode(arg1)
        a2 = ""

    elif sc_name == "fchmodat":
        a0 = decode_dirfd(arg0)
        a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
        a2 = decode_mode(arg2)

    elif sc_name in ("readlink", "readlinkat"):
        if sc_name == "readlinkat":
            a0 = decode_dirfd(arg0)
            a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
            a2 = f"buf=0x{arg2:x}"
        else:
            a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
            a1 = f"buf=0x{arg1:x}"
            a2 = f"bufsiz={arg2}"

    elif sc_name in ("symlink", "symlinkat"):
        a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
        a1 = f"0x{arg1:x}"
        a2 = ""

    elif sc_name == "epoll_ctl":
        a0 = f"epfd={arg0}"
        a1 = EPOLL_OPS.get(arg1, f"op={arg1}")
        a2 = f"fd={arg2}"

    elif sc_name in ("epoll_wait", "epoll_pwait"):
        a0 = f"epfd={arg0}"
        a1 = f"events=0x{arg1:x}"
        a2 = f"maxevents={arg2}"

    elif sc_name == "epoll_create1":
        a0 = f"flags={arg0}"
        a1 = ""
        a2 = ""

    elif sc_name in ("poll", "ppoll"):
        a0 = f"fds=0x{arg0:x}"
        a1 = f"nfds={arg1}"
        a2 = f"timeout={to_signed64(arg2)}"

    elif sc_name == "select" or sc_name == "pselect6":
        a0 = f"nfds={arg0}"
        a1 = f"readfds=0x{arg1:x}"
        a2 = f"writefds=0x{arg2:x}"

    elif sc_name == "wait4":
        a0 = f"pid={to_signed64(arg0)}"
        a1 = f"status=0x{arg1:x}"
        wait_opts = []
        if arg2 & 1: wait_opts.append("WNOHANG")
        if arg2 & 2: wait_opts.append("WUNTRACED")
        a2 = "|".join(wait_opts) if wait_opts else "0"

    elif sc_name in ("exit", "exit_group"):
        a0 = f"status={arg0}"
        a1 = ""
        a2 = ""

    elif sc_name == "nanosleep" or sc_name == "clock_nanosleep":
        a0 = f"req=0x{arg0:x}"
        a1 = f"rem=0x{arg1:x}" if arg1 else ""
        a2 = ""

    elif sc_name == "pread64" or sc_name == "pwrite64":
        a0 = f"fd={arg0}"
        a1 = f"buf=0x{arg1:x}"
        a2 = f"count={arg2}"

    elif sc_name == "flock":
        lock_ops = {1: "LOCK_SH", 2: "LOCK_EX", 4: "LOCK_NB", 8: "LOCK_UN"}
        a0 = f"fd={arg0}"
        a1 = decode_bitmask(arg1, lock_ops)
        a2 = ""

    elif sc_name in ("fsync", "fdatasync"):
        a0 = f"fd={arg0}"
        a1 = ""
        a2 = ""

    elif sc_name == "getcwd":
        a0 = f"buf=0x{arg0:x}"
        a1 = f"size={arg1}"
        a2 = ""

    elif sc_name in ("setsockopt", "getsockopt"):
        a0 = f"fd={arg0}"
        sol_names = {0: "SOL_IP", 1: "SOL_SOCKET", 6: "SOL_TCP", 17: "SOL_UDP", 41: "SOL_IPV6"}
        a1 = sol_names.get(arg1, f"level={arg1}")
        a2 = f"optname={arg2}"

    elif sc_name == "umask":
        a0 = decode_mode(arg0)
        a1 = ""
        a2 = ""

    elif sc_name in ("chown", "lchown", "fchown"):
        if sc_name == "fchown":
            a0 = f"fd={arg0}"
        else:
            a0 = f'"{fname}"' if fname else f"0x{arg0:x}"
        a1 = f"uid={to_signed64(arg1)}"
        a2 = f"gid={to_signed64(arg2)}"

    elif sc_name in ("fchownat",):
        a0 = decode_dirfd(arg0)
        a1 = f'"{fname}"' if fname else f"0x{arg1:x}"
        a2 = f"uid={to_signed64(arg2)}"

    elif sc_name in ("socketpair",):
        a0 = AF_NAMES.get(arg0, f"AF_{arg0}")
        a1 = SOCK_TYPES.get(arg1 & 0xf, f"type={arg1}")
        a2 = f"proto={arg2}"

    return a0, a1, a2


# ============================================================
# BPF 프로그램 (C 코드)
# ============================================================
BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fcntl.h>

#define MAX_FILENAME_LEN 256

struct syscall_event_t {
    u64 timestamp_ns;
    u32 pid;
    u32 tid;
    u32 uid;
    u32 syscall_nr;
    u64 args[6];
    s64 ret;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
};

BPF_PERF_OUTPUT(events);

struct entry_info_t {
    u64 timestamp_ns;
    u32 syscall_nr;
    u64 args[6];
    char filename[MAX_FILENAME_LEN];
};

BPF_HASH(entry_map, u64, struct entry_info_t);

// 문자열 인자가 있는 syscall의 인자 위치를 판별하여 읽기
static __always_inline void read_filename(struct entry_info_t *entry, u32 nr, u64 *sysargs) {
    // syscall 번호에 따라 문자열 인자 위치 결정
    u64 str_ptr = 0;

    switch (nr) {
        // arg0이 문자열: open, stat, lstat, access, unlink, rmdir,
        //   chdir, chmod, chown, lchown, mkdir, readlink, execve
        case 2:    // open
        case 4:    // stat
        case 6:    // lstat
        case 21:   // access
        case 59:   // execve
        case 80:   // chdir
        case 83:   // mkdir
        case 84:   // rmdir
        case 85:   // creat
        case 87:   // unlink
        case 89:   // readlink
        case 90:   // chmod
        case 92:   // chown
        case 94:   // lchown
            str_ptr = sysargs[0];
            break;

        // arg1이 문자열: openat, newfstatat, mkdirat, unlinkat,
        //   renameat, faccessat, readlinkat, fchmodat, fchownat
        case 257:  // openat
        case 258:  // mkdirat
        case 260:  // fchownat
        case 262:  // newfstatat
        case 263:  // unlinkat
        case 264:  // renameat
        case 267:  // readlinkat
        case 268:  // fchmodat
        case 269:  // faccessat
        case 316:  // renameat2
            str_ptr = sysargs[1];
            break;

        default:
            return;
    }

    if (str_ptr != 0) {
        bpf_probe_read_user_str(entry->filename, MAX_FILENAME_LEN, (void *)str_ptr);
    }
}

TRACEPOINT_PROBE(raw_syscalls, sys_enter) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    FILTER_PID
    FILTER_TGID

    struct entry_info_t entry = {};
    entry.timestamp_ns = bpf_ktime_get_ns();
    entry.syscall_nr = args->id;
    entry.args[0] = args->args[0];
    entry.args[1] = args->args[1];
    entry.args[2] = args->args[2];
    entry.args[3] = args->args[3];
    entry.args[4] = args->args[4];
    entry.args[5] = args->args[5];

    // 문자열 인자 읽기
    read_filename(&entry, args->id, (u64 *)args->args);

    entry_map.update(&pid_tgid, &entry);

    return 0;
}

TRACEPOINT_PROBE(raw_syscalls, sys_exit) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = pid_tgid >> 32;
    u32 tid = (u32)pid_tgid;

    FILTER_PID
    FILTER_TGID

    struct entry_info_t *entry = entry_map.lookup(&pid_tgid);
    if (!entry) return 0;

    struct syscall_event_t event = {};
    event.timestamp_ns = entry->timestamp_ns;
    event.pid = pid;
    event.tid = tid;
    event.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    event.syscall_nr = entry->syscall_nr;
    event.args[0] = entry->args[0];
    event.args[1] = entry->args[1];
    event.args[2] = entry->args[2];
    event.args[3] = entry->args[3];
    event.args[4] = entry->args[4];
    event.args[5] = entry->args[5];
    event.ret = args->ret;
    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // filename 복사
    __builtin_memcpy(event.filename, entry->filename, MAX_FILENAME_LEN);

    events.perf_submit(args, &event, sizeof(event));

    entry_map.delete(&pid_tgid);
    return 0;
}
"""


# ============================================================
# 메인 Tracer 클래스
# ============================================================
class SyscallTracer:
    def __init__(self, args):
        self.args = args
        self.event_count = 0
        self.start_time = None
        self.running = True
        self.csv_writer = None
        self.csv_file = None

    def _prepare_bpf(self):
        """BPF 프로그램 준비 (필터 적용)"""
        code = BPF_PROGRAM

        if self.args.pid:
            code = code.replace("FILTER_PID",
                f"if (pid != {self.args.pid}) return 0;")
        else:
            code = code.replace("FILTER_PID", "")

        code = code.replace("FILTER_TGID", "")
        return code

    def _open_csv(self):
        """CSV 파일 오픈 및 헤더 작성"""
        output_path = self.args.output
        self.csv_file = open(output_path, "w", newline="", buffering=1)
        self.csv_writer = csv.writer(self.csv_file)
        self.csv_writer.writerow([
            "timestamp",
            "elapsed_ns",
            "pid",
            "tid",
            "uid",
            "comm",
            "syscall_nr",
            "syscall_name",
            "arg0",
            "arg1",
            "arg2",
            "arg3",
            "arg4",
            "arg5",
            "return_value",
            "return_decoded",
            "filename",
        ])

    def _handle_event(self, cpu, data, size):
        """perf 이벤트 콜백"""
        event = self.bpf["events"].event(data)

        comm = event.comm.decode("utf-8", errors="replace")

        if self.args.comm and self.args.comm not in comm:
            return

        elapsed = event.timestamp_ns - self.start_ns if self.start_ns else 0
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")
        sc_name = syscall_name(event.syscall_nr)

        # 파일명 디코딩
        filename = event.filename.decode("utf-8", errors="replace").rstrip('\x00')

        # 인자 디코딩
        a0, a1, a2 = decode_args(
            sc_name, event.syscall_nr,
            event.args[0], event.args[1], event.args[2],
            filename
        )

        # 반환값 디코딩
        ret_decoded = decode_ret(event.ret, sc_name)

        self.csv_writer.writerow([
            ts,
            elapsed,
            event.pid,
            event.tid,
            event.uid,
            comm,
            event.syscall_nr,
            sc_name,
            a0,
            a1,
            a2,
            event.args[3],
            event.args[4],
            event.args[5],
            event.ret,
            ret_decoded,
            filename,
        ])

        self.event_count += 1

        if not self.args.quiet:
            print(f"  [{event.pid:>6}] {comm:<16} {sc_name:<20} "
                  f"{a0} {a1} {a2} → {ret_decoded}",
                  end="\r\n" if self.event_count % 100 == 0 else "\r")

    def _signal_handler(self, sig, frame):
        self.running = False

    def run(self):
        """트레이서 실행"""
        load_syscall_table()
        print(f"[*] Loaded {len(SYSCALL_TABLE)} syscall mappings")

        code = self._prepare_bpf()
        print("[*] Compiling BPF program...")
        self.bpf = BPF(text=code)
        print("[*] BPF program loaded successfully")

        self._open_csv()
        print(f"[*] CSV output: {self.args.output}")

        if self.args.pid:
            print(f"[*] Filtering PID: {self.args.pid}")
        if self.args.comm:
            print(f"[*] Filtering COMM: {self.args.comm}")
        if self.args.duration:
            print(f"[*] Duration: {self.args.duration} seconds")

        print("[*] Tracing started... Ctrl+C to stop\n")

        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

        self.start_time = time.time()
        self.start_ns = 0
        first_event = True

        self.bpf["events"].open_perf_buffer(self._handle_event, page_cnt=256)

        while self.running:
            try:
                self.bpf.perf_buffer_poll(timeout=100)
            except KeyboardInterrupt:
                break

            if first_event and self.event_count > 0:
                self.start_ns = 0
                first_event = False

            if self.args.duration:
                if time.time() - self.start_time >= self.args.duration:
                    print(f"\n[*] Duration {self.args.duration}s reached")
                    break

        self.csv_file.close()
        print(f"\n[*] Tracing stopped")
        print(f"[*] Total events captured: {self.event_count}")
        print(f"[*] Output saved to: {self.args.output}")


def main():
    parser = argparse.ArgumentParser(
        description="eBPF Syscall Tracer - 프로세스별 모든 시스템콜 추적 (인자 디코딩)")
    parser.add_argument("--pid", "-p", type=int, default=None,
                        help="특정 PID만 추적")
    parser.add_argument("--comm", "-c", type=str, default=None,
                        help="특정 프로세스 이름 필터 (부분 일치)")
    parser.add_argument("--duration", "-d", type=int, default=None,
                        help="추적 시간 (초)")
    parser.add_argument("--output", "-o", type=str,
                        default=f"output/trace_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                        help="CSV 출력 파일 경로")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="터미널 실시간 출력 비활성화")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)

    if os.geteuid() != 0:
        print("[!] Error: root 권한이 필요합니다. sudo로 실행하세요.")
        sys.exit(1)

    tracer = SyscallTracer(args)
    tracer.run()


if __name__ == "__main__":
    main()
