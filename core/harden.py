"""harden.py —— 进程级自保

不依赖 systemd 的那几项。systemd 那套只在装成用户服务时生效；直接
`python3 rdlink.py serve` 跑的时候什么都没有，而密钥就在这个进程的堆里。

三个动作：

1. RLIMIT_CORE = 0，禁 core dump。
   进程崩了默认会往磁盘写 core，那份 core 里是整个堆——会话密钥、口令
   派生中间值、配对表全在里面，落盘就是明文。确权之前先关掉这个出
   口。

2. PR_SET_DUMPABLE = 0。
   这个东西一关，同 uid 的其它进程 ptrace 不上来，/proc/<pid>/mem 也
   读不了，core dump 那条路同样被封。副作用是自己也没法用 gdb attach，
   要看现场得先用 --no-harden 起一个（这个开关故意留着，不然出问题没
   法查）。

3. MADV_DONTDUMP 打在密钥缓冲区上（尽力而为）。
   Python 的 bytes 不可变、地址会动，做不了严格的 mlock；这里只对
   显式登记过的缓冲区调 madvise，减少它被写进任何转储的机会，不做
   过度承诺。

跨平台：Windows 上没有 prctl，只有 SetProcessMitigationPolicy 那套，
没做；只关 core 相关的能做的部分。
"""
import os
import sys

APPLIED = []


def _mark(name):
    if name not in APPLIED:
        APPLIED.append(name)


def _setrlimit_core():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        _mark("RLIMIT_CORE=0")
        return True
    except Exception:
        return False


def _prctl_dumpable():
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        PR_SET_DUMPABLE = 4
        if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            return False
        _mark("PR_SET_DUMPABLE=0")
        return True
    except Exception:
        return False


def _no_new_privs():
    """容器里没有 systemd 时，NoNewPrivileges 得自己设，不然 exec 通道
    跑起来的子进程还带着 setuid 的可能。"""
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        PR_SET_NO_NEW_PRIVS = 38
        if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            return False
        _mark("PR_SET_NO_NEW_PRIVS=1")
        return True
    except Exception:
        return False


def dontdump(buf):
    """尽力把一个可变缓冲区标成不参与转储。拿不到地址就静默跳过。"""
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        MADV_DONTDUMP = 16
        addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
        page = os.sysconf("SC_PAGE_SIZE")
        start = addr - (addr % page)
        length = addr + len(buf) - start
        return libc.madvise(ctypes.c_void_p(start), ctypes.c_size_t(length),
                            MADV_DONTDUMP) == 0
    except Exception:
        return False


def apply(verbose=False):
    _setrlimit_core()
    _prctl_dumpable()
    _no_new_privs()
    if verbose and APPLIED:
        print("[harden] %s" % "  ".join(APPLIED), flush=True)
    return list(APPLIED)
