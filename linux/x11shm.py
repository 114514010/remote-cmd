"""x11shm.py —— XShm 抓屏（MIT-SHM 共享内存直读，绕开每帧 8 MB 的 socket 拷贝）

    python3 x11shm.py bench            # 对比 XGetImage 与 XShmGetImage
    python3 x11shm.py bench --frames 200

对外：ShmScreen 是 X11Screen 的子类，grab()/grab_rect()/frame()/frame_damage() 全部可用，
只是抓屏走共享内存。X 服务器不支持 MIT-SHM 时构造会抛 ScreenError，调用方回落到 X11Screen。
"""
import ctypes
import ctypes.util
import os
import sys
import time

from x11screen import ALL_PLANES, ZPIXMAP, ScreenError, X11Screen, XImage

IPC_PRIVATE = 0
IPC_CREAT = 0o1000
IPC_RMID = 0


class XShmSegmentInfo(ctypes.Structure):
    _fields_ = [("shmseg", ctypes.c_ulong),
                ("shmid", ctypes.c_int),
                ("shmaddr", ctypes.c_void_p),
                ("readOnly", ctypes.c_int)]


def _xext():
    for n in ("libXext.so.6", "libXext.so", "libXext.dylib"):
        try:
            return ctypes.CDLL(n)
        except OSError:
            continue
    raise ScreenError("找不到 libXext（XShm 不可用）")


class ShmScreen(X11Screen):
    def __init__(self, display=None, tile=64):
        super().__init__(display, tile)
        try:
            self._init_shm()
        except Exception:
            self.close()
            raise

    def _init_shm(self):
        L = self.lib
        E = _xext()
        self.xext = E
        E.XShmQueryExtension.argtypes = [ctypes.c_void_p]
        E.XShmQueryExtension.restype = ctypes.c_int
        if not E.XShmQueryExtension(self.dpy):
            raise ScreenError("X 服务器没启用 MIT-SHM")
        E.XShmCreateImage.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint,
                                      ctypes.c_int, ctypes.c_void_p,
                                      ctypes.POINTER(XShmSegmentInfo),
                                      ctypes.c_uint, ctypes.c_uint]
        E.XShmCreateImage.restype = ctypes.POINTER(XImage)
        E.XShmAttach.argtypes = [ctypes.c_void_p, ctypes.POINTER(XShmSegmentInfo)]
        E.XShmAttach.restype = ctypes.c_int
        E.XShmGetImage.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(XImage),
                                   ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
        E.XShmGetImage.restype = ctypes.c_int
        E.XShmDetach.argtypes = [ctypes.c_void_p, ctypes.POINTER(XShmSegmentInfo)]
        L.XDefaultScreen.argtypes = [ctypes.c_void_p]
        L.XDefaultScreen.restype = ctypes.c_int
        L.XDefaultVisual.argtypes = [ctypes.c_void_p, ctypes.c_int]
        L.XDefaultVisual.restype = ctypes.c_void_p
        L.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]

        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        self.libc = libc
        libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
        libc.shmget.restype = ctypes.c_int
        libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        libc.shmat.restype = ctypes.c_void_p
        libc.shmdt.argtypes = [ctypes.c_void_p]
        libc.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]

        size = self.width * self.height * 4
        shmid = libc.shmget(IPC_PRIVATE, size, IPC_CREAT | 0o600)
        if shmid < 0:
            raise ScreenError("shmget 失败 errno=%d" % ctypes.get_errno())
        ptr = libc.shmat(shmid, None, 0)
        if ptr in (None, ctypes.c_void_p(-1).value):
            libc.shmctl(shmid, IPC_RMID, None)
            raise ScreenError("shmat 失败 errno=%d" % ctypes.get_errno())
        self.shmid = shmid
        self.shm_ptr = ptr
        self.si = XShmSegmentInfo(0, shmid, ptr, 0)
        scr = L.XDefaultScreen(self.dpy)
        vis = L.XDefaultVisual(self.dpy, scr)
        self.image = E.XShmCreateImage(self.dpy, vis, self.depth, ZPIXMAP,
                                       ctypes.c_void_p(ptr), ctypes.byref(self.si),
                                       self.width, self.height)
        if not self.image:
            raise ScreenError("XShmCreateImage 返回空")
        if not E.XShmAttach(self.dpy, ctypes.byref(self.si)):
            raise ScreenError("XShmAttach 失败（X 服务器拒绝共享段）")
        L.XSync(self.dpy, 0)
        self.shm_ok = True

    def grab(self):
        E = self.xext
        if not E.XShmGetImage(self.dpy, self.root, self.image, 0, 0, ALL_PLANES):
            raise ScreenError("XShmGetImage 失败")
        im = self.image.contents
        buf = ctypes.string_at(self.shm_ptr, im.bytes_per_line * self.height)
        return self._to_rgb(buf, im.bytes_per_line, im.bits_per_pixel,
                            im.red_mask, im.green_mask, im.blue_mask)

    def grab_rect(self, x, y, w, h):
        # 局部抓取仍走 XGetImage：XShm 的子区域读会把整屏搬进共享段再裁，不划算
        return X11Screen.grab_rect(self, x, y, w, h)

    def close(self):
        try:
            if getattr(self, "shm_ok", False):
                self.xext.XShmDetach(self.dpy, ctypes.byref(self.si))
                self.lib.XSync(self.dpy, 0)
                self.libc.shmdt(ctypes.c_void_p(self.shm_ptr))
                self.libc.shmctl(self.shmid, IPC_RMID, None)
                self.shm_ok = False
        except Exception:
            pass
        super().close()

    def info(self):
        return {"backend": "XShm", "size": "%dx%d" % (self.width, self.height),
                "shmid": self.shmid, "bytes": self.width * self.height * 4}


def open_best(display=None, tile=64, prefer_shm=True):
    """有 SHM 用 SHM，没有就回落普通 XGetImage。返回 (screen, 后端名)。"""
    if prefer_shm:
        try:
            return ShmScreen(display, tile), "XShm"
        except ScreenError as e:
            print("[shm] 回落 XGetImage：%s" % e, flush=True)
    return X11Screen(display, tile), "XGetImage"


def bench(frames=100):
    print("== XShm vs XGetImage ==")
    s1 = X11Screen()
    s2 = ShmScreen()
    print("桌面 %dx%d  共享段 %d 字节（shmid=%d）"
          % (s2.width, s2.height, s2.width * s2.height * 4, s2.shmid))

    for name, fn in (("XGetImage", s1.grab), ("XShmGetImage", s2.grab)):
        fn()
        t0 = time.time()
        for _ in range(frames):
            rgb = fn()
        dt = time.time() - t0
        print("%-13s %6.2f ms/帧   合计 %.2fs   %d B"
              % (name, dt / frames * 1000, dt, len(rgb)))

    # 一致性
    a = s1.grab()
    b = s2.grab()
    diff = sum(1 for i in range(0, len(a), 997) if a[i] != b[i])
    print("两条路径抽样比对：%d 处不一致（动态画面允许少量）" % diff)

    # 端到端帧包
    for name, s in (("XGetImage", s1), ("XShm", s2)):
        s.prev = None
        t0 = time.time()
        for _ in range(20):
            pkt = s.frame("light")
        dt = time.time() - t0
        print("%-13s frame() %6.2f ms/帧  首包 %d B" % (name, dt / 20 * 1000, len(pkt)))
    s1.close()
    s2.close()
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "bench":
        n = 100
        if "--frames" in sys.argv:
            n = int(sys.argv[sys.argv.index("--frames") + 1])
        sys.exit(bench(n))
    print(__doc__)
