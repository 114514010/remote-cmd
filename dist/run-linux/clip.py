"""clip.py —— X11 剪贴板双向同步（ctypes 直调 libX11，不依赖 xclip）

    python3 clip.py get            # 读当前 CLIPBOARD
    python3 clip.py set "文本"      # 写 CLIPBOARD（进程要常驻持有 selection）
    python3 clip.py selftest       # 自己验：set → 另一个连接 get → 回比对

为什么不用 xclip：目标机不一定装。这里只用 libX11（有图形界面就一定有）。
"""
import ctypes
import ctypes.util
import sys
import threading
import time

X = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")

X.XOpenDisplay.restype = ctypes.c_void_p
X.XOpenDisplay.argtypes = [ctypes.c_char_p]
X.XDefaultRootWindow.restype = ctypes.c_ulong
X.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
X.XCreateSimpleWindow.restype = ctypes.c_ulong
X.XCreateSimpleWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
                                  ctypes.c_ulong, ctypes.c_ulong]
X.XInternAtom.restype = ctypes.c_ulong
X.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
X.XSetSelectionOwner.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
X.XGetSelectionOwner.restype = ctypes.c_ulong
X.XGetSelectionOwner.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
X.XNextEvent.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
X.XPending.argtypes = [ctypes.c_void_p]
X.XFlush.argtypes = [ctypes.c_void_p]
X.XConvertSelection.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong,
                                ctypes.c_ulong, ctypes.c_ulong]
X.XGetWindowProperty.restype = ctypes.c_int
X.XGetWindowProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_long,
                                 ctypes.c_long, ctypes.c_int, ctypes.c_ulong,
                                 ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_int),
                                 ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong),
                                 ctypes.POINTER(ctypes.c_void_p)]
X.XChangeProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong,
                              ctypes.c_int, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
X.XSendEvent.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
X.XDeleteProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong]
X.XCloseDisplay.argtypes = [ctypes.c_void_p]

CURRENT_TIME = 0
PROP = 0x1FFFFFFF      # XA_ 任意属性类型都用 AnyPropertyType=0
EVENT_SIZE = 24 * ctypes.sizeof(ctypes.c_long)   # XEvent 是 24 long 的 union


def _u64(buf, off):
    return int.from_bytes(buf[off:off + 8], "little")


class Clipboard:
    """一个独立的 X 连接，专门管 CLIPBOARD。"""

    def __init__(self, display=None):
        self.dpy = X.XOpenDisplay(display.encode() if display else None)
        if not self.dpy:
            raise RuntimeError("打不开 X display")
        self.root = X.XDefaultRootWindow(self.dpy)
        self.win = X.XCreateSimpleWindow(self.dpy, self.root, 0, 0, 1, 1, 0, 0, 0)
        self.A = lambda n: X.XInternAtom(self.dpy, n.encode(), 0)
        self.a_clip = self.A("CLIPBOARD")
        self.a_utf8 = self.A("UTF8_STRING")
        self.a_targets = self.A("TARGETS")
        self.a_text = self.A("TEXT")
        self.a_str = self.A("STRING")
        self.a_incr = self.A("INCR")
        self._text = ""
        self._own = False
        self._ev = ctypes.create_string_buffer(EVENT_SIZE)

    # ---- 写：抢 owner 并应答别人的转换请求 ----
    def set(self, text):
        self._text = text
        X.XSetSelectionOwner(self.dpy, self.a_clip, self.win, CURRENT_TIME)
        X.XFlush(self.dpy)
        owner = X.XGetSelectionOwner(self.dpy, self.a_clip)
        self._own = (owner == self.win)
        return self._own

    def _answer(self, ev):
        req = _u64(ev, 40)      # requestor
        target = _u64(ev, 56)
        prop = _u64(ev, 64)
        if prop == 0:
            prop = target
        if target == self.a_targets:
            payload = self.a_utf8.to_bytes(4, "little") + self.a_str.to_bytes(4, "little") \
                      + self.a_text.to_bytes(4, "little")
            X.XChangeProperty(self.dpy, req, prop, self.a_targets, 32, 0,
                              payload, 3)
        elif target in (self.a_utf8, self.a_str, self.a_text):
            raw = self._text.encode("utf-8")
            X.XChangeProperty(self.dpy, req, prop, target, 8, 0, raw, len(raw))
        else:
            prop = 0            # 拒绝
        resp = bytearray(EVENT_SIZE)
        resp[0:4] = (31).to_bytes(4, "little")     # SelectionNotify
        resp[16:24] = _u64(ev, 8).to_bytes(8, "little")   # serial 复用
        import struct as _s
        _s.pack_into("<Q", resp, 24, 0)            # display 指针由服务端填，故意留 0
        _s.pack_into("<Q", resp, 32, req)
        _s.pack_into("<Q", resp, 40, self.a_clip)
        _s.pack_into("<Q", resp, 48, target)
        _s.pack_into("<Q", resp, 56, prop)
        _s.pack_into("<Q", resp, 64, _u64(ev, 72))
        _eb = (ctypes.c_char * EVENT_SIZE).from_buffer(resp)
        X.XSendEvent(self.dpy, req, 0, 0, ctypes.byref(_eb))
        X.XFlush(self.dpy)

    def serve_forever(self, stop=None, on_change=None):
        """常驻线程：应答转换请求 + 感知被别的程序抢走。"""
        while not (stop and stop.is_set()):
            if X.XPending(self.dpy):
                X.XNextEvent(self.dpy, ctypes.byref(self._ev))
                buf = self._ev.raw
                t = int.from_bytes(buf[0:4], "little")
                if t == 30:                     # SelectionRequest
                    self._answer(buf)
                elif t == 29:                   # SelectionClear：被别人抢了
                    self._own = False
                    if on_change:
                        on_change(None)
            else:
                time.sleep(0.02)

    # ---- 读：问 owner 要文本 ----
    def get(self, timeout=1.5):
        owner = X.XGetSelectionOwner(self.dpy, self.a_clip)
        if owner == 0:
            return None
        prop = self.A("RC_CLIP")
        X.XConvertSelection(self.dpy, self.a_clip, self.a_utf8, prop, self.win, CURRENT_TIME)
        X.XFlush(self.dpy)
        deadline = time.time() + timeout
        while time.time() < deadline:
            if X.XPending(self.dpy):
                X.XNextEvent(self.dpy, ctypes.byref(self._ev))
                buf = self._ev.raw
                t = int.from_bytes(buf[0:4], "little")
                if t == 31:                     # SelectionNotify
                    break
            else:
                time.sleep(0.02)
        # 读属性
        at = ctypes.c_ulong()
        af = ctypes.c_int()
        ni = ctypes.c_ulong()
        ba = ctypes.c_ulong()
        pd = ctypes.c_void_p()
        st = X.XGetWindowProperty(self.dpy, self.win, prop, 0, 0x1FFFFFFF, 0, 0,
                                  ctypes.byref(at), ctypes.byref(af), ctypes.byref(ni),
                                  ctypes.byref(ba), ctypes.byref(pd))
        if st != 0 or not pd:
            return None
        try:
            raw = ctypes.string_at(pd, ni.value * (af.value // 8 or 1))
            return raw.decode("utf-8", "replace")
        finally:
            if pd:
                ctypes.CDLL("libc.so.6").free(pd)

    def close(self):
        X.XCloseDisplay(self.dpy)


def selftest():
    a = Clipboard()
    b = Clipboard()
    ok = a.set("remote-cmd 剪贴板自检 ✅ 中文也要过")
    print("a 成为 owner:", ok)
    th = threading.Thread(target=a.serve_forever, args=(None, None), daemon=True)
    th.start()
    time.sleep(0.2)
    got = b.get()
    print("b 读到:", repr(got))
    same = (got == "remote-cmd 剪贴板自检 ✅ 中文也要过")
    print("比对:", "一致" if same else "不一致")
    a.close()
    b.close()
    return 0 if (ok and same) else 1


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    cmd = sys.argv[1]
    if cmd == "get":
        c = Clipboard()
        print(c.get())
    elif cmd == "set":
        c = Clipboard()
        print(c.set(" ".join(sys.argv[2:])))
        c.serve_forever()
    elif cmd == "selftest":
        sys.exit(selftest())
