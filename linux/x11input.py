"""x11input.py —— X11 输入注入（XTEST 扩展），鼠标 / 键盘 / 滚轮

    i = X11Input()
    i.move(100, 200)
    i.click(1)                  # 左键单击
    i.button(1, True)           # 按下不松
    i.scroll(-1)                # 向上滚
    i.key("Return")             # 单个 keysym
    i.combo("ctrl+alt+t")       # 组合键
    i.pos()                     # 回读光标位置，用于自检
"""
import ctypes
import os
import time


class InputError(RuntimeError):
    pass


class X11Input:
    def __init__(self, display=None):
        try:
            self.X = ctypes.CDLL("libX11.so.6")
            self.T = ctypes.CDLL("libXtst.so.6")
        except OSError as e:
            raise InputError("缺少 libX11 / libXtst：%s" % e)
        # 抓屏线程也在用 libX11，先声明线程安全再开连接
        try:
            self.X.XInitThreads.restype = ctypes.c_int
            self.X.XInitThreads()
        except AttributeError:
            pass
        self.X.XOpenDisplay.restype = ctypes.c_void_p
        self.X.XOpenDisplay.argtypes = [ctypes.c_char_p]
        disp = (display or os.environ.get("DISPLAY") or "").encode()
        if not disp:
            raise InputError("没有 DISPLAY")
        self.dpy = self.X.XOpenDisplay(disp)
        if not self.dpy:
            raise InputError("连不上 X display")

        self.T.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                                ctypes.c_int, ctypes.c_int,
                                                ctypes.c_ulong]
        self.T.XTestFakeButtonEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint,
                                                ctypes.c_int, ctypes.c_ulong]
        self.T.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint,
                                             ctypes.c_int, ctypes.c_ulong]
        # 同 x11screen：吃 Display* 的函数一律声明，否则指针截断会 SIGSEGV
        self.X.XCloseDisplay.argtypes = [ctypes.c_void_p]
        self.X.XCloseDisplay.restype = ctypes.c_int
        self.X.XFree.argtypes = [ctypes.c_void_p]
        self.X.XFree.restype = ctypes.c_int
        self.X.XFlush.argtypes = [ctypes.c_void_p]
        self.X.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.X.XStringToKeysym.restype = ctypes.c_ulong
        self.X.XStringToKeysym.argtypes = [ctypes.c_char_p]
        self.X.XKeysymToKeycode.restype = ctypes.c_ubyte
        self.X.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        self.X.XQueryPointer.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                         ctypes.POINTER(ctypes.c_ulong),
                                         ctypes.POINTER(ctypes.c_ulong),
                                         ctypes.POINTER(ctypes.c_int),
                                         ctypes.POINTER(ctypes.c_int),
                                         ctypes.POINTER(ctypes.c_int),
                                         ctypes.POINTER(ctypes.c_int),
                                         ctypes.POINTER(ctypes.c_uint)]
        self.X.XDefaultRootWindow.restype = ctypes.c_ulong
        self.X.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
        self.root = self.X.XDefaultRootWindow(self.dpy)
        self._held = set()

    def move(self, x, y):
        self.T.XTestFakeMotionEvent(self.dpy, 0, int(x), int(y), 0)
        self.X.XFlush(self.dpy)

    def button(self, btn, down):
        self.T.XTestFakeButtonEvent(self.dpy, int(btn), 1 if down else 0, 0)
        self.X.XFlush(self.dpy)

    def click(self, btn=1):
        self.button(btn, True)
        time.sleep(0.02)
        self.button(btn, False)

    def scroll(self, dy):
        """dy>0 向下滚，dy<0 向上滚（每格 = 一个按键事件）"""
        b = 5 if dy > 0 else 4
        for _ in range(abs(int(dy))):
            self.click(b)

    def _kc(self, name):
        ks = self.X.XStringToKeysym(name.encode())
        if not ks:
            raise InputError("未知 keysym：%r" % name)
        kc = self.X.XKeysymToKeycode(self.dpy, ks)
        if not kc:
            raise InputError("这个 keysym 在当前键盘布局没有键码：%r" % name)
        return kc

    def key(self, name, down=True):
        kc = self._kc(name)
        self.T.XTestFakeKeyEvent(self.dpy, kc, 1 if down else 0, 0)
        self.X.XFlush(self.dpy)
        if down:
            self._held.add(kc)
        else:
            self._held.discard(kc)

    def key_sym(self, keysym, down=True):
        """直接吃 X11 keysym 数值（VNC 的 KeyEvent 给的就是这个）"""
        kc = self.X.XKeysymToKeycode(self.dpy, int(keysym))
        if not kc:
            return False
        self.T.XTestFakeKeyEvent(self.dpy, kc, 1 if down else 0, 0)
        self.X.XFlush(self.dpy)
        if down:
            self._held.add(kc)
        else:
            self._held.discard(kc)
        return True

    def tap(self, name):
        self.key(name, True)
        time.sleep(0.01)
        self.key(name, False)

    def combo(self, spec):
        """'ctrl+alt+t' → 依次按下、最后抬起（逆序释放）"""
        parts = [p.strip() for p in spec.split("+") if p.strip()]
        if not parts:
            return
        down = []
        try:
            for p in parts:
                self.key(p, True)
                down.append(p)
                time.sleep(0.01)
        finally:
            for p in reversed(down):
                self.key(p, False)
                time.sleep(0.01)

    def release_all(self):
        for kc in list(self._held):
            self.T.XTestFakeKeyEvent(self.dpy, kc, 0, 0)
        self._held.clear()
        for b in (1, 2, 3):
            self.T.XTestFakeButtonEvent(self.dpy, b, 0, 0)
        self.X.XFlush(self.dpy)

    def pos(self):
        rr = ctypes.c_ulong()
        cr = ctypes.c_ulong()
        rx = ctypes.c_int()
        ry = ctypes.c_int()
        wx = ctypes.c_int()
        wy = ctypes.c_int()
        m = ctypes.c_uint()
        self.X.XQueryPointer(self.dpy, self.root, ctypes.byref(rr), ctypes.byref(cr),
                             ctypes.byref(rx), ctypes.byref(ry),
                             ctypes.byref(wx), ctypes.byref(wy), ctypes.byref(m))
        return rx.value, ry.value

    def close(self):
        if getattr(self, "dpy", None):
            try:
                self.release_all()
                self.X.XCloseDisplay(self.dpy)
            except Exception:
                pass
            self.dpy = None
