"""x11screen.py —— X11 抓屏 + 脏矩形分块 + zlib 压缩（只用标准库 + 系统 libX11）

不做的事：不装 pip 包、不调 xwd/import 之类外部程序。
做法：ctypes 调 libX11 的 XGetImage 拿整屏，按 tile 切块，只压变化的块。

对外：
    s = X11Screen()            # 打不开 display 抛 ScreenError
    s.width / s.height
    raw = s.grab()             # -> bytes(w*h*3) RGB
    pkt = s.frame("light")     # -> bytes 帧包（第一帧是全量）
    w,h,rgb = decode_frame(pkt, prev_rgb)   # 主控端还原
    s.close()
"""
import ctypes
import os
import struct
import zlib

from framed import (HDR, BLK, encode_frame, decode_frame, png_bytes,  # noqa: F401
                    write_png, encode_empty, encode_rect)

ZPIXMAP = 2
ALL_PLANES = ctypes.c_ulong(-1).value


class ScreenError(RuntimeError):
    pass


class XImage(ctypes.Structure):
    _fields_ = [
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("xoffset", ctypes.c_int),
        ("format", ctypes.c_int),
        ("data", ctypes.c_void_p),
        ("byte_order", ctypes.c_int),
        ("bitmap_unit", ctypes.c_int),
        ("bitmap_bit_order", ctypes.c_int),
        ("bitmap_pad", ctypes.c_int),
        ("depth", ctypes.c_int),
        ("bytes_per_line", ctypes.c_int),
        ("bits_per_pixel", ctypes.c_int),
        ("red_mask", ctypes.c_ulong),
        ("green_mask", ctypes.c_ulong),
        ("blue_mask", ctypes.c_ulong),
        ("obdata", ctypes.c_void_p),
        ("f_destroy", ctypes.c_void_p),
        ("f2", ctypes.c_void_p),
        ("f3", ctypes.c_void_p),
        ("f4", ctypes.c_void_p),
        ("f5", ctypes.c_void_p),
        ("f6", ctypes.c_void_p),
    ]


class XRectangle(ctypes.Structure):
    _fields_ = [("x", ctypes.c_short), ("y", ctypes.c_short),
                ("width", ctypes.c_ushort), ("height", ctypes.c_ushort)]


class XDamageNotifyEvent(ctypes.Structure):
    _fields_ = [("type", ctypes.c_int),
                ("serial", ctypes.c_ulong),
                ("send_event", ctypes.c_int),
                ("display", ctypes.c_void_p),
                ("drawable", ctypes.c_ulong),
                ("level", ctypes.c_int),
                ("more", ctypes.c_int),
                ("timestamp", ctypes.c_ulong),
                ("area", XRectangle),
                ("geometry", XRectangle)]


def _lib():
    for name in ("libX11.so.6", "libX11.so", "libX11.dylib"):
        try:
            lib = ctypes.CDLL(name)
            break
        except OSError:
            continue
    else:
        raise ScreenError("找不到 libX11（X11 抓屏不可用）")
    # 必须在任何 XOpenDisplay 之前：抓屏线程和输入注入线程各有自己的连接，
    # 不声明线程安全的话 libX11 的全局状态会被踩，实测直接 SIGSEGV。
    try:
        lib.XInitThreads.restype = ctypes.c_int
        lib.XInitThreads()
    except AttributeError:
        pass
    return lib


class X11Screen:
    def __init__(self, display=None, tile=64):
        self.tile = tile
        self.lib = _lib()
        L = self.lib
        L.XOpenDisplay.restype = ctypes.c_void_p
        L.XOpenDisplay.argtypes = [ctypes.c_char_p]
        L.XCloseDisplay.argtypes = [ctypes.c_void_p]
        L.XGetImage.restype = ctypes.POINTER(XImage)
        L.XGetImage.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int,
                                ctypes.c_int, ctypes.c_uint, ctypes.c_uint,
                                ctypes.c_ulong, ctypes.c_int]
        L.XDestroyImage.argtypes = [ctypes.POINTER(XImage)]
        L.XGetGeometry.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                   ctypes.POINTER(ctypes.c_ulong),
                                   ctypes.POINTER(ctypes.c_int),
                                   ctypes.POINTER(ctypes.c_int),
                                   ctypes.POINTER(ctypes.c_uint),
                                   ctypes.POINTER(ctypes.c_uint),
                                   ctypes.POINTER(ctypes.c_uint),
                                   ctypes.POINTER(ctypes.c_uint)]

        disp = (display or os.environ.get("DISPLAY") or "").encode()
        if not disp:
            raise ScreenError("没有 DISPLAY（无头环境，Linux 桌面不可用）")
        # 关键：所有吃 Display* 的函数都必须声明 argtypes，否则 ctypes 按默认
        # c_int 传参，64 位指针会被截成 32 位，X 库解引用立刻 SIGSEGV。
        for _fn, _at, _rt in (
                ("XFlush", [ctypes.c_void_p], ctypes.c_int),
                ("XSync", [ctypes.c_void_p, ctypes.c_int], ctypes.c_int),
                ("XPending", [ctypes.c_void_p], ctypes.c_int),
                ("XNextEvent", [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int),
                ("XCloseDisplay", [ctypes.c_void_p], ctypes.c_int),
                ("XDestroyImage", [ctypes.c_void_p], ctypes.c_int)):
            try:
                _f = getattr(L, _fn)
                _f.argtypes = _at
                _f.restype = _rt
            except AttributeError:
                pass
        self.dpy = L.XOpenDisplay(disp)
        if not self.dpy:
            raise ScreenError("连不上 X display %r" % disp.decode("utf-8", "replace"))

        self.root = ctypes.c_ulong(0)
        try:
            L.XDefaultRootWindow.restype = ctypes.c_ulong
            L.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
            self.root = L.XDefaultRootWindow(self.dpy)
        except AttributeError:
            L.XRootWindow.restype = ctypes.c_ulong
            L.XRootWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
            self.root = L.XRootWindow(self.dpy, 0)

        r = ctypes.c_ulong()
        x = ctypes.c_int()
        y = ctypes.c_int()
        w = ctypes.c_uint()
        h = ctypes.c_uint()
        bw = ctypes.c_uint()
        dp = ctypes.c_uint()
        L.XGetGeometry(self.dpy, self.root, ctypes.byref(r), ctypes.byref(x),
                       ctypes.byref(y), ctypes.byref(w), ctypes.byref(h),
                       ctypes.byref(bw), ctypes.byref(dp))
        self.width, self.height = int(w.value), int(h.value)
        if self.width <= 0 or self.height <= 0:
            raise ScreenError("屏幕尺寸异常：%dx%d" % (self.width, self.height))
        self.depth = int(dp.value)
        self.prev = None
        self._fast = None
        self._dmg = None
        self._dmg_lib = None
        self.damage_event_base = -1

    # ---- 抓一帧 RGB ----
    def grab(self):
        L = self.lib
        img = L.XGetImage(self.dpy, self.root, 0, 0, self.width, self.height,
                          ALL_PLANES, ZPIXMAP)
        if not img:
            raise ScreenError("XGetImage 返回空（权限或尺寸问题）")
        try:
            im = img.contents
            bpl = im.bytes_per_line
            bpp = im.bits_per_pixel
            n = bpl * self.height
            buf = ctypes.string_at(im.data, n)
            return self._to_rgb(buf, bpl, bpp, im.red_mask, im.green_mask, im.blue_mask)
        finally:
            L.XDestroyImage(img)

    def grab_rect(self, x, y, w, h):
        """只抓一块区域（damage 驱动时用，省掉全屏传输）"""
        L = self.lib
        img = L.XGetImage(self.dpy, self.root, int(x), int(y), int(w), int(h),
                          ALL_PLANES, ZPIXMAP)
        if not img:
            raise ScreenError("XGetImage(rect) 返回空")
        try:
            im = img.contents
            buf = ctypes.string_at(im.data, im.bytes_per_line * h)
            return self._to_rgb(buf, im.bytes_per_line, im.bits_per_pixel,
                                im.red_mask, im.green_mask, im.blue_mask, w, h)
        finally:
            L.XDestroyImage(img)

    # ---- XDamage：只抓真的变了的区域 ----
    def enable_damage(self):
        if self._dmg is not None:
            return True
        try:
            D = ctypes.CDLL("libXdamage.so.1")
        except OSError:
            return False
        evb = ctypes.c_int()
        erb = ctypes.c_int()
        D.XDamageQueryExtension.argtypes = [ctypes.c_void_p,
                                            ctypes.POINTER(ctypes.c_int),
                                            ctypes.POINTER(ctypes.c_int)]
        D.XDamageQueryExtension.restype = ctypes.c_int
        if not D.XDamageQueryExtension(self.dpy, ctypes.byref(evb), ctypes.byref(erb)):
            return False
        D.XDamageCreate.restype = ctypes.c_ulong
        D.XDamageCreate.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int]
        D.XDamageSubtract.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                      ctypes.c_void_p, ctypes.c_void_p]
        D.XDamageDestroy.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        dmg = D.XDamageCreate(self.dpy, self.root, 1)  # DeltaRectangles
        if not dmg:
            return False
        self._dmg_lib = D
        self._dmg = dmg
        self.damage_event_base = evb.value
        self.lib.XFlush(self.dpy)
        return True

    def damage_rects(self):
        """把队列里的 damage 事件取出，返回脏矩形列表（同时清掉 damage）"""
        if not self._dmg:
            return []
        ev = ctypes.create_string_buffer(192)
        rects = []
        n = 0
        self.lib.XFlush(self.dpy)
        while self.lib.XPending(self.dpy) > 0 and n < 512:
            self.lib.XNextEvent(self.dpy, ev)
            n += 1
            et = ctypes.cast(ev, ctypes.POINTER(ctypes.c_int)).contents.value
            if et == self.damage_event_base:
                e = ctypes.cast(ev, ctypes.POINTER(XDamageNotifyEvent)).contents
                if e.geometry.width > 0 and e.geometry.height > 0:
                    rects.append((e.geometry.x, e.geometry.y,
                                  e.geometry.width, e.geometry.height))
        if rects:
            self._dmg_lib.XDamageSubtract(self.dpy, self._dmg, None, None)
            self.lib.XFlush(self.dpy)
        return rects

    def frame_damage(self, quality="light"):
        """damage 驱动的增量帧：只抓脏区。没有 damage 扩展就退回全屏差分。"""
        if self._dmg is None and not self.enable_damage():
            return self.frame(quality)
        if self.prev is None:
            self.damage_rects()
            return self.frame(quality)
        rects = self.damage_rects()
        if not rects:
            return encode_empty(self.width, self.height)
        x0 = max(0, min(r[0] for r in rects))
        y0 = max(0, min(r[1] for r in rects))
        x1 = min(self.width, max(r[0] + r[2] for r in rects))
        y1 = min(self.height, max(r[1] + r[3] for r in rects))
        bw, bh = x1 - x0, y1 - y0
        if bw <= 0 or bh <= 0:
            return encode_empty(self.width, self.height)
        chunk = self.grab_rect(x0, y0, bw, bh)
        for row in range(bh):
            dst = ((y0 + row) * self.width + x0) * 3
            self.prev[dst:dst + bw * 3] = chunk[row * bw * 3:(row + 1) * bw * 3]
        return encode_rect(self.width, self.height, x0, y0, bw, bh, chunk, quality)

    def _to_rgb(self, buf, bpl, bpp, rm, gm, bm, w=None, h=None):
        w = w or self.width
        h = h or self.height
        key = (bpp, rm, gm, bm, bpl)
        if key != self._fast:
            self._fast = key
            self._std_masks = (rm, gm, bm) == (0xFF0000, 0xFF00, 0xFF)
        if self._std_masks and bpp == 32 and bpl == w * 4:
            src = buf
            out = bytearray(w * h * 3)
            out[0::3] = src[2::4]
            out[1::3] = src[1::4]
            out[2::3] = src[0::4]
            return bytes(out)
        if self._std_masks and bpp == 24 and bpl == w * 3:
            return buf
        return self._to_rgb_slow(buf, bpl, bpp, rm, gm, bm)

    def _to_rgb_slow(self, buf, bpl, bpp, rm, gm, bm):
        w, h = self.width, self.height
        step = max(1, bpp // 8)

        def shift_of(m):
            s = 0
            while m and not (m >> s) & 1:
                s += 1
            return s, (m >> s) if m else 0

        rs, rmax = shift_of(rm)
        gs, gmax = shift_of(gm)
        bs, bmax = shift_of(bm)
        out = bytearray(w * h * 3)
        o = 0
        for y in range(h):
            base = y * bpl
            for x in range(w):
                p = base + x * step
                v = int.from_bytes(buf[p:p + step], "little")
                out[o] = ((v & rm) >> rs) * 255 // (rmax or 1)
                out[o + 1] = ((v & gm) >> gs) * 255 // (gmax or 1)
                out[o + 2] = ((v & bm) >> bs) * 255 // (bmax or 1)
                o += 3
        return bytes(out)

    # ---- 分块差分编码 ----
    def frame(self, quality="light"):
        rgb = self.grab()
        pkt = encode_frame(self.width, self.height, self.tile, rgb, self.prev, quality)
        self.prev = bytearray(rgb)   # damage 模式要往里写脏区，必须是可变的
        return pkt

    def close(self):
        if getattr(self, "dpy", None):
            try:
                if self._dmg:
                    self._dmg_lib.XDamageDestroy(self.dpy, self._dmg)
                    self._dmg = None
            except Exception:
                pass
            try:
                self.lib.XCloseDisplay(self.dpy)
            except Exception:
                pass
            self.dpy = None
