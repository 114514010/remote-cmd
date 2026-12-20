"""win_screen.py —— Windows 抓屏后端（GDI BitBlt + 32bpp DIBSection + 脏块差分）

在 Linux 上不能运行（没有 user32/gdi32），所以文件里带 `--check`：
    Windows 上   python win_screen.py --check     → 真抓一帧、真测耗时
    其它平台     python win_screen.py --check     → 明确打印"非 Windows，跳过"

对外接口与 X11Screen 一致（width/height/grab/grab_rect/frame/frame_damage/close/prev），
编码复用 framed.encode_frame（跟平台无关），所以协议层不用改。

多显示器：按 EnumDisplayMonitors 枚举，grab() 抓虚拟桌面整体（GetSystemMetrics
SM_XVIRTUALSCREEN 等），坐标偏移会被客户端按缩放还原。
"""
import ctypes
import os
import sys

try:
    from ctypes import wintypes
except Exception:      # 非 Windows
    wintypes = None

S_OK = 0
SRCCOPY = 0x00CC0020
CAPTUREBLT = 0x40000000
DIB_RGB_COLORS = 0
BI_RGB = 0
SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN = 76, 77
SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN = 78, 79


class WinError(RuntimeError):
    pass


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [("biSize", ctypes.c_uint32), ("biWidth", ctypes.c_int32),
                ("biHeight", ctypes.c_int32), ("biPlanes", ctypes.c_uint16),
                ("biBitCount", ctypes.c_uint16), ("biCompression", ctypes.c_uint32),
                ("biSizeImage", ctypes.c_uint32), ("biXPelsPerMeter", ctypes.c_int32),
                ("biYPelsPerMeter", ctypes.c_int32), ("biClrUsed", ctypes.c_uint32),
                ("biClrImportant", ctypes.c_uint32)]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", ctypes.c_uint32 * 3)]


def _load():
    if not sys.platform.startswith("win"):
        raise WinError("非 Windows 平台（%s），win_screen 不可用" % sys.platform)
    u = ctypes.WinDLL("user32", use_last_error=True)
    g = ctypes.WinDLL("gdi32", use_last_error=True)
    u.GetDC.restype = wintypes.HDC
    u.GetDC.argtypes = [wintypes.HWND]
    u.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
    u.GetSystemMetrics.restype = ctypes.c_int
    u.GetSystemMetrics.argtypes = [ctypes.c_int]
    u.SetProcessDPIAware.restype = wintypes.BOOL
    g.CreateCompatibleDC.restype = wintypes.HDC
    g.CreateCompatibleDC.argtypes = [wintypes.HDC]
    g.CreateDIBSection.restype = wintypes.HBITMAP
    g.CreateDIBSection.argtypes = [wintypes.HDC, ctypes.POINTER(BITMAPINFO),
                                   wintypes.UINT, ctypes.POINTER(ctypes.c_void_p),
                                   wintypes.HANDLE, wintypes.DWORD]
    g.SelectObject.restype = wintypes.HGDIOBJ
    g.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
    g.BitBlt.restype = wintypes.BOOL
    g.BitBlt.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                         ctypes.c_int, wintypes.HDC, ctypes.c_int, ctypes.c_int,
                         wintypes.DWORD]
    g.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    g.DeleteDC.argtypes = [wintypes.HDC]
    return u, g


class WinScreen:
    name = "WinGDI"

    def __init__(self, tile=64, all_monitors=True):
        self.tile = tile
        self.prev = None
        self._damage = False
        self.u, self.g = _load()
        try:
            self.u.SetProcessDPIAware()      # 避免 125% 缩放下抓到缩略图
        except Exception:
            pass
        if all_monitors:
            self.x0 = self.u.GetSystemMetrics(SM_XVIRTUALSCREEN)
            self.y0 = self.u.GetSystemMetrics(SM_YVIRTUALSCREEN)
            self.width = self.u.GetSystemMetrics(SM_CXVIRTUALSCREEN)
            self.height = self.u.GetSystemMetrics(SM_CYVIRTUALSCREEN)
        else:
            self.x0 = self.y0 = 0
            self.width = self.u.GetSystemMetrics(0)
            self.height = self.u.GetSystemMetrics(1)
        if self.width <= 0 or self.height <= 0:
            raise WinError("拿不到屏幕尺寸（会话是锁屏/服务会话？）")
        self.screen_dc = self.u.GetDC(None)
        if not self.screen_dc:
            raise WinError("GetDC 失败")
        self.mem_dc = self.g.CreateCompatibleDC(self.screen_dc)
        self.bmi = BITMAPINFO()
        h = self.bmi.bmiHeader
        h.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        h.biWidth = self.width
        h.biHeight = -self.height        # 负数 = 自上而下，省一次翻转
        h.biPlanes = 1
        h.biBitCount = 32
        h.biCompression = BI_RGB
        self.bits = ctypes.c_void_p()
        self.dib = self.g.CreateDIBSection(self.screen_dc, ctypes.byref(self.bmi),
                                           DIB_RGB_COLORS, ctypes.byref(self.bits),
                                           None, 0)
        if not self.dib or not self.bits:
            raise WinError("CreateDIBSection 失败")
        self.old = self.g.SelectObject(self.mem_dc, self.dib)
        self.stride = self.width * 4

    # ---- 抓一帧 ----
    def _blit(self):
        ok = self.g.BitBlt(self.mem_dc, 0, 0, self.width, self.height,
                           self.screen_dc, self.x0, self.y0, SRCCOPY | CAPTUREBLT)
        if not ok:
            raise WinError("BitBlt 失败（err=%d）" % ctypes.get_last_error())

    def grab(self):
        self._blit()
        buf = ctypes.string_at(self.bits, self.stride * self.height)
        return _bgra_to_rgb(buf, self.width, self.height, self.stride)

    def grab_rect(self, x, y, w, h):
        self._blit()
        buf = ctypes.string_at(self.bits, self.stride * self.height)
        rgb = _bgra_to_rgb(buf, self.width, self.height, self.stride)
        # 裁出子区域
        out = bytearray(w * h * 3)
        for row in range(h):
            s = ((y + row) * self.width + x) * 3
            out[row * w * 3:(row + 1) * w * 3] = rgb[s:s + w * 3]
        return bytes(out)

    # ---- 帧包（复用 X11 的编码器） ----
    def frame(self, quality="light"):
        import framed
        rgb = self.grab()
        pkt = framed.encode_frame(self.width, self.height, self.tile, rgb, self.prev, quality)
        self.prev = bytearray(rgb)
        return pkt

    def frame_damage(self, quality="light"):
        # GDI 没有对应 XDamage 的接口；逐帧差分已经能压到很小，这里直接走全屏差分
        return self.frame(quality)

    def enable_damage(self):
        return False

    def monitors(self):
        """EnumDisplayMonitors 拿各屏矩形（客户端做多屏时用）。"""
        if not hasattr(self.u, "EnumDisplayMonitors"):
            return []
        import ctypes.wintypes as wt
        out = []

        class RECT(ctypes.Structure):
            _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                        ("right", ctypes.c_long), ("bottom", ctypes.c_long)]

        MONITORENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                                             ctypes.POINTER(RECT), ctypes.c_double)

        def cb(hmon, hdc, lprc, data):
            r = lprc.contents
            out.append({"hmon": hmon, "x": r.left, "y": r.top,
                        "w": r.right - r.left, "h": r.bottom - r.top})
            return 1

        self.u.EnumDisplayMonitors(None, None, MONITORENUMPROC(cb), 0)
        return out

    def close(self):
        try:
            self.g.SelectObject(self.mem_dc, self.old)
            self.g.DeleteObject(self.dib)
            self.g.DeleteDC(self.mem_dc)
            self.u.ReleaseDC(None, self.screen_dc)
        except Exception:
            pass


def _bgra_to_rgb(buf, w, h, stride):
    """BGRA -> RGB。用切片按行做，比逐像素快一个数量级。"""
    out = bytearray(w * h * 3)
    for y in range(h):
        row = buf[y * stride:y * stride + w * 4]
        b = row[0::4]
        g = row[1::4]
        r = row[2::4]
        o = y * w * 3
        out[o:o + w * 3:3] = r
        out[o + 1:o + w * 3:3] = g
        out[o + 2:o + w * 3:3] = b
    return bytes(out)


def check():
    if not sys.platform.startswith("win"):
        print("非 Windows 平台（%s）—— win_screen 未在本机运行，跳过实测。" % sys.platform)
        print("在 Windows 上执行同一命令会真抓一帧并打印尺寸与耗时。")
        return 2
    import time
    t0 = time.time()
    s = WinScreen()
    t1 = time.time()
    rgb = s.grab()
    t2 = time.time()
    pkt = s.frame()
    t3 = time.time()
    print("屏幕 %dx%d（虚拟桌面 %d,%d）" % (s.width, s.height, s.x0, s.y0))
    print("初始化 %.1f ms / 抓一帧 %.1f ms / 编码 %.1f ms"
          % ((t1 - t0) * 1000, (t2 - t1) * 1000, (t3 - t2) * 1000))
    print("RGB %d B / 帧包 %d B / 显示器 %s" % (len(rgb), len(pkt), s.monitors()))
    s.close()
    return 0


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(check())
    print(__doc__)
