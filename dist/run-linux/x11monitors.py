"""x11monitors.py —— 用 RandR 枚举显示器（多屏）

    ms = monitors()          # [(name, x, y, w, h, primary), ...]
    ms = monitors(dpy)

拿不到 RandR 时退回"整块屏幕当一个显示器"，不会让调用方炸。
"""
import ctypes

import x11screen


class XRRMonitorInfo(ctypes.Structure):
    _fields_ = [
        ("name", ctypes.c_ulong),
        ("primary", ctypes.c_int),
        ("automatic", ctypes.c_int),
        ("noutput", ctypes.c_int),
        ("x", ctypes.c_int),
        ("y", ctypes.c_int),
        ("width", ctypes.c_int),
        ("height", ctypes.c_int),
        ("mwidth", ctypes.c_int),
        ("mheight", ctypes.c_int),
        ("outputs", ctypes.POINTER(ctypes.c_ulong)),
    ]


def monitors(display=None, active_only=True):
    try:
        X = ctypes.CDLL("libX11.so.6")
        R = ctypes.CDLL("libXrandr.so.2")
    except OSError:
        return _fallback(display)
    X.XOpenDisplay.restype = ctypes.c_void_p
    X.XOpenDisplay.argtypes = [ctypes.c_char_p]
    import os
    dpy = X.XOpenDisplay((display or os.environ.get("DISPLAY") or "").encode())
    if not dpy:
        return []
    try:
        X.XDefaultRootWindow.restype = ctypes.c_ulong
        X.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
        root = X.XDefaultRootWindow(dpy)
        R.XRRGetMonitors.restype = ctypes.POINTER(XRRMonitorInfo)
        R.XRRGetMonitors.argtypes = [ctypes.c_void_p, ctypes.c_ulong,
                                     ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
        n = ctypes.c_int(0)
        p = R.XRRGetMonitors(dpy, root, 1 if active_only else 0, ctypes.byref(n))
        if not p or n.value <= 0:
            return _fallback(display)
        out = []
        for i in range(n.value):
            m = p[i]
            out.append(("mon%d" % i, m.x, m.y, m.width, m.height, bool(m.primary)))
        return out
    except Exception:
        return _fallback(display)
    finally:
        try:
            X.XCloseDisplay(dpy)
        except Exception:
            pass


def _fallback(display=None):
    try:
        s = x11screen.X11Screen(display)
        info = [("screen", 0, 0, s.width, s.height, True)]
        s.close()
        return info
    except Exception:
        return []


if __name__ == "__main__":
    for m in monitors():
        print("%-6s %5d,%-5d %dx%d  primary=%s" % m)
