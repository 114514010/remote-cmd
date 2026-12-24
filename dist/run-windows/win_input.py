"""win_input.py —— Windows 输入注入（SendInput，注入进系统输入流而不是伪造窗口消息）

接口与 X11Input 一致：move(x,y) / button(btn,down) / key(name,down) / key_sym(vk,down) /
tap(name) / scroll(dy) / pos() / close()

    Windows 上   python win_input.py --check    真移动鼠标并回读坐标
    其它平台     python win_input.py --check    明确跳过

注意：Windows 有 UIPI 保护——普通权限进程给管理员窗口发输入会被静默丢弃。
要控提权窗口，本程序本身也得提权跑。
"""
import ctypes
import sys

try:
    from ctypes import wintypes
except Exception:
    wintypes = None

INPUT_MOUSE = 0
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004
MOUSEEVENTF_MOVE = 0x0001
MOUSEEVENTF_LEFTDOWN = 0x0002
MOUSEEVENTF_LEFTUP = 0x0004
MOUSEEVENTF_RIGHTDOWN = 0x0008
MOUSEEVENTF_RIGHTUP = 0x0010
MOUSEEVENTF_MIDDLEDOWN = 0x0020
MOUSEEVENTF_MIDDLEUP = 0x0040
MOUSEEVENTF_WHEEL = 0x0800
MOUSEEVENTF_HWHEEL = 0x1000
MOUSEEVENTF_ABSOLUTE = 0x8000
MOUSEEVENTF_VIRTUALDESK = 0x4000
SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN = 78, 79


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", ctypes.c_long), ("dy", ctypes.c_long),
                ("mouseData", ctypes.c_uint32), ("dwFlags", ctypes.c_uint32),
                ("time", ctypes.c_uint32), ("dwExtraInfo", ctypes.c_void_p)]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", ctypes.c_uint16), ("wScan", ctypes.c_uint16),
                ("dwFlags", ctypes.c_uint32), ("time", ctypes.c_uint32),
                ("dwExtraInfo", ctypes.c_void_p)]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", ctypes.c_uint32), ("wParamL", ctypes.c_uint16),
                ("wParamH", ctypes.c_uint16)]


class _U(ctypes.Union):
    _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("u", _U)]


# 名字 -> 虚拟键码（常用子集，够远程输入用）
VK = {
    "return": 0x0D, "enter": 0x0D, "tab": 0x09, "escape": 0x1B, "esc": 0x1B,
    "space": 0x20, "backspace": 0x08, "delete": 0x2E, "insert": 0x2D,
    "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22,
    "left": 0x25, "up": 0x26, "right": 0x27, "down": 0x28,
    "shift_l": 0xA0, "shift_r": 0xA1, "control_l": 0xA2, "control_r": 0xA3,
    "alt_l": 0xA4, "alt_r": 0xA5, "super_l": 0x5B, "caps_lock": 0x14,
    "f1": 0x70, "f2": 0x71, "f3": 0x72, "f4": 0x73, "f5": 0x74, "f6": 0x75,
    "f7": 0x76, "f8": 0x77, "f9": 0x78, "f10": 0x79, "f11": 0x7A, "f12": 0x7B,
}


def _load():
    if not sys.platform.startswith("win"):
        raise OSError("非 Windows 平台（%s）" % sys.platform)
    u = ctypes.WinDLL("user32", use_last_error=True)
    u.SendInput.restype = ctypes.c_uint32
    u.SendInput.argtypes = [ctypes.c_uint32, ctypes.POINTER(INPUT), ctypes.c_int]
    u.GetSystemMetrics.restype = ctypes.c_int
    u.GetSystemMetrics.argtypes = [ctypes.c_int]
    u.GetCursorPos.argtypes = [ctypes.POINTER(ctypes.c_long * 2)]
    u.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
    return u


class WinInput:
    name = "SendInput"

    def __init__(self):
        self.u = _load()
        self.vw = self.u.GetSystemMetrics(SM_CXVIRTUALSCREEN) or 1920
        self.vh = self.u.GetSystemMetrics(SM_CYVIRTUALSCREEN) or 1080
        self._held = set()

    def _send(self, *inputs):
        n = len(inputs)
        arr = (INPUT * n)(*inputs)
        r = self.u.SendInput(n, arr, ctypes.sizeof(INPUT))
        if r != n:
            raise OSError("SendInput 只送出 %d/%d（目标窗口权限更高？）err=%d"
                          % (r, n, ctypes.get_last_error()))

    # ---- 鼠标 ----
    def _abs(self, x, y):
        ax = int(x * 65535 / max(self.vw - 1, 1))
        ay = int(y * 65535 / max(self.vh - 1, 1))
        return ax, ay

    def move(self, x, y):
        ax, ay = self._abs(x, y)
        i = INPUT(type=INPUT_MOUSE)
        i.u.mi = MOUSEINPUT(ax, ay, 0,
                            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK, 0, 0)
        self._send(i)

    def button(self, btn, down):
        flag = {1: (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP),
                2: (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP),
                3: (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP)}.get(int(btn))
        if not flag:
            return
        i = INPUT(type=INPUT_MOUSE)
        i.u.mi = MOUSEINPUT(0, 0, 0, flag[0] if down else flag[1], 0, 0)
        self._send(i)

    def scroll(self, dy):
        i = INPUT(type=INPUT_MOUSE)
        i.u.mi = MOUSEINPUT(0, 0, ctypes.c_uint32(int(dy) * 120).value,
                            MOUSEEVENTF_WHEEL, 0, 0)
        self._send(i)

    def pos(self):
        p = (ctypes.c_long * 2)()
        self.u.GetCursorPos(p)
        return (p[0], p[1])

    # ---- 键盘 ----
    def key_sym(self, vk, down=True):
        i = INPUT(type=INPUT_KEYBOARD)
        i.u.ki = KEYBDINPUT(int(vk) & 0xFFFF, 0,
                            0 if down else KEYEVENTF_KEYUP, 0, 0)
        self._send(i)

    def key(self, name, down=True):
        low = (name or "").lower()
        vk = VK.get(low)
        if vk:
            self.key_sym(vk, down)
            return
        # 普通字符走 UNICODE 注入，不受键盘布局影响
        if len(name) == 1:
            code = ord(name)
            i = INPUT(type=INPUT_KEYBOARD)
            i.u.ki = KEYBDINPUT(0, code, KEYEVENTF_UNICODE | (0 if down else KEYEVENTF_KEYUP), 0, 0)
            self._send(i)
            return
        raise ValueError("不认识的键：%r" % name)

    def tap(self, name):
        self.key(name, True)
        self.key(name, False)

    def close(self):
        pass


def check():
    if not sys.platform.startswith("win"):
        print("非 Windows 平台（%s）—— win_input 未在本机运行，跳过实测。" % sys.platform)
        return 2
    import time
    w = WinInput()
    print("虚拟桌面 %dx%d，INPUT 结构 %d 字节" % (w.vw, w.vh, ctypes.sizeof(INPUT)))
    before = w.pos()
    w.move(400, 300)
    time.sleep(0.15)
    after = w.pos()
    print("移动 (400,300) → 光标 %s（之前 %s）%s"
          % (after, before, "命中" if abs(after[0] - 400) < 3 and abs(after[1] - 300) < 3 else "未命中"))
    w.close()
    return 0


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(check())
    print(__doc__)
