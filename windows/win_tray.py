"""win_tray.py —— Windows 端的"看得见"：右下角气泡 + 常驼托盘图标 + 右键菜单

远程控制不允许静默。win_agent.py serve 起来时会拉起这个进程：
  1. 托盘区出现图标（提示文字带端口）
  2. 立刻弹一个气泡：远程控制已开启 + 端口 + 怎么停
  3. 右键菜单：状态 / 停止服务（杀 serve 的 pid）/ 退出

纯 ctypes 调 Win32（shell32/user32），不装任何 pip 包。
在 Linux/macOS 上 import 会直接失败，这是故意的——它只属于 Windows 包。
"""
import argparse
import ctypes
import os
import signal
import sys

if not sys.platform.startswith("win"):
    raise SystemExit("win_tray.py 只能在 Windows 上跑（当前 %s）" % sys.platform)

from ctypes import wintypes as W

user32 = ctypes.WinDLL("user32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_TRAYICON = 0x0400 + 1
WM_RBUTTONUP = 0x0205
WM_LBUTTONUP = 0x0202

NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 0x1, 0x2, 0x4, 0x10
NIIF_INFO, NIIF_USER = 0x1, 0x4
MF_STRING, MF_SEPARATOR, MF_GRAYED = 0x0, 0x800, 0x1
TPM_LEFTALIGN, TPM_RIGHTBUTTON = 0x0, 0x2
IDI_APPLICATION = 32512
CS_VREDRAW, CS_HREDRAW = 0x1, 0x2
WS_OVERLAPPED = 0x0


class GUID(ctypes.Structure):
    _fields_ = [("Data1", W.DWORD), ("Data2", W.WORD), ("Data3", W.WORD),
                ("Data4", ctypes.c_ubyte * 8)]


class NOTIFYICONDATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", W.DWORD),
        ("hWnd", W.HWND),
        ("uID", W.UINT),
        ("uFlags", W.UINT),
        ("uCallbackMessage", W.UINT),
        ("hIcon", W.HICON),
        ("szTip", W.WCHAR * 128),
        ("dwState", W.DWORD),
        ("dwStateMask", W.DWORD),
        ("szInfo", W.WCHAR * 256),
        ("uVersion", W.UINT),
        ("szInfoTitle", W.WCHAR * 64),
        ("dwInfoFlags", W.DWORD),
        ("guidItem", GUID),
        ("hBalloonIcon", W.HICON),
    ]


WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, W.HWND, W.UINT, W.WPARAM, W.LPARAM)


class WNDCLASSEX(ctypes.Structure):
    _fields_ = [("cbSize", W.UINT), ("style", W.UINT), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", W.HINSTANCE), ("hIcon", W.HICON),
                ("hCursor", W.HANDLE), ("hbrBackground", W.HBRUSH),
                ("lpszMenuName", W.LPCWSTR), ("lpszClassName", W.LPCWSTR),
                ("hIconSm", W.HICON)]


user32.DefWindowProcW.restype = ctypes.c_ssize_t
user32.CreateWindowExW.restype = W.HWND
user32.LoadIconW.restype = W.HICON
shell32.Shell_NotifyIconW.argtypes = [W.DWORD, ctypes.POINTER(NOTIFYICONDATA)]


class Tray:
    def __init__(self, port, pid=None, host="127.0.0.1", title="remote-cmd 远程控制"):
        self.port, self.pid, self.host = port, pid, host
        self.title = title
        self.alive = True
        self.nid = NOTIFYICONDATA()
        self._wndproc = WNDPROC(self._on_msg)
        self.hwnd = self._create_window()
        self.hicon = user32.LoadIconW(None, ctypes.c_wchar_p(IDI_APPLICATION))
        self._add_icon()
        self._balloon("远程控制已开启",
                      "%s:%d 已加密。右键图标可以停止。" % (host, port))

    # ---------- 窗口 ----------
    def _create_window(self):
        hinst = kernel32.GetModuleHandleW(None)
        cls = "RemoteCmdTrayWnd"
        wc = WNDCLASSEX()
        wc.cbSize = ctypes.sizeof(WNDCLASSEX)
        wc.style = CS_VREDRAW | CS_HREDRAW
        wc.lpfnWndProc = self._wndproc
        wc.hInstance = hinst
        wc.hIcon = user32.LoadIconW(None, ctypes.c_wchar_p(IDI_APPLICATION))
        wc.lpszClassName = cls
        user32.RegisterClassExW(ctypes.byref(wc))
        return user32.CreateWindowExW(0, cls, "remote-cmd", WS_OVERLAPPED,
                                      0, 0, 0, 0, None, None, hinst, None)

    # ---------- 托盘 ----------
    def _add_icon(self):
        n = self.nid
        n.cbSize = ctypes.sizeof(NOTIFYICONDATA)
        n.hWnd = self.hwnd
        n.uID = 1
        n.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        n.uCallbackMessage = WM_TRAYICON
        n.hIcon = self.hicon
        n.szTip = ("remote-cmd 远程控制已开启  端口 %d" % self.port)[:127]
        if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(n)):
            print("[win-tray] 托盘图标添加失败（explorer 没起来？）", file=sys.stderr)
            return False
        return True

    def _balloon(self, title, body):
        n = self.nid
        n.uFlags |= NIF_INFO
        n.szInfoTitle = title[:63]
        n.szInfo = body[:255]
        n.dwInfoFlags = NIIF_INFO
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(n))

    def _remove_icon(self):
        try:
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self.nid))
        except Exception:
            pass

    # ---------- 菜单 ----------
    def _menu(self):
        m = user32.CreatePopupMenu()
        user32.AppendMenuW(m, MF_GRAYED, 100,
                           ("状态：运行中  端口 %d" % self.port))
        user32.AppendMenuW(m, MF_GRAYED, 101,
                           ("对端：%s:%d" % (self.host, self.port)))
        user32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(m, MF_STRING, 1, "停止远程控制")
        user32.AppendMenuW(m, MF_STRING, 2, "只关掉这个托盘图标（服务继续跑）")
        x, y = W.POINT(), W.POINT()
        user32.GetCursorPos(ctypes.byref(x))
        user32.SetForegroundWindow(self.hwnd)
        cmd = user32.TrackPopupMenu(m, TPM_LEFTALIGN | TPM_RIGHTBUTTON,
                                    x.x, x.y, 0, self.hwnd, None)
        user32.PostMessageW(self.hwnd, 0, 0, 0)
        user32.DestroyMenu(m)
        if cmd == 1:
            self.stop()
        elif cmd == 2:
            self.quit()

    def stop(self):
        if self.pid:
            try:
                os.kill(int(self.pid), signal.SIGTERM)
            except Exception:
                # Windows 上 os.kill 只对同进程组可靠，兜底走 TerminateProcess
                h = kernel32.OpenProcess(0x0001, False, int(self.pid))
                if h:
                    kernel32.TerminateProcess(h, 1)
                    kernel32.CloseHandle(h)
        self._balloon("已停止", "remote-cmd 服务已结束，托盘即将退出。")
        user32.SetTimer(self.hwnd, 1, 1200, None)

    def quit(self):
        self.alive = False
        self._remove_icon()
        user32.DestroyWindow(self.hwnd)
        user32.PostQuitMessage(0)

    # ---------- 消息 ----------
    def _on_msg(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAYICON:
            if lparam == WM_RBUTTONUP:
                self._menu()
            elif lparam == WM_LBUTTONUP:
                self._balloon("remote-cmd 正在运行",
                              "端口 %d，右键图标可以停止。" % self.port)
            return 0
        if msg == 0x0113:      # WM_TIMER
            self.quit()
            return 0
        if msg == WM_DESTROY:
            self._remove_icon()
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def run(self):
        m = W.MSG()
        while self.alive and user32.GetMessageW(ctypes.byref(m), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(m))
            user32.DispatchMessageW(ctypes.byref(m))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=7950)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--pid", type=int, default=0)
    a = ap.parse_args()
    Tray(a.port, a.pid or None, a.host).run()
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
