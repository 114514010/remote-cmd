"""Windows 剪贴板取词：ctypes 调 user32，纯标准库。

linux/memo_core.grab_words() 在 sys.platform 以 "win" 开头时 import 本模块，
只调 clipboard_text()。别的平台不会加载它。
"""

import ctypes
from ctypes import wintypes

CF_UNICODETEXT = 13

_u32 = ctypes.WinDLL("user32", use_last_error=True)
_k32 = ctypes.WinDLL("kernel32", use_last_error=True)

# 不设 restype/argtypes 的话 64 位下 HANDLE 会按 int 截断，得到无效指针。
_u32.OpenClipboard.argtypes = [wintypes.HWND]
_u32.OpenClipboard.restype = wintypes.BOOL
_u32.CloseClipboard.argtypes = []
_u32.CloseClipboard.restype = wintypes.BOOL
_u32.GetClipboardData.argtypes = [wintypes.UINT]
_u32.GetClipboardData.restype = wintypes.HANDLE
_u32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
_u32.IsClipboardFormatAvailable.restype = wintypes.BOOL

_k32.GlobalLock.argtypes = [wintypes.HGLOBAL]
_k32.GlobalLock.restype = wintypes.LPVOID
_k32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
_k32.GlobalUnlock.restype = wintypes.BOOL
_k32.Sleep.argtypes = [wintypes.DWORD]
_k32.Sleep.restype = None


def clipboard_text():
    """返回剪贴板里的纯文本；剪贴板为空或没有文本格式时返回 ""。

    OpenClipboard 被别的程序占住是常态（输入法、剪贴板管理器都会抢），
    所以在抛错前会重试 5 次、每次隔 20ms。
    """
    for _ in range(5):
        if _u32.OpenClipboard(None):
            break
        _k32.Sleep(20)
    else:
        raise RuntimeError(
            "打不开剪贴板（错误码 %d）——通常是别的程序正占着，稍后再试"
            % ctypes.get_last_error()
        )

    try:
        if not _u32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return ""
        handle = _u32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return ""
        ptr = _k32.GlobalLock(handle)
        if not ptr:
            raise RuntimeError(
                "GlobalLock 失败（错误码 %d）" % ctypes.get_last_error()
            )
        try:
            return ctypes.wstring_at(ptr)
        finally:
            _k32.GlobalUnlock(handle)
    finally:
        _u32.CloseClipboard()
