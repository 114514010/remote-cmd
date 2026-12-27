"""Android / Termux 剪贴板取词：调 termux-clipboard-get。

linux/memo_core.grab_words() 在 PREFIX 含 "com.termux" 时 import 本模块，
只调 clipboard_text()。

前置：`pkg install termux-api`，并在 Android 系统里装 Termux:API 应用。
只装命令行工具、不装那个应用的话，命令在但调用会失败。
"""

import shutil
import subprocess

_EXE = "termux-clipboard-get"
_TIMEOUT = 5


def clipboard_text():
    """返回剪贴板纯文本；剪贴板为空时返回 ""。"""
    exe = shutil.which(_EXE)
    if not exe:
        raise RuntimeError(
            "找不到 %s —— Android 侧要先 `pkg install termux-api`，"
            "并在系统里装 Termux:API 应用" % _EXE
        )

    try:
        r = subprocess.run([exe], capture_output=True, timeout=_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError("%s 超时（%d 秒）" % (_EXE, _TIMEOUT))
    except OSError as e:
        raise RuntimeError("调用 %s 失败：%s" % (_EXE, e))

    if r.returncode != 0:
        msg = r.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(
            "%s 失败（退出码 %d）%s"
            % (_EXE, r.returncode, ("：" + msg) if msg else "")
        )

    # termux-clipboard-get 会在末尾补一个换行，只削掉这一个，
    # 不用 rstrip 是因为那会吃掉用户剪贴板里本来有的空行。
    out = r.stdout.decode("utf-8", "replace")
    if out.endswith("\r\n"):
        out = out[:-2]
    elif out.endswith("\n"):
        out = out[:-1]
    return out
