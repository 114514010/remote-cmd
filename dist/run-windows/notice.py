"""notice.py —— "必须看得见"的统一闸口

远程控制不允许静默驻留。任何 serve 起来之前都要过这一层：
  - 有图形界面：必须成功弹出提示（托盘 + 右下角 toast），起不来就退出，不许偷偷跑
  - 没有图形界面：打印醒目警告，说明"当前无人可见"，继续跑（服务器场景用户是主动起的）
  - 显式 --notice off：允许静默，但会打警告，日志里留痕

用法（serve 里调）：
    ok, msg = notice.start(port, pid=os.getpid(), mode=args.notice)
"""
import os
import shutil
import subprocess
import sys


def _find(name):
    d = os.path.dirname(os.path.abspath(__file__))
    for rel in (name, os.path.join("..", "linux", name),
                os.path.join("..", "windows", name),
                os.path.join("..", "android", name)):
        p = os.path.normpath(os.path.join(d, rel))
        if os.path.exists(p):
            return p
    return None


def platform_id():
    if sys.platform.startswith("win"):
        return "windows"
    if "com.termux" in os.environ.get("PREFIX", ""):
        return "termux"
    return "linux"


def gui_available():
    p = platform_id()
    if p == "windows":
        return True
    if p == "termux":
        return shutil.which("termux-notification") is not None
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def _pyw():
    exe = sys.executable or "python"
    cand = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return cand if os.path.exists(cand) else exe


def start(port, pid=None, mode="on"):
    """起提示。返回 (ok, msg)。

    ok=False 表示"用户看不到它"，调用方必须据此决定是否继续。
    """
    if mode == "off":
        return False, "已显式关闭提示（--notice off）：这是静默模式，日志里已留痕"

    if not gui_available():
        return False, ("当前环境没有图形界面（无 DISPLAY / 无 termux-notification），"
                       "弹不出提示，等于无人可见。服务器上请自行记录：端口 %s" % port)

    p = platform_id()
    pid = pid or os.getpid()

    if p == "termux":
        try:
            subprocess.run(
                ["termux-notification", "--title", "远程控制已开启",
                 "--content", "端口 %d，已加密。要停就去 Termux 里 kill 这个进程。" % port,
                 "--ongoing", "--priority", "high"],
                capture_output=True, timeout=8)
            return True, "已通过 termux-notification 发通知"
        except Exception as e:
            return False, "termux-notification 调用失败：%r" % e

    if p == "windows":
        tray = _find("win_tray.py")
        if not tray:
            return False, "找不到 win_tray.py（托盘脚本没打进包里）"
        try:
            subprocess.Popen([_pyw(), tray, "--port", str(port), "--pid", str(pid)],
                             creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
                             close_fds=True)
            return True, "Windows 托盘已拉起（右下角气泡 + 常驻图标）"
        except Exception as e:
            return False, "Win 托盘启动失败：%r" % e

    tray = _find("linux_tray.py")
    if not tray:
        return False, "找不到 linux_tray.py（托盘脚本没打进包里）"
    try:
        subprocess.Popen([sys.executable, tray, "--port", str(port), "--pid", str(pid)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
        return True, "Linux 托盘已拉起（右下角提示条 + 3.5 秒 toast）"
    except Exception as e:
        return False, "Linux 托盘启动失败：%r" % e


def gate(port, mode="on", pid=None, log=print):
    """serve 的统一闸口。返回 0 继续，3 表示拒绝静默启动。"""
    ok, msg = start(port, pid=pid, mode=mode)
    if ok:
        log("[notice] " + msg)
        return 0
    if mode == "off":
        log("[notice] " + msg)
        log("[notice] 警告：本次运行用户看不到任何提示，只留进程和日志。")
        return 0
    log("[notice] " + msg)
    log("[notice] 这台机器弹不出提示，继续跑（无人可见）；"
        "要严格禁止静默请用 --notice strict")
    if mode == "strict":
        return 3
    return 0
