"""autostart.py —— 开机自启动注册（三端统一入口）

设计前提：**远程控制不允许静默驻留**。
所以这里只负责"开机把它拉起来"，拉起之后必须由 notice/tray 弹出可见提示，
用户能在托盘/通知栏看到它、能一键停掉。不提供"隐藏启动"选项。

用法：
    python3 autostart.py install --script /opt/remote-cmd/rdlink.py \
            --port 7950 --token-file ~/.rc-token
    python3 autostart.py status
    python3 autostart.py show          # 打印将要写入的内容（不落盘）
    python3 autostart.py remove

落盘位置：
    Windows   HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run
    Linux     ~/.config/autostart/remote-cmd.desktop
    Termux    ~/.termux/boot/remote-cmd.sh    （需要 termux-boot 插件）
    APK 壳    见 android/README.md，需要在 AndroidManifest 里声明
              RECEIVE_BOOT_COMPLETED + 一个开机 Receiver，并在通知栏常驻一条通知

注意：`install` 只是让系统开机拉起进程；"可见"由 --notice 负责，
两者必须一起用，单装 autostart 不装 notice 等于偷偷跑，这里会拒绝。
"""
import argparse
import os
import shutil
import subprocess
import sys

NAME = "remote-cmd"
TITLE = "remote-cmd 远程控制"


class AutoStartError(RuntimeError):
    pass


def platform_id():
    if sys.platform.startswith("win"):
        return "windows"
    if "com.termux" in os.environ.get("PREFIX", ""):
        return "termux"
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform


def _home(*parts):
    return os.path.join(os.path.expanduser("~"), *parts)


def _pyw():
    """Windows 下优先用 pythonw.exe，避免开机时闪一个黑框。"""
    exe = sys.executable or "python"
    cand = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return cand if os.path.exists(cand) else exe


def build_command(script, port=7950, token_file="", extra=None):
    """拼出开机要执行的那条命令。--notice 强制带上，这是可见性保证。"""
    script = os.path.abspath(script)
    if sys.platform.startswith("win"):
        py = _pyw()
    else:
        py = sys.executable or "python3"
    argv = [py, script, "serve", "--port", str(port), "--notice"]
    if token_file:
        argv += ["--token-file", os.path.abspath(os.path.expanduser(token_file))]
    for e in (extra or []):
        argv.append(e)
    return argv


def _quote_win(argv):
    out = []
    for a in argv:
        out.append('"%s"' % a if " " in a else a)
    return " ".join(out)


# ---------------------------------------------------------------- 各平台
def _win_key():
    import winreg
    return (winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run")


def install_windows(argv, name=NAME):
    import winreg
    key, path = _win_key()
    with winreg.CreateKeyEx(key, path, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, winreg.REG_SZ, _quote_win(argv))
    return {"where": "HKCU\\" + path, "name": name, "value": _quote_win(argv)}


def status_windows(name=NAME):
    import winreg
    key, path = _win_key()
    try:
        with winreg.OpenKey(key, path, 0, winreg.KEY_READ) as k:
            v, _ = winreg.QueryValueEx(k, name)
            return {"installed": True, "value": v, "where": "HKCU\\" + path}
    except FileNotFoundError:
        return {"installed": False, "where": "HKCU\\" + path}


def remove_windows(name=NAME):
    import winreg
    key, path = _win_key()
    try:
        with winreg.OpenKey(key, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        return True
    except FileNotFoundError:
        return False


def _desktop_entry(argv):
    exec_line = " ".join('"%s"' % a if " " in a else a for a in argv)
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=%s\n"
        "Comment=开机自启；启动后会弹出提示并在托盘显示图标，可随时停止\n"
        "Exec=%s\n"
        "Terminal=false\n"
        "X-GNOME-Autostart-enabled=true\n"
        "StartupNotify=false\n" % (TITLE, exec_line)
    )


def autostart_dir():
    base = os.environ.get("XDG_CONFIG_HOME") or _home(".config")
    return os.path.join(base, "autostart")


def install_linux(argv):
    d = autostart_dir()
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, NAME + ".desktop")
    body = _desktop_entry(argv)
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)
    os.chmod(path, 0o644)
    return {"where": path, "value": body}


def status_linux():
    path = os.path.join(autostart_dir(), NAME + ".desktop")
    if not os.path.exists(path):
        return {"installed": False, "where": path}
    with open(path, encoding="utf-8", errors="replace") as f:
        return {"installed": True, "where": path, "value": f.read()}


def remove_linux():
    path = os.path.join(autostart_dir(), NAME + ".desktop")
    if os.path.exists(path):
        os.unlink(path)
        return True
    return False


def install_termux(argv):
    """Termux 的开机自启靠 termux-boot 插件扫 ~/.termux/boot/*.sh。"""
    d = _home(".termux", "boot")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, NAME + ".sh")
    body = (
        "#!/data/data/com.termux/files/usr/bin/sh\n"
        "# 由 core/autostart.py 生成；启动后必须弹通知，不静默\n"
        "termux-wake-lock 2>/dev/null\n"
        "%s &\n" % " ".join('"%s"' % a if " " in a else a for a in argv)
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(body)
    os.chmod(path, 0o700)
    hint = ""
    if not shutil.which("termux-boot"):
        hint = ("需要 Termux:Boot 插件（在 F-Droid 或 Google Play 装 Termux:Boot 并"
                "先手动打开一次），否则这个脚本不会被执行。")
    return {"where": path, "value": body, "hint": hint}


def status_termux():
    path = os.path.join(_home(".termux", "boot"), NAME + ".sh")
    if not os.path.exists(path):
        return {"installed": False, "where": path,
                "hint": "装好 Termux:Boot 后再 install"}
    with open(path, encoding="utf-8", errors="replace") as f:
        return {"installed": True, "where": path, "value": f.read()}


def remove_termux():
    path = os.path.join(_home(".termux", "boot"), NAME + ".sh")
    if os.path.exists(path):
        os.unlink(path)
        return True
    return False


# ---------------------------------------------------------------- 统一入口
def install(argv):
    p = platform_id()
    if p == "windows":
        return install_windows(argv)
    if p == "termux":
        return install_termux(argv)
    if p == "linux":
        return install_linux(argv)
    raise AutoStartError("这个平台没做自启动：%s" % p)


def status():
    p = platform_id()
    if p == "windows":
        return status_windows()
    if p == "termux":
        return status_termux()
    if p == "linux":
        return status_linux()
    raise AutoStartError("这个平台没做自启动：%s" % p)


def remove():
    p = platform_id()
    if p == "windows":
        return remove_windows()
    if p == "termux":
        return remove_termux()
    if p == "linux":
        return remove_linux()
    raise AutoStartError("这个平台没做自启动：%s" % p)


def main():
    ap = argparse.ArgumentParser(description="开机自启动注册（启动后必须可见）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("install")
    i.add_argument("--script", required=True, help="要开机跑的 py（如 rdlink.py）")
    i.add_argument("--port", type=int, default=7950)
    i.add_argument("--token-file", default="")
    i.add_argument("--extra", action="append", default=[],
                   help="追加参数，可多次给，如 --extra=--fps --extra=30")
    i.add_argument("--no-notice", action="store_true",
                   help="不要这个开关。留它是为了明确：去掉 --notice 等于静默驻留")
    sub.add_parser("status")
    sub.add_parser("show")
    sub.add_parser("remove")
    a = ap.parse_args()

    if a.cmd == "status":
        s = status()
        print("平台：%s" % platform_id())
        print("已装：%s" % ("是" if s.get("installed") else "否"))
        print("位置：%s" % s.get("where"))
        if s.get("hint"):
            print("提示：%s" % s["hint"])
        return 0

    if a.cmd == "show":
        argv = build_command(__file__.replace("core/autostart.py", "linux/rdlink.py"),
                             a.port if hasattr(a, "port") else 7950)
        print("[windows] " + _quote_win(argv))
        print("[linux]   " + _desktop_entry(argv))
        return 0

    if a.cmd == "remove":
        ok = remove()
        print("已移除" if ok else "本来就没装")
        return 0

    if a.no_notice:
        print("[拒绝] 不加 --notice 就是静默驻留。远程控制不能静默，去掉 --no-notice。",
              file=sys.stderr)
        return 2
    argv = build_command(a.script, a.port, a.token_file, a.extra)
    r = install(argv)
    print("已注册开机自启")
    print("  位置：%s" % r.get("where"))
    if r.get("hint"):
        print("  提示：%s" % r["hint"])
    print("  将执行：%s" % _quote_win(argv))
    print("开机后它会自己弹出提示并显示托盘图标；不想跑就 autostart.py remove")
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
