"""linux_tray.py —— Linux 端的"看得见"：启动提示 + 右下角常驻托盘

远程控制不允许静默。服务起来时必须立刻做两件事：
  1. 右下角弹一条提示（3.5 秒，说明端口、怎么停）
  2. 在屏幕上留一个常驻小条（绿点 + 端口），点它有菜单，能一键停

不用 notify-send / dbus：容器和小型桌面经常没有通知服务，
弹不出来就等于静默，所以这里直接用 Tk 画在屏幕上，只要 X 在就一定看得见。

    python3 linux_tray.py --port 7950 --pid 1234
    python3 linux_tray.py --port 7950 --pid 1234 --once --png /tmp/tray.png   # 自检用
"""
import argparse
import os
import signal
import sys
import time

import tkinter as tk

BG = "#12161c"
BG2 = "#1b2230"
BORDER = "#2b3547"
FG = "#e6ecf5"
DIM = "#8896ab"
OK = "#3ddc84"
WARN = "#ffb84d"
ERR = "#ff5c5c"


class Tray:
    def __init__(self, port, pid=None, host="127.0.0.1", once=False, png=None):
        self.port, self.pid, self.host = port, pid, host
        self.once, self.png = once, png
        self.stopped = False
        self.root = tk.Tk()
        self.root.title("remote-cmd 托盘")
        self.root.overrideredirect(True)
        try:
            self.root.attributes("-topmost", True)
        except tk.TclError:
            pass
        self.root.configure(bg=BG)
        self.sw = self.root.winfo_screenwidth()
        self.sh = self.root.winfo_screenheight()
        self.W, self.H = 196, 42
        self.x = self.sw - self.W - 10
        self.y = self.sh - self.H - 10
        self.root.geometry("%dx%d+%d+%d" % (self.W, self.H, self.x, self.y))
        self._draw()
        self.menuwin = None
        self.toast = None
        self._toast(
            "远程控制已开启",
            "%s:%d  已加密 · 点击托盘可停止" % (host, port),
        )
        # once 模式不进 mainloop：在 mainloop 回调里 sleep 会卡住事件处理，
        # 窗口还没来得及绘制就去抓屏，抓到的就是全黑。


    # ---------- 画 ----------
    def _draw(self):
        c = tk.Canvas(self.root, width=self.W, height=self.H, bg=BG,
                      highlightthickness=1, highlightbackground="#2b3547")
        c.pack(fill="both", expand=True)
        c.create_rectangle(0, 0, self.W, self.H, fill=BG, outline="")
        self.dot = c.create_oval(12, 16, 24, 28, fill=OK, outline="")
        c.create_text(32, 14, anchor="w", text="远程控制 已开启",
                      fill=FG, font=("DejaVu Sans", 9, "bold"))
        c.create_text(32, 29, anchor="w",
                      text="%s:%d  ·  点击停止" % (self.host, self.port),
                      fill=DIM, font=("DejaVu Sans", 7))
        self.cv = c
        for seq in ("<Button-1>", "<Button-3>"):
            c.bind(seq, self._popup)

    # tk.Menu 在部分 X 环境（这台 Tk 8.6.14 + 无 WM）会踩 xcb 断言直接 abort，
    # 和 Label/Button 一个毛病。所以菜单也用 Canvas 自己画。
    ROWS = (
        ("状态：运行中  :%d", "dim", None),
        ("对端：%s:%d", "dim", None),
        ("停止远程控制", "err", "stop"),
        ("只关掉这个提示条", "fg", "hide"),
        ("退出（服务继续跑）", "fg", "quit"),
    )

    def _popup(self, e):
        if getattr(self, "menuwin", None):
            self._close_menu()
            return
        rows = [(t % (self.port,)) if t.count("%d") == 1 and "对端" in t
                else (t % (self.host, self.port)) if "对端" in t
                else (t % self.port if "%d" in t else t)
                for t, _c, _a in self.ROWS]
        w, rh = 216, 30
        h = rh * len(rows) + 12
        sw, sh = self.sw, self.sh
        x = min(max(0, e.x_root - w + 40), sw - w - 4)
        y = max(4, e.y_root - h - 4)
        t = tk.Toplevel(self.root)
        t.overrideredirect(True)
        try:
            t.attributes("-topmost", True)
        except tk.TclError:
            pass
        t.geometry("%dx%d+%d+%d" % (w, h, x, y))
        c = tk.Canvas(t, width=w, height=h, bg=BG2,
                      highlightthickness=1, highlightbackground="#33405a")
        c.pack()
        y0 = 6
        for i, (txt, colr, _act) in enumerate(zip(rows, [r[1] for r in self.ROWS], None)):
            fill = {"dim": "#66748a", "err": ERR, "fg": FG}.get(self.ROWS[i][1], FG)
            c.create_text(14, y0 + i * rh + rh / 2, anchor="w", text=txt, fill=fill,
                          font=("DejaVu Sans", 8))
            if self.ROWS[i][2]:
                c.create_rectangle(0, y0 + i * rh, w, y0 + (i + 1) * rh,
                                   outline="", fill="", tags=("row%d" % i,))
        def click(ev):
            idx = int((ev.y - y0) // rh)
            act = self.ROWS[idx][2] if 0 <= idx < len(self.ROWS) else None
            self._close_menu()
            if act == "stop":
                self.stop()
            elif act == "hide":
                self.hide()
            elif act == "quit":
                self.root.destroy()
        c.bind("<Button-1>", click)
        t.bind("<FocusOut>", lambda ev: self._close_menu())
        self.menuwin = t

    def _close_menu(self):
        try:
            self.menuwin.destroy()
        except Exception:
            pass
        self.menuwin = None

    # ---------- 提示 ----------
    def _toast(self, title, body):
        t = tk.Toplevel(self.root)
        t.overrideredirect(True)
        try:
            t.attributes("-topmost", True)
        except tk.TclError:
            pass
        w, h = 300, 74
        x = self.sw - w - 14
        y = self.y - h - 10
        t.geometry("%dx%d+%d+%d" % (w, h, x, y))
        c = tk.Canvas(t, width=w, height=h, bg=BG2,
                      highlightthickness=1, highlightbackground="#33405a")
        c.pack()
        c.create_rectangle(0, 0, 4, h, fill=OK, outline="")
        c.create_text(18, 20, anchor="w", text=title, fill=FG,
                      font=("DejaVu Sans", 10, "bold"))
        c.create_text(18, 43, anchor="w", text=body, fill=DIM,
                      font=("DejaVu Sans", 7))
        c.create_text(18, 60, anchor="w",
                      text="这条提示是为了让你知道它在跑，不是隐藏进程。",
                      fill="#5f6b80", font=("DejaVu Sans", 7))
        self.toast = t
        self.root.after(3500, self._fade)

    def _fade(self):
        t = self.toast
        if not t:
            return
        try:
            a = t.attributes("-alpha")
        except tk.TclError:
            a = 1.0
        if a is None:
            a = 1.0
        if a > 0.15:
            try:
                t.attributes("-alpha", a - 0.15)
            except tk.TclError:
                t.destroy()
                self.toast = None
                return
            self.root.after(60, self._fade)
        else:
            t.destroy()
            self.toast = None

    # ---------- 动作 ----------
    def stop(self):
        self.stopped = True
        if self.pid:
            try:
                os.kill(int(self.pid), signal.SIGTERM)
            except Exception:
                pass
        try:
            self.cv.itemconfigure(self.dot, fill=ERR)
            self.cv.create_text(32, 14, anchor="w", text="已停止",
                                fill=ERR, font=("DejaVu Sans", 9, "bold"))
        except tk.TclError:
            pass
        self.root.after(1200, self.root.destroy)

    def hide(self):
        self.root.withdraw()

    SNAP = ("import sys, os\n"
            "sys.path.insert(0, os.path.join(os.getcwd(), '..', 'core'))\n"
            "import x11screen\n"
            "s = x11screen.X11Screen()\n"
            "try:\n"
            "    rgb = s.grab_rect(0, 0, s.width, s.height)\n"
            "    x11screen.write_png(sys.argv[1], s.width, s.height, rgb)\n"
            "    w, h = s.width, s.height\n"
            "    for px, py in ((w - 80, h - 26), (w - 60, h - 18),\n"
            "                   (w - 160, h - 100), (w - 60, h - 140)):\n"
            "        o = (py * w + px) * 3\n"
            "        print('  (%d,%d) = %s' % (px, py, tuple(rgb[o:o + 3])))\n"
            "finally:\n"
            "    s.close()\n")

    def _shoot(self):
        # 必须走子进程：Tk 自己开着一条 xcb 连接，同进程再开一条抓屏会触发
        # "multi-threaded client and XInitThreads has not been called" 直接 abort。
        try:
            # 无 WM 的 Xvfb 下窗口 map 到真正进 framebuffer 之间有几帧延迟，
            # 只 update 一次会抓到全黑，多刷几轮再抓。
            self.root.update()
            import subprocess
            r = subprocess.run([sys.executable, "-c", self.SNAP, self.png],
                               cwd=os.path.dirname(os.path.abspath(__file__)),
                               capture_output=True, text=True)
            if r.returncode == 0:
                print("[tray] shot → %s" % self.png, flush=True)
                print(r.stdout.rstrip(), flush=True)
            else:
                print("[tray] shot failed: %s" % (r.stderr or r.returncode), flush=True)
        except Exception as e:
            print("[tray] shot failed: %r" % e, flush=True)
        self.root.destroy()

    def run(self):
        if self.once:
            for _ in range(50):
                self.root.update()
                time.sleep(0.02)
            self._shoot()
            return
        self.root.mainloop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=7950)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--png", default="")
    a = ap.parse_args()
    if not os.environ.get("DISPLAY"):
        print("[tray] 没有 DISPLAY，弹不出提示（这就是静默，别这么跑）", file=sys.stderr)
        return 3
    Tray(a.port, a.pid or None, a.host, a.once, a.png).run()
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
