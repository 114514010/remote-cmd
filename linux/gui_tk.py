"""gui_tk.py —— Linux 图形客户端（tkinter + Canvas 画一切）

为什么全画在 Canvas 上：这台机器的 Tk 带文字的 Label/Button 一创建就把进程 abort
（xcb 断言失败，Tk 8.6.14 + 这个 X server 的字体路径问题），Canvas 正常。
所以按钮、文字、画面全部自己画，点击自己命中测试 —— 顺带也就不依赖任何主题/字体包。

跑法：
    python3 gui_tk.py --host 1.2.3.4 --port 7901 --token-file /etc/rc.token
    python3 gui_tk.py --selftest-demo        # 本机连 127.0.0.1 自测，5 秒后自动退出

操作：
    鼠标移进画面 = 移动；左/中/右键 = 按下抬起；滚轮 = 上下滚
    键盘 = 原样转发（Esc 不转发，用于释放鼠标焦点）；F11 全屏
    顶部按钮：重画全屏 / 断开 / 缩放切换
"""
import argparse
import base64
import time
import tkinter as tk

import framed
import rdlink
try:
    import x11screen
except Exception:
    x11screen = None

BG = "#141a20"
FG = "#dbe6f0"
ACC = "#3a9bd8"
WARN = "#e06c5a"


class Viewer:
    def __init__(self, root, cli, scale=None, maxw=900):
        self.root = root
        self.cli = cli
        self.meta = cli.meta
        self.sw = self.meta.get("w", 1280)
        self.sh = self.meta.get("h", 800)
        self.scale = scale or min(1.0, maxw / float(self.sw))
        self.vw = int(self.sw * self.scale)
        self.vh = int(self.sh * self.scale)
        self.top = 34
        self.photo = None
        self.frames = 0
        self.bytes = 0
        self.t0 = time.time()
        self.fps = 0.0
        self.last_rgb = None
        self.running = True
        self.fullscreen = False

        root.title("remote-cmd 桌面")
        root.configure(bg=BG)
        root.geometry("%dx%d" % (self.vw, self.vh + self.top))
        self.cv = tk.Canvas(root, width=self.vw, height=self.vh + self.top,
                            bg=BG, highlightthickness=0, bd=0)
        self.cv.pack(fill="both", expand=True)
        self.cv.focus_force()

        self._draw_chrome()
        self.btns = {"full": (8, 5, 84, 28), "disc": (90, 5, 166, 28),
                     "zoom": (172, 5, 246, 28)}
        self.cv.bind("<Button-1>", self._on_btn1)
        self.cv.bind("<ButtonRelease-1>", self._on_rel1)
        self.cv.bind("<Button-2>", self._on_btn2)
        self.cv.bind("<ButtonRelease-2>", self._on_rel2)
        self.cv.bind("<Button-3>", self._on_btn3)
        self.cv.bind("<ButtonRelease-3>", self._on_rel3)
        self.cv.bind("<Motion>", self._on_motion)
        self.cv.bind("<Button-4>", lambda e: self.cli.scroll(-1))
        self.cv.bind("<Button-5>", lambda e: self.cli.scroll(1))
        self.cv.bind("<KeyPress>", self._on_key)
        self.cv.bind("<KeyRelease>", self._on_key_up)
        root.bind("<Escape>", lambda e: self._release())

    # ---------------- 画界面骨架 ----------------
    def _draw_chrome(self):
        c = self.cv
        c.create_rectangle(0, 0, self.vw, self.top, fill="#1d252d", outline="")
        for name, label in (("full", "重画全屏"), ("disc", "断开"), ("zoom", "缩放")):
            x1, y1, x2, y2 = {"full": (8, 5, 84, 28), "disc": (90, 5, 166, 28),
                              "zoom": (172, 5, 246, 28)}[name]
            c.create_rectangle(x1, y1, x2, y2, fill="#2a3742", outline="#3d4d5c")
            c.create_text((x1 + x2) / 2, (y1 + y2) / 2, text=label, fill=FG)
        self.hud = c.create_text(258, 17, anchor="w", text="", fill=ACC)

    def _hud(self, txt, color=ACC):
        self.cv.itemconfigure(self.hud, text=txt, fill=color)

    # ---------------- 帧 ----------------
    def show(self, w, h, rgb):
        self.last_rgb = (w, h, rgb)
        if (w, h) != (self.sw, self.sh):
            self.sw, self.sh = w, h
            self.scale = min(1.0, 1100 / float(w))
            self.vw, self.vh = int(w * self.scale), int(h * self.scale)
        small = self._shrink(rgb, w, h, self.vw, self.vh)
        png = framed.png_bytes(self.vw, self.vh, small, level=1)
        self.photo = tk.PhotoImage(data=base64.b64encode(png).decode("ascii"),
                                   format="png")
        if getattr(self, "img_id", None) is None:
            self.img_id = self.cv.create_image(0, self.top, image=self.photo, anchor="nw")
            self.cv.tag_raise(self.hud)
        else:
            self.cv.itemconfigure(self.img_id, image=self.photo)
        self.frames += 1


    def _shrink(self, rgb, w, h, tw, th):
        if (tw, th) == (w, h):
            return rgb
        stepx = w / float(tw)
        stepy = h / float(th)
        out = bytearray(tw * th * 3)
        o = 0
        for y in range(th):
            sy = int(y * stepy) * w
            row = sy * 3
            for x in range(tw):
                sx = (row + int(x * stepx) * 3)
                out[o] = rgb[sx]
                out[o + 1] = rgb[sx + 1]
                out[o + 2] = rgb[sx + 2]
                o += 3
        return bytes(out)

    # ---------------- 事件 ----------------
    def _tx(self, ex, ey):
        return int(ex / self.scale), int((ey - self.top) / self.scale)

    def _in_image(self, ey):
        return ey >= self.top

    def _on_btn1(self, e):
        if e.y < self.top:
            for k, (x1, y1, x2, y2) in self.btns.items():
                if x1 <= e.x <= x2 and y1 <= e.y <= y2:
                    self._cmd(k)
                    return
            return
        self.cv.focus_force()
        x, y = self._tx(e.x, e.y)
        self.cli.move(x, y)
        self.cli.button(1, True)

    def _on_rel1(self, e):
        if self._in_image(e.y):
            self.cli.button(1, False)

    def _on_btn2(self, e):
        if self._in_image(e.y):
            x, y = self._tx(e.x, e.y)
            self.cli.move(x, y)
            self.cli.button(2, True)

    def _on_rel2(self, e):
        if self._in_image(e.y):
            self.cli.button(2, False)

    def _on_btn3(self, e):
        if self._in_image(e.y):
            x, y = self._tx(e.x, e.y)
            self.cli.move(x, y)
            self.cli.button(3, True)
            self.cli.button(3, False)

    def _on_rel3(self, e):
        pass

    def _on_motion(self, e):
        if self._in_image(e.y):
            x, y = self._tx(e.x, e.y)
            self.cli.move(x, y)

    def _on_key(self, e):
        if e.keysym == "Escape":
            self._release()
            return "break"
        if e.keysym == "F11":
            self._toggle_full()
            return "break"
        self.cli.key(e.keysym, True)

    def _on_key_up(self, e):
        if e.keysym in ("Escape", "F11"):
            return
        self.cli.key(e.keysym, False)

    def _release(self):
        for k in ("Control_L", "Shift_L", "Alt_L"):
            self.cli.key(k, False)

    def _cmd(self, k):
        if k == "disc":
            self.running = False
            self._hud("已断开", WARN)
        elif k == "full":
            self.cli.request_full()
            self._hud("已请求全量重画")
        elif k == "zoom":
            self.scale = 1.0 if self.scale < 0.99 else min(1.0, 1100 / float(self.sw))
            self.vw, self.vh = int(self.sw * self.scale), int(self.sh * self.scale)
            self.root.geometry("%dx%d" % (self.vw, self.vh + self.top))
            self.cv.configure(width=self.vw, height=self.vh + self.top)
            self._draw_chrome()

    def _toggle_full(self):
        self.fullscreen = not self.fullscreen
        self.root.attributes("-fullscreen", self.fullscreen)

    def tick(self):
        if not self.running:
            return False
        got, cnt, wire = self.cli.poll(0.02)
        self.wire = getattr(self, "wire", 0) + wire
        if got:
            self.show(*got)
        dt = time.time() - self.t0
        if dt >= 0.5:
            self.fps = self.frames / dt
            self._hud("%d fps  链路 %.1f KB/s  %dx%d  显示缩放 %.0f%%"
                      % (round(self.fps), self.wire / dt / 1024, self.sw, self.sh,
                         self.scale * 100))
            self.frames = 0
            self.wire = 0
            self.t0 = time.time()
        return True


def run(host, port, token, seconds=None, png=None):
    cli = rdlink.DeskClient(token, host, port)
    cli.connect()
    root = tk.Tk()
    v = Viewer(root, cli)
    deadline = time.time() + seconds if seconds else None

    def loop():
        alive = v.tick()
        if deadline and time.time() > deadline:
            alive = False
        if not alive:
            if png and v.last_rgb:
                framed.write_png(png, *v.last_rgb)
                print("[gui] 末帧 →", png)
            root.destroy()
            return
        root.after(8, loop)

    root.after(8, loop)
    root.mainloop()
    cli.close()
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7901)
    ap.add_argument("--token", default="")
    ap.add_argument("--token-file", default="")
    ap.add_argument("--token-stdin", action="store_true")
    ap.add_argument("--seconds", type=float, default=0)
    ap.add_argument("--png", default="")
    a = ap.parse_args()
    a.token = rdlink._resolve_token(a, ap)
    return run(a.host, a.port, a.token, a.seconds or None, a.png or None)


if __name__ == "__main__":
    raise SystemExit(main())
