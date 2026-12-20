"""gui_pro.py —— 深色图形客户端（Canvas 自绘 + 客户端差分 + tile 级增量渲染）

    python3 gui_pro.py --port 7950 --token-file 口令文件
    python3 gui_pro.py ... --seconds 8 --png shot.png

与 gui_tk.py 的区别：不再每帧把整屏重编码成 PNG（原来 36 ms 编码 + 47 ms Tk 解码），
而是本地做块级差分，只把变化的 64×64 块编码成小 PNG，再用光栅更新，
静止时几乎不花 CPU。界面文案用英文，因为 Tk 在这类环境里没有中文字体。
"""
import argparse
import base64
import math
import time
import tkinter as tk

import framed
import rdlink
try:
    import x11screen
except Exception:
    x11screen = None

BG = "#0a0c0f"
PANEL = "#12151a"
CARD = "#1a1f27"
CARD_HI = "#232a35"
BORDER = "#252c37"
TEXT = "#e9edf4"
DIM = "#79839a"
ACCENT = "#5b8cff"
OK = "#3ddc84"
WARN = "#ffb84d"
ERR = "#ff5c5c"

TOP = 56
BOT = 38


def rr(cv, x0, y0, x1, y1, r, **kw):
    pts = [x0 + r, y0, x1 - r, y0, x1, y0, x1, y0 + r,
           x1, y1 - r, x1, y1, x1 - r, y1, x0 + r, y1,
           x0, y1, x0, y1 - r, x0, y0 + r, x0, y0]
    return cv.create_polygon(pts, smooth=True, **kw)


def diff_tiles(w, h, tile, rgb, prev):
    """把两帧的差异拆成 tile 块，返回 [(x,y,bw,bh,bytes)]。"""
    out = []
    row_bytes = w * 3
    for ty in range(0, h, tile):
        bh = min(tile, h - ty)
        if prev is not None:
            y0 = ty * row_bytes
            span = bh * row_bytes
            if rgb[y0:y0 + span] == prev[y0:y0 + span]:
                continue
        for tx in range(0, w, tile):
            bw = min(tile, w - tx)
            same = True
            if prev is not None:
                same = True
                for row in range(bh):
                    off = (ty + row) * row_bytes + tx * 3
                    if rgb[off:off + bw * 3] != prev[off:off + bw * 3]:
                        same = False
                        break
            else:
                same = False
            if same:
                continue
            chunk = bytearray()
            for row in range(bh):
                off = (ty + row) * row_bytes + tx * 3
                chunk += rgb[off:off + bw * 3]
            out.append((tx, ty, bw, bh, bytes(chunk)))
    return out


class App:
    def __init__(self, host, port, token, seconds=None, png=None, scale=0):
        self.host, self.port, self.token = host, port, token
        self.scale_force = scale
        self.seconds, self.png_path = seconds, png
        self.t0 = time.time()
        self.root = tk.Tk()
        self.root.title("remote-cmd")
        self.root.configure(bg=BG)
        self.cv = tk.Canvas(self.root, bg=BG, highlightthickness=0)
        self.cv.pack(fill="both", expand=True)
        self.items = {}
        self.prev_rgb = None
        self.size = None
        self.sub = 1
        self.connected = False
        self.err = ""
        self.frames = 0
        self.wire = 0
        self.ftimes = []
        self.fps = 0.0
        self.kbps = 0.0
        self.pulse = 0
        self.meta = {}
        self.buttons = []
        self._layout_shell(1100, 700)
        self.root.after(120, self._connect)
        self.root.after(16, self._tick)

    # ---------- 外壳 ----------
    def _layout_shell(self, W, H):
        self.W, self.H = W, H
        self.root.geometry("%dx%d" % (W, H))
        self.root.minsize(720, 440)
        cv = self.cv
        cv.delete("all")
        cv.create_rectangle(0, 0, W, TOP, fill=PANEL, outline="")
        cv.create_line(0, TOP, W, TOP, fill=BORDER)
        self.dot = cv.create_oval(20, 23, 31, 34, fill=WARN, outline="")
        self.glow = cv.create_oval(15, 18, 36, 39, outline="", fill="")
        self.brand = cv.create_text(44, 22, anchor="w", text="remote-cmd", fill=TEXT,
                                    font=("DejaVu Sans", 10, "bold"))
        self.state = cv.create_text(44, 38, anchor="w", text="connecting", fill=DIM,
                                    font=("DejaVu Sans", 8))
        self.mv, self.ml = [], []
        right = W - 112
        for i, lab in enumerate(("FPS", "KB/S", "SCREEN")):
            x = right - (2 - i) * 96
            self.mv.append(cv.create_text(x, 22, anchor="e", text="—", fill=TEXT,
                                          font=("DejaVu Sans", 10, "bold")))
            self.ml.append(cv.create_text(x, 38, anchor="e", text=lab, fill=DIM,
                                          font=("DejaVu Sans", 7)))
        self.btn = None
        self._mk_btn(W)
        cv.create_rectangle(0, H - BOT, W, H, fill=PANEL, outline="")
        cv.create_line(0, H - BOT, W, H - BOT, fill=BORDER)
        cv.create_text(14, H - BOT / 2, anchor="w",
                       text="Esc release keys    F5 redraw    F11 fullscreen    drag = click",
                       fill=DIM, font=("DejaVu Sans", 7))
        self.clock = cv.create_text(W - 14, H - BOT / 2, anchor="e", text="",
                                    fill=DIM, font=("DejaVu Sans", 7))

    def _mk_btn(self, W):
        x, y, w, h = W - 96, 14, 78, 28
        self.btn_rect = rr(self.cv, x, y, x + w, y + h, 8, fill=CARD, outline=BORDER)
        self.btn_text = self.cv.create_text(x + w / 2, y + h / 2, text="Redraw F5",
                                            fill=DIM, font=("DejaVu Sans", 8))
        self.btn_box = (x, y, w, h)
        for t in (self.btn_rect, self.btn_text):
            self.cv.tag_bind(t, "<Button-1>", lambda e: self._redraw())
            self.cv.tag_bind(t, "<Enter>", lambda e: self._hover(True))
            self.cv.tag_bind(t, "<Leave>", lambda e: self._hover(False))
        self.root.bind("<F5>", lambda e: self._redraw())
        self.root.bind("<F11>", lambda e: self.root.attributes(
            "-fullscreen", not self.root.attributes("-fullscreen")))
        self.cv.bind("<Button-1>", self._click)

    def _hover(self, on):
        self.cv.itemconfigure(self.btn_rect, fill=CARD_HI if on else CARD,
                              outline=ACCENT if on else BORDER)
        self.cv.itemconfigure(self.btn_text, fill=TEXT if on else DIM)

    def _click(self, e):
        x, y, w, h = self.btn_box
        if x <= e.x <= x + w and y <= e.y <= y + h:
            self._redraw()
            return
        if self.connected and e.y > TOP and self.size:
            self.c.move(int(e.x * self.sub), int((e.y - TOP) * self.sub))
            self.c.button(1, True)
            self.c.button(1, False)

    def _redraw(self):
        try:
            self.c.request_full()
            self.prev_rgb = None
        except Exception:
            pass

    # ---------- 连接 ----------
    def _connect(self):
        try:
            self.c = rdlink.DeskClient(self.token, self.host, self.port)
            self.meta = self.c.connect()
            w, h = self.meta["w"], self.meta["h"]
            self.size = (w, h)
            sw, sh = self.root.winfo_screenwidth(), self.root.winfo_screenheight()
            self.sub = self.scale_force or max(1, min(3, int(math.ceil(
                max(w / max(sw - 60, 640), h / max(sh - 150, 420))))))
            self._layout_shell(w // self.sub, h // self.sub + TOP + BOT)
            self.connected = True
        except Exception as e:
            self.err = str(e)
            self.connected = False

    # ---------- 帧 ----------
    def _apply(self, w, h, rgb):
        blocks = diff_tiles(w, h, 64, rgb, self.prev_rgb)
        self.prev_rgb = rgb
        if not blocks:
            return
        sub = self.sub
        cv = self.cv
        for x, y, bw, bh, chunk in blocks:
            png = framed.png_bytes(bw, bh, chunk, level=1)
            photo = tk.PhotoImage(data=base64.b64encode(png).decode("ascii"), format="png")
            if sub > 1:
                photo = photo.subsample(sub, sub)
            key = (x, y)
            px, py = x // sub, TOP + y // sub
            if key in self.items:
                iid, _ = self.items[key]
                cv.itemconfigure(iid, image=photo)
                self.items[key] = (iid, photo)
            else:
                iid = cv.create_image(px, py, image=photo, anchor="nw")
                self.items[key] = (iid, photo)

    def _tick(self):
        if self.seconds and time.time() - self.t0 > self.seconds:
            if self.png_path:
                self._shot()
            self.root.quit()
            return
        if self.connected:
            try:
                f, cnt, wire = self.c.poll(0.012)
                self.wire += wire
                if f:
                    self._apply(*f)
                    self.frames += 1
                    self.ftimes.append(time.time())
            except Exception as e:
                self.err = str(e)
                self.connected = False
        self._status()
        self.root.after(4, self._tick)

    def _status(self):
        now = time.time()
        self.ftimes = [t for t in self.ftimes if now - t < 2.0]
        self.fps = len(self.ftimes) / 2.0
        self.kbps = self.wire / 1024 / max(now - self.t0, 0.5)
        cv = self.cv
        col = OK if self.connected else (ERR if self.err else WARN)
        self.pulse = (self.pulse + 1) % 50
        g = 3 if self.pulse < 25 else 1
        cv.itemconfigure(self.dot, fill=col)
        cv.coords(self.glow, 15 - g, 18 - g, 36 + g, 39 + g)
        cv.itemconfigure(self.glow, outline=col if self.connected else "", fill="")
        cv.itemconfigure(self.state,
                         text=(self.err[:60] if self.err else
                               ("encrypted · %s" % self.meta.get("proto", "rc4-desktop")
                                if self.connected else "connecting…")))
        cv.itemconfigure(self.brand, text=("remote-cmd  %s:%d" % (self.host, self.port)
                                           if self.connected else "remote-cmd"))
        cv.itemconfigure(self.mv[0], text="%.0f" % self.fps, fill=OK if self.fps >= 15 else WARN)
        cv.itemconfigure(self.mv[1], text="%.1f" % self.kbps)
        cv.itemconfigure(self.ml[1], text="KB/S")
        cv.itemconfigure(self.mv[2], text="%dx%d" % self.size if self.size else "—")
        cv.itemconfigure(self.ml[2], text="SCREEN" if self.sub == 1 else "SCREEN 1/%d" % self.sub)
        cv.itemconfigure(self.clock, text="%s   frames %d   tiles %d"
                         % (time.strftime("%H:%M:%S"), self.frames, len(self.items)))

    def _shot(self):
        try:
            self.root.update()
            x, y = self.root.winfo_rootx(), self.root.winfo_rooty()
            w, h = self.root.winfo_width(), self.root.winfo_height()
            s = x11screen.X11Screen()
            rgb = s.grab_rect(x, y, w, h)
            s.close()
            framed.write_png(self.png_path, w, h, rgb)
            print("[gui] shot →", self.png_path, flush=True)
        except Exception as e:
            print("[gui] shot failed: %r" % e, flush=True)

    def run(self):
        self.root.mainloop()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=7950)
    ap.add_argument("--token", default="")
    ap.add_argument("--token-file", default="")
    ap.add_argument("--token-stdin", action="store_true")
    ap.add_argument("--seconds", type=float, default=0)
    ap.add_argument("--png", default="")
    ap.add_argument("--scale", type=int, default=0, help="1=原尺寸 2=半尺寸，0=自动")
    a = ap.parse_args()
    a.token = rdlink._resolve_token(a, ap)
    App(a.host, a.port, a.token, a.seconds or None, a.png or None, a.scale).run()


if __name__ == "__main__":
    main()
