"""win_agent.py —— Windows 端入口（抓屏 + 注入 + 协议）

    Windows:
        python win_agent.py check                 # 逐项自检：屏幕、输入、编码
        python win_agent.py serve --port 7950 --token-file 口令.txt
        python win_agent.py client --host 1.2.3.4 --port 7950 --token-stdin
        （--token 已停用：口令走 argv 会进 ps）

    任何平台:
        python win_agent.py selfcheck             # 验 BGRA→RGB 转换 + 后端注入是否真能互通

selfcheck 存在的理由：Windows 抓屏最容易错的是通道顺序（BGRA 写成 RGB，画面发蓝）。
这段转换是纯 Python，能在 Linux 上直接验证；后端注入这条路也能在本机跑通，
Windows 上就是换一个 backend 对象。
"""
import argparse
import os
import sys
import time

import framed
import rdlink


def _fake_frame(w, h, t):
    """合成一帧 BGRA（模拟 Windows 的 DIBSection 内容），带移动方块。"""
    stride = w * 4
    buf = bytearray(stride * h)
    x0 = int((w - 120) * (0.5 + 0.5 * __import__("math").sin(t)))
    for y in range(h):
        row = y * stride
        for x in range(0, w, 4):
            buf[row + x * 4 + 0] = 40          # B
            buf[row + x * 4 + 1] = 30          # G
            buf[row + x * 4 + 2] = 20          # R
            buf[row + x * 4 + 3] = 255
    for y in range(h // 4, h // 4 + 120):
        row = y * stride
        for x in range(x0, min(x0 + 120, w)):
            o = row + x * 4
            buf[o + 0] = 30      # B
            buf[o + 1] = 120     # G
            buf[o + 2] = 230     # R
    return bytes(buf)


class FakeWinScreen:
    """把 win_screen 的输出路径（BGRA 缓冲 → RGB）搬到任何平台，用于协议联调。"""
    name = "FakeWinGDI"

    def __init__(self, w=1280, h=800, tile=64):
        import win_screen
        self._conv = win_screen._bgra_to_rgb
        self.width, self.height, self.tile = w, h, tile
        self.prev = None
        self.t0 = time.time()

    def grab(self):
        return self._conv(_fake_frame(self.width, self.height, time.time() - self.t0),
                          self.width, self.height, self.width * 4)

    def grab_rect(self, x, y, w, h):
        rgb = self.grab()
        out = bytearray(w * h * 3)
        for row in range(h):
            s = ((y + row) * self.width + x) * 3
            out[row * w * 3:(row + 1) * w * 3] = rgb[s:s + w * 3]
        return bytes(out)

    def frame(self, quality="light"):
        rgb = self.grab()
        pkt = framed.encode_frame(self.width, self.height, self.tile, rgb, self.prev, quality)
        self.prev = bytearray(rgb)
        return pkt

    def frame_damage(self, quality="light"):
        return self.frame(quality)

    def enable_damage(self):
        return False

    def close(self):
        pass


class NullInput:
    name = "NullInput"

    def __init__(self):
        self.log = []

    def move(self, x, y):
        self.log.append(("move", x, y))

    def button(self, b, down):
        self.log.append(("button", b, down))

    def scroll(self, dy):
        self.log.append(("scroll", dy))

    def key(self, name, down):
        self.log.append(("key", name, down))

    def key_sym(self, vk, down):
        self.log.append(("vksym", vk, down))

    def tap(self, name):
        self.log.append(("tap", name))

    def close(self):
        pass


def selfcheck():
    import win_screen
    ok = True
    print("== 1. BGRA → RGB 通道顺序 ==")
    # 纯红：BGRA = (0,0,255,255)，期望 RGB = (255,0,0)
    bgra = bytes([0, 0, 255, 255])
    rgb = win_screen._bgra_to_rgb(bgra, 1, 1, 4)
    print("纯红 BGRA(0,0,255,255) → RGB%s %s" % (tuple(rgb), "对" if rgb == b"\xff\x00\x00" else "错"))
    ok = ok and rgb == b"\xff\x00\x00"
    bgra = bytes([255, 0, 0, 255])
    rgb = win_screen._bgra_to_rgb(bgra, 1, 1, 4)
    print("纯蓝 BGRA(255,0,0,255) → RGB%s %s" % (tuple(rgb), "对" if rgb == b"\x00\x00\xff" else "错"))
    ok = ok and rgb == b"\x00\x00\xff"

    print("== 2. 后端注入（DeskServer 传 screen/inp） ==")
    fs = FakeWinScreen()
    ni = NullInput()
    srv = rdlink.DeskServer("SELFCHECK", port=7971, fps=15, screen=fs, inp=ni,
                            use_damage=False, use_shm=False, verbose=False)
    import threading
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    time.sleep(1.2)
    # 控制端用一套独立身份（真实部署里在另一台机器上），并模拟一次本机确认
    import seal as _sm
    import pairing
    csk, cpub = _sm.gen_keypair()
    pairing.add(cpub.hex(), "selfcheck")
    c = rdlink.DeskClient("SELFCHECK", "127.0.0.1", 7971, pair_ident=(csk, cpub))
    meta = c.connect()
    print("握手 → 元信息 %dx%d 后端=%s" % (meta["w"], meta["h"], srv.backend))
    c.move(100, 150)
    c.button(1, True)
    c.button(1, False)
    n = 0
    t0 = time.time()
    while time.time() - t0 < 2.0:
        frame, cnt, wire = c.poll(0.2)
        if frame:
            n += 1
    print("2 秒收到 %d 帧；注入回读 %s" % (n, ni.log[:4]))
    ok = ok and n > 5 and ("move", 100, 150) in ni.log
    c.close()
    print("结论：%s" % ("通过（Windows 只需把 FakeWinScreen 换成 WinScreen）" if ok else "失败"))
    return 0 if ok else 1


def cmd_check():
    import win_screen
    import win_input
    rc = 0
    print("== 屏幕 ==")
    rc |= win_screen.check()
    print("== 输入 ==")
    rc |= win_input.check()
    print("== 退出码 0 表示两项都真跑过；2 表示平台不对，未运行 ==")
    return rc


def cmd_serve(a):
    import notice
    rc = notice.gate(a.port, a.notice, os.getpid())
    if rc:
        return rc
    import win_screen
    import win_input
    sc = win_screen.WinScreen(tile=a.tile)
    ip = win_input.WinInput()
    print("[win] 屏幕 %dx%d，后端 %s" % (sc.width, sc.height, sc.name), flush=True)
    rdlink.DeskServer(a.token, bind=a.bind, port=a.port, fps=a.fps, quality=a.quality,
                      tile=a.tile, screen=sc, inp=ip, verbose=True).serve_forever()


def cmd_client(a):
    c = rdlink.DeskClient(a.token, a.host, a.port)
    meta = c.connect()
    print("连上 %dx%d" % (meta["w"], meta["h"]))
    t0 = time.time()
    frames = 0
    while time.time() - t0 < a.seconds:
        f, cnt, wire = c.poll(0.2)
        if f:
            frames += 1
    print("%d 帧 / %.1fs = %.1f fps" % (frames, a.seconds, frames / a.seconds))
    c.close()


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selfcheck")
    sub.add_parser("check")
    sp = sub.add_parser("serve")
    sp.add_argument("--port", type=int, default=7950)
    sp.add_argument("--bind", default="0.0.0.0")
    sp.add_argument("--token", default="")
    sp.add_argument("--token-file", default="")
    sp.add_argument("--token-stdin", action="store_true")
    sp.add_argument("--notice", default="on", choices=["on", "off", "strict"])
    sp.add_argument("--fps", type=float, default=15)
    sp.add_argument("--quality", default="light")
    sp.add_argument("--tile", type=int, default=64)
    cp = sub.add_parser("client")
    cp.add_argument("--host", required=True)
    cp.add_argument("--port", type=int, default=7950)
    cp.add_argument("--token", default="")
    cp.add_argument("--token-file", default="")
    cp.add_argument("--token-stdin", action="store_true")
    cp.add_argument("--seconds", type=float, default=5)
    a = ap.parse_args()
    if a.cmd in ("serve", "client"):
        a.token = rdlink._resolve_token(a, ap)
    if a.cmd == "selfcheck":
        return selfcheck()
    if a.cmd == "check":
        return cmd_check()
    return cmd_serve(a) if a.cmd == "serve" else cmd_client(a)


if __name__ == "__main__":
    sys.exit(main() or 0)
