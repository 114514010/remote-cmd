"""android_agent.py —— Android 端（Termux 里跑）

两种身份：
  A) 当被控端（serve）：需要 root。用 `screencap` 抓 raw 帧、`input` 注入。
     没 root 就只能当只读镜像（MediaProjection 走 Java 壳，见 android/README.md，本仓库不打包 APK）。
  B) 当控制端（client）：不需要 root，Termux 里 python 直接看别人屏幕、发输入。

    python3 android_agent.py check                      # 自检：有没有 root / screencap / input
    python3 android_agent.py serve --port 7950 --token-file 口令.txt
    python3 android_agent.py client --host 1.2.3.4 --port 7950 --token-stdin
    （--token 已停用：口令走 argv 会进 ps）

已知限制（写明白，不藏着）：
  - `input text` 只送 ASCII，中文需要 ADBKeyboard 之类的输入法；
  - 抓屏走 root，Android 14+ 对 su 的限制更严，可能拿不到；
  - 帧率受 screencap 启动开销限制（每次调用起一个进程），实测本性机无法验证。
"""
import argparse
import os
import shutil
import subprocess
import sys
import time

import framed
import rdlink

SU = None      # 运行期探测


def _sh(cmd, timeout=15, binary=False):
    """优先走 su -c（root），没 root 就直接跑。"""
    full = ([SU] if SU else []) + cmd
    r = subprocess.run(full, capture_output=True, timeout=timeout)
    if r.returncode != 0 and not binary:
        raise RuntimeError("%s 失败 rc=%d: %s" % (" ".join(full), r.returncode,
                                                  r.stderr.decode("utf-8", "replace")[:200]))
    return r.stdout if binary else r.stdout.decode("utf-8", "replace")


def detect():
    global SU
    info = {"platform": sys.platform, "termux": "com.termux" in os.environ.get("PREFIX", ""),
            "su": None, "screencap": shutil.which("screencap"),
            "input": shutil.which("input")}
    for cand in ("su", "/system/xbin/su", "/system/bin/su"):
        if shutil.which(cand) or (cand.startswith("/") and os.path.exists(cand)):
            try:
                t = subprocess.run([cand, "-c", "id"], capture_output=True, timeout=5)
                if b"uid=0" in t.stdout:
                    SU = cand
                    info["su"] = cand
                    break
            except Exception:
                pass
    info["root"] = bool(SU)
    return info


class AndroidScreen:
    name = "AndroidScreencap"

    def __init__(self, tile=64):
        self.tile = tile
        self.prev = None
        self.width = self.height = 0
        self._read()          # 先抓一帧拿尺寸

    def _raw(self):
        if not SU:
            raise RuntimeError("抓屏需要 root（su -c screencap）")
        b = _sh(["screencap"], binary=True, timeout=20)
        if len(b) < 16:
            raise RuntimeError("screencap 输出太短：%d B" % len(b))
        import struct as st
        w, h, fmt = st.unpack("<III", b[:12])
        if not (0 < w <= 8192 and 0 < h <= 8192):
            raise RuntimeError("screencap 头异常 w=%d h=%d" % (w, h))
        need = w * h * 4
        if len(b) == 12 + need:
            px = b[12:]
        elif len(b) == 16 + need:
            px = b[16:]       # 带 colorspace 的新头
        else:
            raise RuntimeError("screencap 长度不符：%d B，期望 %d/%d"
                               % (len(b), 12 + need, 16 + need))
        return w, h, px

    def _read(self):
        w, h, px = self._raw()
        self.width, self.height = w, h
        return px

    def grab(self):
        w, h, px = self._raw()
        self.width, self.height = w, h
        # screencap 的 raw 是 RGBA_8888（R,G,B,A 顺序，小端机器上就是 R 在前）
        out = bytearray(w * h * 3)
        out[0::3] = px[0::4]
        out[1::3] = px[1::4]
        out[2::3] = px[2::4]
        return bytes(out)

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


KEYMAP = {13: 66, 9: 61, 27: 4, 8: 67, 32: 62, 127: 67}   # X keysym/ASCII → Android keycode


class AndroidInput:
    name = "AndroidInput"

    def __init__(self):
        if not SU:
            raise RuntimeError("注入需要 root（su -c input）")

    def _in(self, *args):
        _sh(["input"] + [str(a) for a in args], timeout=10)

    def move(self, x, y):
        return          # Android 没有独立的"移动"，悬停无意义

    def button(self, btn, down):
        return          # 点击由 tap() 承担，按下/抬起不单独发

    def tap_at(self, x, y):
        self._in("tap", x, y)

    def scroll(self, dy):
        # 用相反方向的滑动模拟滚轮
        self._in("swipe", 540, 900, 540, 900 - int(dy) * 60, 80)

    def key_sym(self, vk, down):
        if down:
            self._in("keyevent", int(vk))

    def key(self, name, down):
        if not down:
            return
        if len(name) == 1 and ord(name) < 128:
            self._in("text", name.replace(" ", "%s"))
            return
        kc = KEYMAP.get(ord(name[0]) if len(name) == 1 else -1)
        if kc:
            self._in("keyevent", kc)

    def tap(self, name):
        self.key(name, True)

    def close(self):
        pass


def cmd_check():
    info = detect()
    print("平台        : %s" % info["platform"])
    print("Termux      : %s" % ("是" if info["termux"] else "否"))
    print("root(su)    : %s" % (info["su"] or "无"))
    print("screencap   : %s" % (info["screencap"] or "无"))
    print("input       : %s" % (info["input"] or "无"))
    can_serve = bool(info["root"] and info["screencap"] and info["input"])
    print("→ 被控端    : %s" % ("可跑（root 抓屏 + input 注入）" if can_serve else "不可（要 root）"))
    print("→ 控制端    : 任何 Android 都能跑（python3 android_agent.py client --host ...）")
    return 0 if can_serve else 2


def cmd_serve(a):
    import notice
    rc = notice.gate(a.port, a.notice, os.getpid())
    if rc:
        return rc
    sc = AndroidScreen(tile=a.tile)
    ip = AndroidInput()
    print("[droid] 屏幕 %dx%d，抓屏 %s" % (sc.width, sc.height, sc.name), flush=True)
    rdlink.DeskServer(a.token, bind=a.bind, port=a.port, fps=a.fps, tile=a.tile,
                      screen=sc, inp=ip, verbose=True).serve_forever()


def cmd_client(a):
    import seal as _sm
    import pairing
    csk, cpub = _sm.gen_keypair()
    pairing.add(cpub.hex(), "selfcheck")
    c = rdlink.DeskClient(a.token, a.host, a.port, pair_ident=(csk, cpub))
    meta = c.connect()
    print("连上 %dx%d 后端=%s" % (meta["w"], meta["h"], meta.get("name", "?")))
    t0 = time.time()
    n = 0
    while time.time() - t0 < a.seconds:
        f, cnt, wire = c.poll(0.2)
        if f:
            n += 1
    print("%d 帧 / %.1fs = %.1f fps" % (n, a.seconds, n / a.seconds))
    c.close()


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check")
    sp = sub.add_parser("serve")
    sp.add_argument("--port", type=int, default=7950)
    sp.add_argument("--bind", default="0.0.0.0")
    sp.add_argument("--token", default="")
    sp.add_argument("--token-file", default="")
    sp.add_argument("--token-stdin", action="store_true")
    sp.add_argument("--notice", default="on", choices=["on", "off", "strict"])
    sp.add_argument("--fps", type=float, default=5)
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
    if a.cmd == "check":
        return cmd_check()
    return cmd_serve(a) if a.cmd == "serve" else cmd_client(a)


if __name__ == "__main__":
    sys.exit(main() or 0)
