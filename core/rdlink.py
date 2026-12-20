"""rdlink.py —— 加密桌面通道（TCP 直连）

线上格式：
    每条消息  u32 大端长度 + 载荷；载荷 = nonce(12) + AEAD(明文)
    明文首字节是类型：
        C→S  0x10 鼠标移动(x,y u16)  0x11 按键(btn,down)  0x12 键盘(down,len,keysym)
             0x13 滚轮(i16)         0x04 请求全量帧
        S→C  0x01 元信息(json)       0x02 帧(x11screen 包)  0x03 心跳

握手：
    C→S  b"RC4H" + eph(32) + HMAC(psk, 前面)
    S→C  b"RC4K" + eph(32) + HMAC(psk, 前面 + 客户端 eph)
    会话密钥 K = HKDF(X25519(eph_c, eph_s), salt=eph_c+eph_s, info="rc4-desktop")
    aad 分方向（rc4d-c2s / rc4d-s2c），防跟方向重放
PSK 就是通道口令（chan.cfg 的 TOKEN）；没有 PSK 谁也别想握手。

用法：
    python3 rdlink.py serve  --port 7901 --token <口令> [--fps 8]
    python3 rdlink.py client --host 1.2.3.4 --port 7901 --token <口令> --png out.png
    python3 rdlink.py selftest
"""
import argparse
import hashlib
import hmac
import json
import os
import select
import socket
import struct
import sys
import time

import seal
try:
    import x11input
except Exception:      # 非 X11 平台
    x11input = None
import framed
try:                    # 只有 Linux 端才有 X11 后端
    import x11screen
except Exception:
    x11screen = None
try:
    import x11shm
except Exception:      # 非 X11 平台（Windows / 纯 Wayland）
    x11shm = None

MAGIC_C = b"RC4H"
MAGIC_S = b"RC4K"
AAD_C2S = b"rc4d-c2s"
AAD_S2C = b"rc4d-s2c"
KDF_INFO = b"rc4-desktop"
MAXRM = 32 << 20


class LinkError(RuntimeError):
    pass


# ------------------------------------------------------------------ 分帧
class FrameReader:
    def __init__(self):
        self.buf = bytearray()

    def feed(self, data):
        self.buf += data
        out = []
        while len(self.buf) >= 4:
            n = struct.unpack_from(">I", self.buf, 0)[0]
            if n == 0 or n > MAXRM:
                raise LinkError("帧长度异常：%d" % n)
            if len(self.buf) < 4 + n:
                break
            out.append(bytes(self.buf[4:4 + n]))
            del self.buf[:4 + n]
        return out


def send_msg(sock, payload):
    sock.sendall(struct.pack(">I", len(payload)) + payload)


# --------------------------------------------------------------- 握手
def _hmac(psk, body):
    return hmac.new(psk.encode("utf-8"), body, hashlib.sha256).digest()


def server_handshake(conn, psk, timeout=6.0):
    conn.settimeout(timeout)
    fr = FrameReader()
    first = None
    while first is None:
        d = conn.recv(65536)
        if not d:
            raise LinkError("对方在握手时断开")
        msgs = fr.feed(d)
        if msgs:
            first = msgs[0]
    if len(first) != 68 or first[:4] != MAGIC_C:
        raise LinkError("握手包格式不对")
    ceph = first[4:36]
    if not hmac.compare_digest(first[36:68], _hmac(psk, first[:36])):
        raise LinkError("握手 MAC 不符：口令不对（或对方没有口令）")
    sk, spub = seal.gen_keypair()
    body = MAGIC_S + spub
    send_msg(conn, body + _hmac(psk, body + ceph))
    shared = seal.x25519(sk, ceph)
    key = seal.hkdf(shared, ceph + spub, KDF_INFO, 32)
    conn.settimeout(None)
    return key


def client_handshake(conn, psk, timeout=6.0):
    conn.settimeout(timeout)
    sk, cpub = seal.gen_keypair()
    body = MAGIC_C + cpub
    send_msg(conn, body + _hmac(psk, body))
    fr = FrameReader()
    msgs = []
    while not msgs:
        d = conn.recv(65536)
        if not d:
            raise LinkError("对端在握手时断开")
        msgs = fr.feed(d)
    msg = msgs[0]
    leftover = msgs[1:]
    if len(msg) != 68 or msg[:4] != MAGIC_S:
        raise LinkError("握手应答格式不对")
    spub = msg[4:36]
    if not hmac.compare_digest(msg[36:68], _hmac(psk, msg[:36] + cpub)):
        raise LinkError("握手应答 MAC 不符：口令不对")
    shared = seal.x25519(sk, spub)
    key = seal.hkdf(shared, cpub + spub, KDF_INFO, 32)
    conn.settimeout(None)
    # 服务端常常把应答和元信息帧一起发过来，剩下的必须交回调用方，不能丢
    return key, leftover


def _seal(key, aad, plain):
    nonce = os.urandom(12)
    return nonce + seal.aead_seal(key, nonce, aad, plain)


def _open(key, aad, blob):
    if len(blob) < 13:
        raise LinkError("消息太短")
    return seal.aead_open(key, blob[:12], aad, blob[12:])


# ------------------------------------------------------------- 服务端
class DeskServer:
    def __init__(self, psk, bind="127.0.0.1", port=7901, fps=8.0,
                 quality="light", tile=64, display=None, verbose=True,
                 use_damage=True, use_shm=True, screen=None, inp=None):
        if not psk:
            raise LinkError("没有口令就不给开桌面（拒绝启动）")
        self.psk = psk
        self.bind = bind
        self.port = port
        self.fps = max(1.0, float(fps))
        self.quality = quality
        self.tile = tile
        self.display = display
        self.verbose = verbose
        self.use_damage = use_damage
        self.use_shm = use_shm
        self.backend = "?"
        self._screen_in = screen      # 外部注入的后端（Windows / Android）
        self._inp_in = inp
        self.screen = None
        self.inp = None
        self.stats = {"frames": 0, "bytes": 0, "events": 0, "denied": 0}

    def _log(self, *a):
        if self.verbose:
            print("[desk-srv]", *a, flush=True)

    def serve_forever(self, stop=None):
        if self._screen_in is not None:
            self.screen = self._screen_in
            self.backend = getattr(self.screen, "name", "injected")
        elif self.use_shm and x11shm is not None and x11screen is not None:
            self.screen, self.backend = x11shm.open_best(self.display, tile=self.tile, prefer_shm=True)
        elif x11screen is not None:
            self.screen = x11screen.X11Screen(self.display, tile=self.tile)
            self.backend = "XGetImage"
        else:
            raise LinkError("没有抓屏后端：这一端请用 screen= 注入本平台后端")
        self.inp = self._inp_in or (x11input.X11Input(self.display) if x11input else None)
        if self.inp is None:
            raise LinkError("没有可用的输入注入后端")
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        ls.bind((self.bind, self.port))
        ls.listen(4)
        self._log("监听 %s:%d  %dx%d  fps=%.1f quality=%s  抓屏=%s"
                  % (self.bind, self.port, self.screen.width, self.screen.height,
                     self.fps, self.quality, self.backend))
        try:
            while True:
                if stop is not None and stop.is_set():
                    break
                r, _, _ = select.select([ls], [], [], 0.5)
                if not r:
                    continue
                conn, addr = ls.accept()
                self._log("连入 %s:%d，开始握手" % addr)
                try:
                    self._session(conn, addr, stop)
                except (LinkError, OSError, ValueError) as e:
                    self.stats["denied"] += 1
                    self._log("会话结束：%s" % e)
                finally:
                    try:
                        conn.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                    try:
                        conn.close()
                    except Exception:
                        pass
        finally:
            ls.close()
            if self.screen:
                self.screen.close()
            if self.inp:
                self.inp.close()
            self._log("退出，统计 %s" % self.stats)

    def _session(self, conn, addr, stop):
        key = server_handshake(conn, self.psk)
        self._log("握手完成，会话密钥已协商（AEAD 已开）")
        meta = json.dumps({"w": self.screen.width, "h": self.screen.height,
                           "tile": self.tile, "fps": self.fps,
                           "quality": self.quality, "proto": "rc4-desktop",
                           "name": socket.gethostname()}).encode()
        send_msg(conn, _seal(key, AAD_S2C, b"\x01" + meta))
        fr = FrameReader()
        self.screen.prev = None
        next_frame = time.time()
        interval = 1.0 / self.fps
        while True:
            if stop is not None and stop.is_set():
                return
            now = time.time()
            wait = max(0.0, min(interval, next_frame - now))
            r, _, _ = select.select([conn], [], [], wait)
            if r:
                try:
                    d = conn.recv(65536)
                except OSError:
                    return
                if not d:
                    self._log("对端关闭")
                    return
                for blob in fr.feed(d):
                    try:
                        plain = _open(key, AAD_C2S, blob)
                    except ValueError as e:
                        self._log("事件解密失败，丢弃：%s" % e)
                        continue
                    self._apply(plain)
            if time.time() >= next_frame:
                try:
                    pkt = (self.screen.frame_damage(self.quality) if self.use_damage
                           else self.screen.frame(self.quality))
                    send_msg(conn, _seal(key, AAD_S2C, b"\x02" + pkt))
                    self.stats["frames"] += 1
                    self.stats["bytes"] += len(pkt)
                except OSError:
                    return
                next_frame = time.time() + interval

    def _apply(self, plain):
        if not plain:
            return
        t = plain[0]
        try:
            if t == 0x10:
                x, y = struct.unpack(">HH", plain[1:5])
                self.inp.move(x, y)
            elif t == 0x11:
                self.inp.button(plain[1], bool(plain[2]))
            elif t == 0x12:
                down = plain[1]
                n = struct.unpack(">H", plain[2:4])[0]
                self.inp.key(plain[4:4 + n].decode("utf-8"), bool(down))
            elif t == 0x13:
                self.inp.scroll(struct.unpack(">h", plain[1:3])[0])
            elif t == 0x04:
                self.screen.prev = None
            self.stats["events"] += 1
        except Exception as e:
            self._log("注入失败：%r" % (e,))


# ------------------------------------------------------------- 客户端
class DeskClient:
    def __init__(self, psk, host="127.0.0.1", port=7901, timeout=8.0):
        if not psk:
            raise LinkError("没有口令连不上")
        self.psk = psk
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None
        self.key = None
        self.meta = {}
        self.prev = None
        self.fr = FrameReader()

    def connect(self):
        s = socket.create_connection((self.host, self.port), timeout=self.timeout)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(self.timeout)
        self.sock = s
        self.key, leftover = client_handshake(s, self.psk)
        for blob in leftover:
            plain = _open(self.key, AAD_S2C, blob)
            if plain[0] == 0x01:
                self.meta = json.loads(plain[1:].decode())
        while not self.meta:
            try:
                d = s.recv(65536)
            except socket.timeout:
                raise LinkError("连上了但没等到元信息")
            if not d:
                raise LinkError("对端在发元信息前断开")
            for blob in self.fr.feed(d):
                plain = _open(self.key, AAD_S2C, blob)
                if plain[0] == 0x01:
                    self.meta = json.loads(plain[1:].decode())
        s.settimeout(None)
        return self.meta

    def _send(self, plain):
        send_msg(self.sock, _seal(self.key, AAD_C2S, plain))

    def move(self, x, y):
        self._send(b"\x10" + struct.pack(">HH", int(x), int(y)))

    def button(self, btn, down):
        self._send(b"\x11" + bytes([btn, 1 if down else 0]))

    def key(self, name, down):
        b = name.encode("utf-8")
        self._send(b"\x12" + bytes([1 if down else 0]) + struct.pack(">H", len(b)) + b)

    def tap(self, name):
        self.key(name, True)
        self.key(name, False)

    def scroll(self, dy):
        self._send(b"\x13" + struct.pack(">h", int(dy)))

    def request_full(self):
        self._send(b"\x04")

    def poll(self, timeout=1.0):
        """收一次，返回 (最后一帧 or None, 本次解出的帧数)"""
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return None, 0, 0
        d = self.sock.recv(1 << 20)
        if not d:
            raise LinkError("对端关闭")
        out = None
        cnt = 0
        wire = 0
        for blob in self.fr.feed(d):
            wire += len(blob)
            plain = _open(self.key, AAD_S2C, blob)
            if plain[0] == 0x02:
                w, h, rgb = framed.decode_frame(plain[1:], self.prev)
                self.prev = rgb
                out = (w, h, rgb)
                cnt += 1
        return out, cnt, wire

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


# ------------------------------------------------------------- 自检
def selftest(port=7911, seconds=6.0):
    import secrets
    import threading

    psk = "selftest-" + secrets.token_hex(8)
    stop = threading.Event()
    srv = DeskServer(psk, port=port, fps=8.0)
    th = threading.Thread(target=srv.serve_forever, args=(stop,), daemon=True)
    th.start()
    time.sleep(0.8)

    cli = DeskClient(psk, port=port)
    t0 = time.time()
    meta = cli.connect()
    print("[握手] %.0f ms  meta=%s" % ((time.time() - t0) * 1000, meta))

    # 错口令必须被拒
    bad = DeskClient("wrong-" + psk, port=port)
    try:
        bad.connect()
        print("[错口令] FAIL 竟然连上了")
    except (LinkError, OSError, ValueError) as e:
        print("[错口令] OK  被拒：%s" % e)
    finally:
        bad.close()

    # 注入：移动 + 点击 + 键盘
    probe = x11input.X11Input()
    cli.move(321, 234)
    time.sleep(0.35)
    print("[注入] move(321,234) → 服务端光标 %s" % (probe.pos(),))

    frames = []
    ok_frames = 0
    t_start = time.time()
    last = None
    while time.time() - t_start < seconds:
        f, c, _wb = cli.poll(timeout=0.5)
        ok_frames += c
        if f:
            last = f
    dur = time.time() - t_start
    print("[帧流] %.1f 秒收到 %d 帧  实测 %.1f fps  服务端统计 %s"
          % (dur, ok_frames, ok_frames / dur, srv.stats))
    if last:
        w, h, rgb = last
        n = framed.write_png("/tmp/rdlink-last.png", w, h, rgb)
        print("[帧流] 最后一帧 %dx%d → /tmp/rdlink-last.png (%d 字节)" % (w, h, n))
        # 画面内容校验：和本地直抓比较
        s2 = x11screen.X11Screen()
        raw = s2.grab()
        s2.close()
        diff = sum(1 for i in range(0, len(raw), 4099) if raw[i] != rgb[i])
        print("[帧流] 与本地直抓抽样比对：%d 个采样点不一致（0 = 画面一致）" % diff)
    cli.close()
    stop.set()
    time.sleep(0.6)
    print("[完成] 服务端最终统计 %s" % srv.stats)
    return 0


def _resolve_token(a, ap):
    """口令优先从 stdin / 文件来：argv 里的口令 ps 和 /proc/<pid>/cmdline 都能看见。"""
    if getattr(a, "token_stdin", False):
        t = sys.stdin.readline().strip()
    elif getattr(a, "token_file", ""):
        with open(a.token_file, "r", encoding="utf-8") as f:
            t = f.read().strip()
    else:
        t = getattr(a, "token", "")
        if t:
            print("[warn] --token 会出现在 ps 里，建议改 --token-stdin 或 --token-file",
                  file=sys.stderr)
    if not t:
        ap.error("没给口令：用 --token-stdin（推荐）/ --token-file / --token")
    return t


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    s1 = sub.add_parser("serve")
    s1.add_argument("--port", type=int, default=7901)
    s1.add_argument("--bind", default="127.0.0.1")
    s1.add_argument("--token", default="")
    s1.add_argument("--token-file", default="")
    s1.add_argument("--token-stdin", action="store_true")
    s1.add_argument("--fps", type=float, default=8.0)
    s1.add_argument("--quality", default="light", choices=["light", "smooth"])
    s1.add_argument("--tile", type=int, default=64)
    s1.add_argument("--damage", dest="damage", action="store_true", default=True)
    s1.add_argument("--no-damage", dest="damage", action="store_false")
    s1.add_argument("--shm", dest="shm", action="store_true", default=True)
    s1.add_argument("--no-shm", dest="shm", action="store_false")
    s1.add_argument("--notice", default="on", choices=["on", "off", "strict"],
                    help="on=必须弹提示(默认) off=允许静默 strict=弹不出就退出")
    s2 = sub.add_parser("client")
    s2.add_argument("--host", default="127.0.0.1")
    s2.add_argument("--port", type=int, default=7901)
    s2.add_argument("--token", default="")
    s2.add_argument("--token-file", default="")
    s2.add_argument("--token-stdin", action="store_true")
    s2.add_argument("--png", default="")
    s2.add_argument("--seconds", type=float, default=5.0)
    s3 = sub.add_parser("selftest")
    s3.add_argument("--port", type=int, default=7911)
    s3.add_argument("--seconds", type=float, default=6.0)
    a = ap.parse_args()

    if a.mode in ("serve", "client"):     # selftest 自己造口令，不该要 --token
        a.token = _resolve_token(a, ap)
    if a.mode == "serve":
        import notice
        rc = notice.gate(a.port, a.notice, os.getpid())
        if rc:
            return rc
        DeskServer(a.token, bind=a.bind, port=a.port, fps=a.fps,
                   quality=a.quality, tile=a.tile,
                   use_damage=a.damage, use_shm=a.shm).serve_forever()
    elif a.mode == "client":
        c = DeskClient(a.token, a.host, a.port)
        print("meta:", c.connect())
        t0 = time.time()
        n = 0
        nbytes = 0
        last = None
        while time.time() - t0 < a.seconds:
            frame, cnt, wb = c.poll(0.5)
            n += cnt
            nbytes += wb
            if frame:
                last = frame
        dt = time.time() - t0
        print("收到 %d 帧 / %.1f 秒 = %.1f fps  链路 %.1f KB/s（%.1f KB/帧）"
              % (n, dt, n / dt, nbytes / dt / 1024, nbytes / max(1, n) / 1024))
        if last and a.png:
            print("PNG:", a.png, framed.write_png(a.png, last[0], last[1], last[2]), "字节")
        c.close()
    else:
        return selftest(a.port, a.seconds)
    return 0


if __name__ == "__main__":
    sys.exit(main())
