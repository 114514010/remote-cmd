"""vnc_server.py —— RFB 3.8 兼容服务端（Remmina / Vinagre / KRDC 能直接连）

为什么要有这个：现成的 VNC 客户端不会说我们的私有协议。这里开一个标准 RFB 口，
让"兼容入口"真的能用。

安全边界（代码里强制，不靠自觉）：
  * 默认只绑 127.0.0.1；绑别的地址要显式 --allow-nonlocal
  * 非本机绑定必须同时满足两条，少一条就直接拒绝启动：
      1. 给 --tls-cert / --tls-key，走 TLS 1.2+（M5）
      2. 给口令（--token-file / --token-stdin）
    RFB 自带的认证在握手阶段是明文交换的，同网段抓包直接能看到口令，
    加多少口令都只是裸奔——所以没证书就不允许绑出去。
  * 只支持 security type 1 (None)：不做 VncAuth 的 DES 挑战，
    因为标准库没有 DES，而自己写 DES 只会把安全性降到"看起来加密"

支持的编码：
  * Raw (0)
  * Zlib (6) —— 默认，zlib 是标准库
像素格式固定 32bpp / depth 24 / BGRX little-endian（VNC 客户端最通用的一种）。
"""
import argparse
import hmac
import os
import select
import socket
import ssl
import struct
import sys
import threading
import time
import zlib

import x11input
import x11screen

RFB = b"RFB 003.008\n"
WARN = "VNC 兼容模式：本通道为无认证明文（security type None），仅限本机或隧道"


class VncError(RuntimeError):
    pass


def _recv(sock, n):
    buf = b""
    while len(buf) < n:
        d = sock.recv(n - len(buf))
        if not d:
            raise VncError("客户端断开")
        buf += d
    return buf


class VncServer:
    def __init__(self, bind="127.0.0.1", port=5901, display=None,
                 allow_nonlocal=False, encoding="zlib", verbose=True, token=None,
                 tls_cert=None, tls_key=None):
        nonlocal_bind = bind not in ("127.0.0.1", "localhost", "::1")
        if nonlocal_bind and not allow_nonlocal:
            raise VncError("拒绝把无认证 VNC 绑到 %s（要开就加 --allow-nonlocal，并配 --token-file）" % bind)
        if nonlocal_bind and not (tls_cert and tls_key):
            raise VncError(
                "拒绝把 VNC 绑到 %s：非本机绑定必须走 TLS。\n"
                "  RFB 自带的认证在握手阶段是明文交换的，同网段抓包直接能看到口令，\n"
                "  加多少口令都只是裸奔。给 --tls-cert / --tls-key 再试；\n"
                "  没有证书就把 --bind 留 127.0.0.1，外面套 SSH 隧道（标准客户端照常用）。" % bind)
        if nonlocal_bind and not token:
            raise VncError(
                "非本机绑定除了 TLS 还要给口令（两层都要）：用 --token-file / --token-stdin。")
        self.tls_cert = tls_cert
        self.tls_key = tls_key
        self.token = token
        self.bind = bind
        self.port = port
        self.display = display
        self.encoding = encoding
        self.verbose = verbose
        self.screen = None
        self.inp = None
        self.stats = {"clients": 0, "updates": 0, "rects": 0, "bytes": 0}

    def _log(self, *a):
        if self.verbose:
            print("[vnc]", *a, flush=True)

    def serve_forever(self, stop=None):
        self.screen = x11screen.X11Screen(self.display)
        self.screen.enable_damage()
        self.inp = x11input.X11Input(self.display)
        self._log(WARN)
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((self.bind, self.port))
        ls.listen(2)
        tls_ctx = None
        if self.tls_cert and self.tls_key:
            tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_ctx.load_cert_chain(self.tls_cert, self.tls_key)
            self._log("TLS 已启用（%s）" % self.tls_cert)
        self._log("监听 %s:%d  %dx%d  encoding=%s"
                  % (self.bind, self.port, self.screen.width, self.screen.height,
                     self.encoding))
        try:
            while True:
                if stop is not None and stop.is_set():
                    break
                r, _, _ = select.select([ls], [], [], 0.5)
                if not r:
                    continue
                conn, addr = ls.accept()
                if tls_ctx is not None:
                    try:
                        conn = tls_ctx.wrap_socket(conn, server_side=True)
                    except (ssl.SSLError, OSError) as e:
                        self._log("TLS 握手失败，丢弃 %s:%d：%s" % (addr[0], addr[1], e))
                        try:
                            conn.close()
                        except OSError:
                            pass
                        continue
                self._log("VNC 客户端连入 %s:%d%s" % (addr[0], addr[1],
                                                    " [TLS]" if tls_ctx else ""))
                try:
                    self._session(conn)
                except (VncError, OSError, ValueError) as e:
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

    # ------------------------------------------------------------------
    def _session(self, conn):
        self.stats["clients"] += 1
        conn.settimeout(10)
        if self.token:
            # 非本机绑定时多一道明文前置口令：标准客户端不知道这一步，走它就必须配隧道
            buf = b""
            while not buf.endswith(b"\n") and len(buf) < 128:
                c = conn.recv(1)
                if not c:
                    raise VncError("口令行为空")
                buf += c
            got = buf.strip().decode("utf-8", "replace")
            if not hmac.compare_digest(got, self.token):
                raise VncError("口令不符")
        conn.sendall(RFB)
        ver = _recv(conn, 12)
        if not ver.startswith(b"RFB 003."):
            raise VncError("不是 RFB 客户端：%r" % ver)
        # 只给一种安全类型：None
        conn.sendall(b"\x01\x01")
        chosen = _recv(conn, 1)
        if chosen != b"\x01":
            raise VncError("客户端要求安全类型 %d，本服务只提供 None" % chosen[0])
        conn.sendall(struct.pack(">I", 0))  # SecurityResult OK
        _recv(conn, 1)                      # ClientInit(shared)

        w, h = self.screen.width, self.screen.height
        name = ("remote-cmd %dx%d" % (w, h)).encode()
        pf = struct.pack(">BBBBHHHBBBxxx", 32, 24, 0, 1, 255, 255, 255,
                         16, 8, 0)
        conn.sendall(struct.pack(">HH", w, h) + pf + struct.pack(">I", len(name)) + name)
        conn.settimeout(None)
        self._log("握手完成 %s" % (name.decode(),))

        self.screen.prev = None
        pending_full = True
        encodings = {0}
        while True:
            mtype = _recv(conn, 1)[0]
            if mtype == 0:                       # SetPixelFormat
                _recv(conn, 3 + 16)
            elif mtype == 2:                     # SetEncodings（type + pad + n）
                _recv(conn, 1)                   # padding
                n = struct.unpack(">H", _recv(conn, 2))[0]
                data = _recv(conn, 4 * n) if n else b""
                encodings = {struct.unpack(">i", data[i * 4:i * 4 + 4])[0]
                             for i in range(n)}
                self._log("客户端支持编码 %s" % sorted(encodings))
            elif mtype == 3:                     # FramebufferUpdateRequest
                inc, x, y, rw, rh = struct.unpack(">BHHHH", _recv(conn, 9))
                self._send_update(conn, x, y, rw, rh, bool(inc), encodings)
            elif mtype == 4:                     # KeyEvent
                # KeyEvent = type(1) + down(1) + pad(2) + keysym(4)，type 已读 → 还剩 7
                _kb = _recv(conn, 7)
                down = _kb[0]
                key = struct.unpack(">I", _kb[3:7])[0]
                self.inp.key_sym(key, bool(down))
            elif mtype == 5:                     # PointerEvent
                # PointerEvent = type(1) + mask(1) + x(2) + y(2)，type 已经读过了
                mask, px, py = struct.unpack(">BHH", _recv(conn, 5))
                self.inp.move(px, py)
                for bit, btn in ((1, 1), (2, 2), (4, 3)):
                    down = bool(mask & bit)
                    self.inp.button(btn, down)
            elif mtype == 6:                     # ClientCutText（暂不接收）
                l = struct.unpack(">xxxI", _recv(conn, 7))[0]
                if l:
                    _recv(conn, l)
            else:
                raise VncError("不认识的客户端消息类型 %d" % mtype)

    def _rects(self):
        """拿增量矩形：[(x,y,w,h,rgb_bytes), ...]"""
        pkt = self.screen.frame_damage("light")
        ver, w, h, tile, n = x11screen.HDR.unpack_from(pkt, 0)
        off = x11screen.HDR.size
        out = []
        for _ in range(n):
            x, y, bw, bh, cl = x11screen.BLK.unpack_from(pkt, off)
            off += x11screen.BLK.size
            z = pkt[off:off + cl]
            off += cl
            out.append((x, y, bw, bh, zlib.decompress(z)))
        return w, h, out

    def _send_update(self, conn, rx, ry, rw, rh, incremental, encodings):
        if self.screen.prev is None:
            # 首次整屏一次给完，别拆成 500 个小矩形
            rgb = self.screen.grab()
            self.screen.prev = bytearray(rgb)
            w, h, rects = self.screen.width, self.screen.height, [(0, 0, self.screen.width, self.screen.height, rgb)]
        else:
            w, h, rects = self._rects()
        if rx or ry:
            fw, fh = min(w, rx + rw), min(h, ry + rh)
            if fw != w or fh != h:
                rects = [r for r in rects if r[0] < fw and r[1] < fh]
        use_zlib = (6 in encodings) and self.encoding == "zlib"
        payload = bytearray()
        sent = 0
        for (x, y, bw, bh, rgb) in rects:
            # RGB → BGRX
            px = bytearray(bw * bh * 4)
            px[0::4] = rgb[2::3]
            px[1::4] = rgb[1::3]
            px[2::4] = rgb[0::3]
            if use_zlib:
                z = zlib.compress(bytes(px), 1)
                header = struct.pack(">HHHHi", x, y, bw, bh, 6)
                payload += header + struct.pack(">I", len(z)) + z
                sent += len(z) + 16
            else:
                header = struct.pack(">HHHHi", x, y, bw, bh, 0)
                payload += header + bytes(px)
                sent += len(px) + 12
        conn.sendall(struct.pack(">BxH", 0, len(rects)) + bytes(payload))
        self.stats["updates"] += 1
        self.stats["rects"] += len(rects)
        self.stats["bytes"] += sent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5901)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--display", default=None)
    ap.add_argument("--allow-nonlocal", action="store_true")
    ap.add_argument("--token", default="")
    ap.add_argument("--token-file", default="")
    ap.add_argument("--token-stdin", action="store_true")
    ap.add_argument("--tls-cert", default="", help="非本机绑定必填：证书链 PEM")
    ap.add_argument("--tls-key", default="", help="非本机绑定必填：私钥 PEM")
    ap.add_argument("--encoding", default="zlib", choices=["zlib", "raw"])
    a = ap.parse_args()
    tok = ""
    if a.token_stdin:
        tok = sys.stdin.readline().strip()
    elif a.token_file:
        with open(a.token_file, "r", encoding="utf-8") as f:
            tok = f.read().strip()
    else:
        tok = a.token
    try:
        VncServer(a.bind, a.port, a.display, a.allow_nonlocal,
                  a.encoding, token=tok,
                  tls_cert=a.tls_cert or None,
                  tls_key=a.tls_key or None).serve_forever()
    except VncError as e:
        print("拒绝启动：%s" % e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
