"""vnc_client.py —— 标准 RFB 3.8 客户端（连别人家的 VNC 服务器）

    python3 vnc_client.py --host 192.168.1.10 --port 5900 --seconds 5 --png /tmp/a.png
    python3 vnc_client.py --host ... --move 640,360 --click --type "hello"

支持编码 Raw(0) / Zlib(6) / CopyRect(1)，增量请求；不含认证（只支持安全类型 None），
碰到要密码的服务器会明确拒绝而不是空转。
"""
import argparse
import socket
import ssl
import struct
import sys
import time
import zlib

import x11screen


def recv(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise RuntimeError("连接被对端关闭")
        b += d
    return b


class VncClient:
    def __init__(self, host, port, timeout=10, tls=False, tls_ca=None):
        self.s = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            if tls_ca:
                ctx.load_verify_locations(tls_ca)
            else:
                # 没有 CA 时只加密不校验证书链：够挡同网段嗅探，挡不住主动 MITM。
                # 要防 MITM 就给 --tls-ca。
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self.s = ctx.wrap_socket(self.s, server_hostname=host)
        self.w = self.h = 0
        self.fb = None
        self.got_bytes = 0
        self.frames = 0        # 有内容的帧
        self.empty = 0         # 空 update（画面没变）

    def handshake(self):
        ver = recv(self.s, 12)
        if not ver.startswith(b"RFB "):
            raise RuntimeError("不是 VNC 服务：%r" % ver)
        self.s.sendall(b"RFB 003.008\n")
        n = recv(self.s, 1)[0]
        if n == 0:
            ln = struct.unpack(">I", recv(self.s, 4))[0]
            raise RuntimeError("服务端拒绝：" + recv(self.s, ln).decode("utf-8", "replace"))
        types = list(recv(self.s, n))
        if 1 not in types:
            raise RuntimeError("服务端要求认证（类型 %s），本客户端只支持 None" % types)
        self.s.sendall(bytes([1]))
        if struct.unpack(">I", recv(self.s, 4))[0] != 0:
            raise RuntimeError("认证失败")
        self.s.sendall(b"\x01")
        self.w, self.h = struct.unpack(">HH", recv(self.s, 4))
        self.pf = recv(self.s, 16)
        nl = struct.unpack(">I", recv(self.s, 4))[0]
        self.name = recv(self.s, nl).decode("utf-8", "replace")
        if self.pf[0] != 32:
            raise RuntimeError("服务端像素格式 %d bpp，只支持 32" % self.pf[0])
        self.fb = bytearray(self.w * self.h * 3)
        self.s.sendall(struct.pack(">BBHiii", 2, 0, 3, 0, 6, 1))
        return self.w, self.h, self.name

    def request(self, incremental=True):
        self.s.sendall(struct.pack(">BBHHHH", 3, 1 if incremental else 0, 0, 0, self.w, self.h))

    def read_update(self):
        t = recv(self.s, 1)[0]
        if t != 0:
            raise RuntimeError("期望 FramebufferUpdate，收到 %d" % t)
        recv(self.s, 1)
        nr = struct.unpack(">H", recv(self.s, 2))[0]
        for _ in range(nr):
            x, y, w, h, enc = struct.unpack(">HHHHi", recv(self.s, 12))
            if enc == 0:
                data = recv(self.s, w * h * 4)
                self.got_bytes += len(data)
                self._blit(x, y, w, h, data)
            elif enc == 6:
                ln = struct.unpack(">I", recv(self.s, 4))[0]
                data = zlib.decompress(recv(self.s, ln))
                self.got_bytes += ln
                self._blit(x, y, w, h, data)
            elif enc == 1:
                sx, sy = struct.unpack(">HH", recv(self.s, 4))
                self.got_bytes += 4
                self._copyrect(x, y, w, h, sx, sy)
            else:
                raise RuntimeError("不支持的编码 %d" % enc)
        if nr:
            self.frames += 1
        else:
            self.empty += 1
        return nr

    def _blit(self, x, y, w, h, data):
        W = self.w
        for row in range(h):
            src = row * w * 4
            dst = ((y + row) * W + x) * 3
            for i in range(dst, dst + w * 3, 3):
                j = src + (i - dst) // 3 * 4
                self.fb[i] = data[j + 2]
                self.fb[i + 1] = data[j + 1]
                self.fb[i + 2] = data[j]

    def _copyrect(self, x, y, w, h, sx, sy):
        W = self.w
        for row in range(h):
            s = ((sy + row) * W + sx) * 3
            d = ((y + row) * W + x) * 3
            self.fb[d:d + w * 3] = self.fb[s:s + w * 3]

    def move(self, x, y, mask=0):
        self.s.sendall(struct.pack(">BBHH", 5, mask, x, y))

    def click(self, x, y, right=False):
        m = 4 if right else 1
        self.move(x, y, m)
        self.move(x, y, 0)

    def key(self, keysym, down):
        self.s.sendall(struct.pack(">BBHI", 4, 1 if down else 0, 0, keysym))

    def type_text(self, text):
        for ch in text:
            ks = ord(ch) if ord(ch) < 128 else 0
            if ks:
                self.key(ks, True)
                self.key(ks, False)

    def close(self):
        self.s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5900)
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--png", default="")
    ap.add_argument("--move", default="")
    ap.add_argument("--click", action="store_true")
    ap.add_argument("--type", default="")
    ap.add_argument("--tls", action="store_true", help="对被控端 TLS 端口使用加密连接")
    ap.add_argument("--tls-ca", default="", help="校验用 CA 证书（不给则只加密不校验证书链）")
    a = ap.parse_args()

    c = VncClient(a.host, a.port, tls=a.tls, tls_ca=a.tls_ca or None)
    w, h, name = c.handshake()
    print("连上 %s:%d  %dx%d  name=%r" % (a.host, a.port, w, h, name))

    if a.move:
        x, y = [int(v) for v in a.move.split(",")]
        c.move(x, y)
        print("已发 pointer(%d,%d)" % (x, y))
    if a.click:
        c.click(w // 2, h // 2)
        print("已发 click(中心)")
    if a.type:
        c.type_text(a.type)
        print("已发键盘 %r" % a.type)

    t0 = time.time()
    first = True
    while time.time() - t0 < a.seconds:
        c.request(incremental=not first)
        first = False
        nr = c.read_update()
        # 空帧时退让，否则会把 CPU 和请求数打满（实测 1 秒能空转 2800 次）
        time.sleep(0.004 if nr else 0.02)
    dt = time.time() - t0
    print("有效帧 %d + 空 update %d / %.2fs → %.1f fps / %.1f KB/s"
          % (c.frames, c.empty, dt, c.frames / dt, c.got_bytes / 1024 / dt))
    if a.png:
        x11screen.write_png(a.png, w, h, bytes(c.fb))
        print("PNG →", a.png)
    c.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
