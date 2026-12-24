"""vnc_probe.py —— 最小 RFB 3.8 客户端（验证 vnc_server 协议是否正确）

不是给人用的 VNC 客户端，是给自检用的：
    python3 vnc_probe.py --host 127.0.0.1 --port 5901 --png /tmp/vnc.png
它会握手、要一帧、把画面拼出来、和本地直抓比对、发一个 PointerEvent 验证注入。
"""
import argparse
import socket
import struct
import sys
import zlib

import x11screen


def recv(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            raise RuntimeError("连接断开")
        b += d
    return b


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5901)
    ap.add_argument("--png", default="")
    a = ap.parse_args()

    s = socket.create_connection((a.host, a.port), timeout=10)
    ver = recv(s, 12)
    print("服务端版本 %r" % ver)
    s.sendall(b"RFB 003.008\n")
    n = recv(s, 1)[0]
    types = list(recv(s, n))
    print("安全类型 %s" % types)
    s.sendall(bytes([1]))          # 选 None
    if types and 1 in types:
        res = struct.unpack(">I", recv(s, 4))[0]
        print("SecurityResult", res)
        if res != 0:
            print("认证失败")
            return 2
    s.sendall(b"\x01")             # shared

    w, h = struct.unpack(">HH", recv(s, 4))
    pf = recv(s, 16)
    nl = struct.unpack(">I", recv(s, 4))[0]
    name = recv(s, nl).decode("utf-8", "replace")
    print("桌面 %dx%d  name=%r  pixelformat=%s" % (w, h, name, list(pf)))
    depth, bpp = pf[1], pf[0]

    s.sendall(struct.pack(">BBHii", 2, 0, 2, 0, 6))   # SetEncodings: Raw + Zlib
    s.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))  # 全量帧请求

    msg = recv(s, 1)[0]
    if msg != 0:
        print("没收到 FramebufferUpdate，收到消息类型 %d" % msg)
        return 3
    recv(s, 1)
    nr = struct.unpack(">H", recv(s, 2))[0]
    print("矩形数 %d" % nr)
    fb = bytearray(w * h * 3)
    total = 0
    for _ in range(nr):
        x, y, rw, rh, enc = struct.unpack(">HHHHi", recv(s, 12))
        if enc == 0:
            data = recv(s, rw * rh * 4)
            total += len(data)
        elif enc == 6:
            ln = struct.unpack(">I", recv(s, 4))[0]
            data = zlib.decompress(recv(s, ln))
            total += ln
        else:
            print("不支持的编码 %d" % enc)
            return 4
        for row in range(rh):
            src = row * rw * 4
            dst = ((y + row) * w + x) * 3
            for i in range(dst, dst + rw * 3, 3):
                j = src + ((i - dst) // 3) * 4
                fb[i] = data[j + 2]
                fb[i + 1] = data[j + 1]
                fb[i + 2] = data[j]
    print("收到 %d 矩形 / %d 字节" % (nr, total))

    if a.png:
        x11screen.write_png(a.png, w, h, bytes(fb))
        print("PNG →", a.png)
    try:
        import x11screen as xs
        loc = xs.X11Screen()
        raw = loc.grab()
        loc.close()
        diff = sum(1 for i in range(0, len(raw), 4099) if raw[i] != fb[i])
        print("与本地直抓抽样比对：%d 处不一致（0 = 一致）" % diff)
    except Exception as e:
        print("本地比对跳过：%r" % e)

    # 发一个 PointerEvent，验证注入
    ex, ey = w // 2, h // 3
    s.sendall(struct.pack(">BBHH", 5, 0, ex, ey))
    try:
        import time
        import x11input
        time.sleep(0.2)
        print("PointerEvent(%d,%d) → 服务端光标 %s" % (ex, ey, x11input.X11Input().pos()))
    except Exception as e:
        print("光标回读跳过：%r" % e)
    s.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
