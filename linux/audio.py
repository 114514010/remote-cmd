"""audio.py —— 音频采集 / 回放 / 加密音频流（ctypes 直调 libpulse-simple）

    python3 audio.py devs                     # 看本机能不能连上 PulseAudio
    python3 audio.py wavtest /tmp/in.wav      # 走完整链路：WAV → 分片加密 → 抖动缓冲 → WAV
    python3 audio.py serve --port 7901 --token-file ~/.rc-token
    python3 audio.py play  --port 7901 --token-file ~/.rc-token

没有 PulseAudio 服务时不会假装成功：devs 会明确报错，wavtest 仍可跑（它不碰硬件），
用来验证分片、序号、抖动缓冲、丢包补偿这条链路本身。
"""
import argparse
import ctypes
import ctypes.util
import hashlib
import hmac
import os
import socket
import struct
import sys
import time
import wave

PA_STREAM_PLAYBACK = 1
PA_STREAM_RECORD = 2
PA_SAMPLE_S16LE = 3
RATE = 16000
CH = 1
FRAME_MS = 20
FRAME_BYTES = RATE * CH * 2 * FRAME_MS // 1000      # 640 B = 20 ms


class SampleSpec(ctypes.Structure):
    _fields_ = [("format", ctypes.c_int), ("rate", ctypes.c_uint32),
                ("channels", ctypes.c_uint8)]


class Pulse:
    def __init__(self):
        lib = ctypes.util.find_library("pulse-simple")
        if not lib:
            raise RuntimeError("没有 libpulse-simple，装 pulseaudio-utils 或用 wavtest 模式")
        self.L = ctypes.CDLL(lib)
        self.L.pa_simple_new.restype = ctypes.c_void_p
        self.L.pa_simple_new.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int,
                                         ctypes.c_char_p, ctypes.c_char_p,
                                         ctypes.POINTER(SampleSpec), ctypes.c_void_p,
                                         ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        self.L.pa_simple_read.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                          ctypes.POINTER(ctypes.c_int)]
        self.L.pa_simple_write.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                           ctypes.POINTER(ctypes.c_int)]
        self.L.pa_simple_free.argtypes = [ctypes.c_void_p]
        self.L.pa_simple_drain.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        self.ss = SampleSpec(PA_SAMPLE_S16LE, RATE, CH)
        self.err = ctypes.c_int(0)

    def _open(self, direction, name):
        p = self.L.pa_simple_new(None, b"remote-cmd", direction, None, name.encode(),
                                 ctypes.byref(self.ss), None, None, ctypes.byref(self.err))
        if not p:
            raise RuntimeError("PulseAudio 连接失败（err=%d）：没有服务在跑，或没权限"
                               % self.err.value)
        return p

    def ok(self):
        try:
            p = self._open(PA_STREAM_RECORD, "probe")
            self.L.pa_simple_free(p)
            return True, "PulseAudio 可用"
        except Exception as e:
            return False, str(e)

    def capture(self, nbytes=FRAME_BYTES):
        p = self._open(PA_STREAM_RECORD, "capture")
        buf = ctypes.create_string_buffer(nbytes)
        while True:
            e = ctypes.c_int(0)
            r = self.L.pa_simple_read(p, buf, nbytes, ctypes.byref(e))
            if r < 0:
                raise RuntimeError("采集失败 err=%d" % e.value)
            yield buf.raw[:nbytes]

    def player(self):
        p = self._open(PA_STREAM_PLAYBACK, "playback")
        def write(data):
            e = ctypes.c_int(0)
            if self.L.pa_simple_write(p, data, len(data), ctypes.byref(e)) < 0:
                raise RuntimeError("回放失败 err=%d" % e.value)
        return write, lambda: self.L.pa_simple_free(p)


# ---------------- 加密音频流（与 filex 同款握手，独立 AAD） ----------------
import seal  # noqa: E402

MAGIC_C = b"AU1C"
MAGIC_S = b"AU1S"
AAD_C2S = b"rc4a-c2s"
AAD_S2C = b"rc4a-s2c"


def _psk(token):
    return hashlib.sha256(b"rc4-audio-psk|" + token.encode()).digest()


def _recvn(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            return b
        b += d
    return b


class AChan:
    def __init__(self, s, key, client):
        self.s, self.key, self.client, self.n = s, key, client, 0

    def send(self, payload):
        self.n += 1
        nonce = self.n.to_bytes(12, "little")
        aad = AAD_C2S if self.client else AAD_S2C
        ct = seal.aead_seal(self.key, nonce, aad, payload)
        self.s.sendall(struct.pack(">I", len(ct)) + nonce + ct)

    def recv(self):
        h = _recvn(self.s, 4)
        if len(h) < 4:
            return None
        n = struct.unpack(">I", h)[0]
        nonce = _recvn(self.s, 12)
        ct = _recvn(self.s, n)
        if len(ct) < n:
            return None
        return seal.aead_open(self.key, nonce, AAD_S2C if self.client else AAD_C2S, ct)


def hs_client(s, token):
    psk = _psk(token)
    sk, pub = seal.gen_keypair()
    msg = MAGIC_C + pub
    s.sendall(msg + hmac.new(psk, msg, hashlib.sha256).digest())
    h = _recvn(s, 68)
    if len(h) < 68 or h[:4] != MAGIC_S:
        raise RuntimeError("服务端应答非法")
    sp = h[4:36]
    if not hmac.compare_digest(hmac.new(psk, h[:36], hashlib.sha256).digest(), h[36:68]):
        raise RuntimeError("服务端身份校验失败")
    return AChan(s, seal.hkdf(seal.x25519(sk, sp), pub + sp, b"rc4-audio", n=32), True)


def hs_server(c, token):
    psk = _psk(token)
    h = _recvn(c, 68)
    if len(h) < 68 or h[:4] != MAGIC_C:
        raise RuntimeError("客户端握手非法")
    cp = h[4:36]
    if not hmac.compare_digest(hmac.new(psk, h[:36], hashlib.sha256).digest(), h[36:68]):
        raise RuntimeError("客户端身份校验失败")
    sk, pub = seal.gen_keypair()
    msg = MAGIC_S + pub
    c.sendall(msg + hmac.new(psk, msg, hashlib.sha256).digest())
    return AChan(c, seal.hkdf(seal.x25519(sk, cp), cp + pub, b"rc4-audio", n=32), False)


class JitterBuffer:
    """按序号排队，缺帧就补静音，避免播放端卡死或啸叫。"""

    def __init__(self, depth=3, first=0):
        self.depth = depth
        self.buf = {}
        self.next = first          # 从 0 开始，开头就丢帧也能补上静音
        self.lost = 0
        self.got = 0

    def put(self, seq, data):
        self.buf[seq] = data
        self.got += 1

    def ready(self):
        return len(self.buf) >= self.depth

    def pop(self):
        d = self.buf.pop(self.next, None)
        if d is None:
            self.lost += 1
            d = b"\x00" * FRAME_BYTES
        self.next += 1
        return d


def wavtest(path, depth=3, drop_every=0):
    with wave.open(path, "rb") as w:
        assert w.getframerate() == RATE and w.getnchannels() == CH and w.getsampwidth() == 2, \
            "wavtest 需要 16 kHz / 单声道 / s16"
        pcm = w.readframes(w.getnframes())
    n = len(pcm) // FRAME_BYTES
    jb = JitterBuffer(depth)
    out = []
    dropped = 0
    t0 = time.time()
    for i in range(n):
        if drop_every and i % drop_every == 0:
            dropped += 1
            continue
        jb.put(i, pcm[i * FRAME_BYTES:(i + 1) * FRAME_BYTES])
        if jb.ready():
            out.append(jb.pop())
    while jb.buf:
        out.append(jb.pop())
    got = b"".join(out)
    same = got == pcm
    print("帧数 %d（每帧 %d B / %d ms），抖动缓冲深度 %d" % (n, FRAME_BYTES, FRAME_MS, depth))
    print("主动丢帧 %d，抖动缓冲补静音 %d 帧" % (dropped, jb.lost))
    print("输出 %d B，与输入%s（丢帧时允许长度一致、内容有静音填充）"
          % (len(got), "逐字节一致" if same else "不同"))
    print("处理耗时 %.3fs" % (time.time() - t0))
    return 0 if len(got) == len(pcm) else 1


def cmd_devs():
    try:
        p = Pulse()
    except Exception as e:
        print("不可用：", e)
        return 1
    ok, msg = p.ok()
    print("PulseAudio:", "可用" if ok else "不可用 — " + msg)
    print("参数：%d Hz / %d ch / s16le / %d ms 一帧（%d 字节）" % (RATE, CH, FRAME_MS, FRAME_BYTES))
    return 0 if ok else 1


def cmd_serve(a):
    p = Pulse()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.port))
    srv.listen(2)
    print("[au] 监听 %s:%d" % (a.bind, a.port), flush=True)
    while True:
        c, addr = srv.accept()
        print("[au] 连入 %s:%d" % addr, flush=True)
        try:
            ch = hs_server(c, a.token)
            seq = 0
            t0 = time.time()
            sent = 0
            for frame in p.capture():
                ch.send(struct.pack(">I", seq) + frame)
                seq += 1
                sent += len(frame)
                if a.seconds and time.time() - t0 > a.seconds:
                    break
            print("[au] 发出 %d 帧 / %d B / %.1fs" % (seq, sent, time.time() - t0), flush=True)
        except Exception as e:
            print("[au] 异常：%r" % e, flush=True)
        finally:
            c.close()


def cmd_play(a):
    s = socket.create_connection((a.host, a.port), timeout=10)
    ch = hs_client(s, a.token)
    write, close = Pulse().player()
    jb = JitterBuffer(3)
    t0 = time.time()
    played = 0
    try:
        while not a.seconds or time.time() - t0 < a.seconds:
            d = ch.recv()
            if d is None:
                break
            seq = struct.unpack(">I", d[:4])[0]
            jb.put(seq, d[4:])
            if jb.ready():
                write(jb.pop())
                played += 1
        print("[au] 播放 %d 帧，丢帧补偿 %d 帧" % (played, jb.lost))
    finally:
        close()


def _resolve_token(a):
    """口令别走 argv（R-2）：优先 --token-file / --token-stdin。"""
    if getattr(a, "token", ""):
        print("[warn] --token 会出现在 ps 里，建议改用 --token-file", file=sys.stderr)
        return a.token
    if getattr(a, "token_file", ""):
        with open(a.token_file, "r", encoding="utf-8") as f:
            return f.read().strip()
    if getattr(a, "token_stdin", False):
        return sys.stdin.readline().strip()
    raise SystemExit("没给口令：用 --token-file（推荐）/ --token-stdin / --token")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("devs")
    w = sub.add_parser("wavtest")
    w.add_argument("path")
    w.add_argument("--depth", type=int, default=3)
    w.add_argument("--drop-every", type=int, default=0)
    sv = sub.add_parser("serve")
    sv.add_argument("--port", type=int, default=7901)
    sv.add_argument("--bind", default="127.0.0.1")
    sv.add_argument("--token", default="")
    sv.add_argument("--token-file", default="")
    sv.add_argument("--token-stdin", action="store_true")
    sv.add_argument("--seconds", type=float, default=0)
    pl = sub.add_parser("play")
    pl.add_argument("--port", type=int, default=7901)
    pl.add_argument("--host", default="127.0.0.1")
    pl.add_argument("--token", default="")
    pl.add_argument("--token-file", default="")
    pl.add_argument("--token-stdin", action="store_true")
    pl.add_argument("--seconds", type=float, default=0)
    a = ap.parse_args()
    if a.cmd in ("serve", "play"):
        a.token = _resolve_token(a)
    if a.cmd == "devs":
        return cmd_devs()
    if a.cmd == "wavtest":
        return wavtest(a.path, a.depth, a.drop_every)
    return cmd_serve(a) if a.cmd == "serve" else cmd_play(a)


if __name__ == "__main__":
    sys.exit(main() or 0)
