"""filex.py —— 加密文件传输（双端 X25519 握手 + ChaCha20-Poly1305 帧）

    python3 filex.py serve --port 7801 --token-file ~/.rc-token --root /tmp/share
    python3 filex.py put   --port 7801 --token-file ~/.rc-token --local a.bin --remote a.bin

特性：32 KB 分块、逐块加密、整文件 sha256 校验、断点续传（--offset）、
服务端 root 沙箱（realpath 必须落在 root 内）、错误 token 直接拒。

注：--token 已停用（会进 ps / shell history），口令只走 --token-file 或 --token-stdin（审计 R-2 / P3-7）。
"""
import argparse
import hashlib
import hmac
import json
import os
import socket
import struct
import sys
import time

import seal
import spake2
import pairing

MAGIC_C = b"FX1C"
MAGIC_S = b"FX1S"
INFO = b"rc4-file"
CHUNK = 32768
# 单条密文消息的上限。分块是 CHUNK，握手几十字节，1 MB 已经宽得离谱，
# 但足以让「对端声称 n = 4 GB」这种请求立刻失败而不是吃内存。
MAX_MSG = 1 << 20
# 单次 put 的总大小上限。原来 req["size"] 完全不校验，一次会话能写满磁盘。
MAX_PUT = int(os.environ.get("RC_FILEX_MAX_PUT", str(512 << 20)))   # 512 MB
AAD_C2S = b"rc4f-c2s"
AAD_S2C = b"rc4f-s2c"


def _psk(token):
    return hashlib.sha256(b"rc4-file-psk|" + token.encode()).digest()


def _recvn(s, n):
    b = b""
    while len(b) < n:
        d = s.recv(n - len(b))
        if not d:
            return b
        b += d
    return b


class Chan:
    """一个方向一条 AAD，防止两个方向的密文互相重放。"""

    def __init__(self, sock, key, client):
        self.s = sock
        self.key = key
        self.client = client
        self.n = 0

    def _aad(self, out):
        if out:
            return AAD_C2S if self.client else AAD_S2C
        return AAD_S2C if self.client else AAD_C2S

    def send(self, payload):
        self.n += 1
        nonce = self.n.to_bytes(12, "little")
        ct = seal.aead_seal(self.key, nonce, self._aad(True), payload)
        self.s.sendall(struct.pack(">I", len(ct)) + nonce + ct)

    def send_json(self, obj):
        self.send(json.dumps(obj, ensure_ascii=False).encode())

    def recv(self):
        h = _recvn(self.s, 4)
        if len(h) < 4:
            return None
        n = struct.unpack(">I", h)[0]
        # 长度必须设上限：n 直接来自对端那 4 个字节，写 0xFFFFFFFF 服务端
        # 就照着这个数往上分配内存。单条消息最大 1 MB 够用了——分块是
        # 32 KB，握手几十字节，没有任何合法请求接近这个量。
        if n > MAX_MSG:
            raise RuntimeError("单条消息过大：%d 字节（上限 %d）" % (n, MAX_MSG))
        nonce = _recvn(self.s, 12)
        ct = _recvn(self.s, n)
        if len(ct) < n:
            return None
        return seal.aead_open(self.key, nonce, self._aad(False), ct)

    def recv_json(self):
        d = self.recv()
        return None if d is None else json.loads(d.decode())


def handshake_client(sock, token):
    """客户端握手：SPAKE2 份额 + X25519 公钥一起交出去。

    原来的握手是 HMAC(psk, MAGIC_C + pub) 一步挑战应答，没有 nonce、没有
    PAKE：被动抓一次包，那段 HMAC 就是个现成的验证 oracle，可以离线拿字典
    去撞 psk。rdlink 那条路早就换 SPAKE2 了，文件通道一直没跟上。
    """
    # spake2 要的是口令原文（内部自己做 hash_to_scalar），不是 _psk 的摘要
    st, x_spake = spake2.start(token)
    sk, pub = seal.gen_keypair()
    msg = MAGIC_C + pub + x_spake
    sock.sendall(msg)
    head = _recvn(sock, 100)
    if len(head) < 100 or head[:4] != MAGIC_S:
        raise RuntimeError("服务端握手应答非法")
    spub, y_spake, tag = head[4:36], head[36:68], head[68:100]
    k_spake = spake2.finish(st, y_spake)
    if not hmac.compare_digest(
            spake2.confirm(k_spake, msg + head[:68], b"filex-s2c"), tag):
        raise RuntimeError("服务端身份校验失败（口令不对或中间人）")
    key = seal.hkdf(k_spake + seal.x25519(sk, spub), msg + head[:68], INFO, n=32)
    return Chan(sock, key, client=True)


def handshake_server(conn, token):
    """服务端握手：拿到客户端份额后回自己的份额，并用 SPAKE2 密钥做确认。"""
    psk = token
    head = _recvn(conn, 68)
    if len(head) < 68 or head[:4] != MAGIC_C:
        raise RuntimeError("客户端握手非法")
    cpub, x_spake = head[4:36], head[36:68]
    st, y_spake = spake2.respond(psk, x_spake)
    sk, pub = seal.gen_keypair()
    msg = MAGIC_S + pub + y_spake
    k_spake = spake2.finish(st)
    tag = spake2.confirm(k_spake, head + msg, b"filex-s2c")
    conn.sendall(msg + tag)
    key = seal.hkdf(k_spake + seal.x25519(sk, cpub), head + msg, INFO, n=32)
    return Chan(conn, key, client=False)


def _safe(root, rel):
    p = os.path.realpath(os.path.join(root, rel.lstrip("/")))
    r = os.path.realpath(root)
    if p != r and not p.startswith(r + os.sep):
        raise PermissionError("路径越界：%s" % rel)
    return p


def _open_checked(root, rel, mode):
    """在沙箱内打开，打开之后再让内核复核一次真实路径。

    _safe 是「先 realpath 检查、再 open」：两步之间本机另一个进程可以把
    路径换成指向外面的 symlink，检查通过的是旧路径，打开的是新路径。这里
    拿 fd 反查一次，TOCTOU 的窗口就闭合了。没有 /proc 的平台跑不了这一步，
    退化成原来的行为。
    """
    p = _safe(root, rel)
    f = open(p, mode)
    try:
        try:
            real = os.path.realpath("/proc/self/fd/%d" % f.fileno())
        except OSError:
            return f
        r = os.path.realpath(root)
        if real != r and not real.startswith(r + os.sep):
            raise PermissionError("路径越界（打开后复核）：%s" % rel)
        return f
    except BaseException:
        f.close()
        raise


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def serve(args):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(8)
    root = os.path.realpath(args.root)
    os.makedirs(root, exist_ok=True)
    print("[fx] 监听 %s:%d  root=%s" % (args.bind, args.port, root), flush=True)
    while True:
        conn, addr = srv.accept()
        ip = addr[0]
        # 失败记账以前完全没有：握手失败只 print 一句就 close，在线猜口令
        # 无限速。复用 pairing 的同一套计数器（10 次 / 锁 30 秒），和
        # rdlink 那条路保持一个口径。
        left = pairing.auth_locked(ip)
        if left > 0:
            print("[fx] %s 仍在锁定期，还剩 %ds" % (ip, int(left)), flush=True)
            conn.close()
            continue
        print("[fx] 连入 %s:%d" % addr, flush=True)
        try:
            ch = handshake_server(conn, args.token)
        except Exception as e:
            pairing.auth_fail(ip)
            left = pairing.auth_locked(ip)
            print("[fx] 握手失败：%s%s"
                  % (e, ("（该来源已锁 %ds）" % int(left)) if left else ""),
                  flush=True)
            conn.close()
            continue
        try:
            _session(ch, root)
            # 成功记账放在会话正常结束之后，不是握手之后：SPAKE2 有个特点，
            # 口令错了握手照样走完——两边各自算出不同的密钥，谁都不会在中途
            # 失败。真正的分水岭是第一次 AEAD 解密，所以失败也只能到那时才
            # 知道。
            pairing.auth_ok(ip)
        except WrongToken as e:
            pairing.auth_fail(ip)
            left = pairing.auth_locked(ip)
            print("[fx] %s%s" % (e, ("（该来源已锁 %ds）" % int(left)) if left else ""),
                  flush=True)
        except Exception as e:
            print("[fx] 会话异常：%r" % e, flush=True)
        finally:
            conn.close()
            print("[fx] 会话结束", flush=True)


class WrongToken(RuntimeError):
    """刚握手完第一条就解不开——是口令不对，不是别的问题。"""


def _session(ch, root):
    first = True
    while True:
        try:
            req = ch.recv_json()
        except Exception as e:
            print("[fx] 收包失败：%r" % e, flush=True)
            if first:
                raise WrongToken("首次解密失败：口令不对") from e
            return
        if req is None:
            return
        first = False
        try:
            _dispatch(ch, root, req)
        except PermissionError as e:
            ch.send_json({"ok": 0, "err": str(e)})
        except Exception as e:
            ch.send_json({"ok": 0, "err": "服务端错误：%r" % e})


def _dispatch(ch, root, req):
    op = req.get("op")
    if op == "ls":
        p = _safe(root, req.get("path", "."))
        if not os.path.isdir(p):
            ch.send_json({"ok": 0, "err": "不是目录"})
            return
        ents = []
        for n in sorted(os.listdir(p)):
            fp = os.path.join(p, n)
            ents.append({"name": n, "dir": os.path.isdir(fp),
                         "size": 0 if os.path.isdir(fp) else os.path.getsize(fp)})
        ch.send_json({"ok": 1, "entries": ents})

    elif op == "get":
        p = _safe(root, req["path"])
        if not os.path.isfile(p):
            ch.send_json({"ok": 0, "err": "文件不存在"})
            return
        off = int(req.get("offset") or 0)
        t0 = time.time()
        sent = 0
        with _open_checked(root, req["path"], "rb") as f:
            size = os.fstat(f.fileno()).st_size
            ch.send_json({"ok": 1, "size": size, "offset": off,
                          "sha256": sha256_file(p)})
            f.seek(off)
            while True:
                b = f.read(CHUNK)
                if not b:
                    break
                ch.send(b"D" + b)
                sent += len(b)
        ch.send_json({"ok": 1, "done": 1, "sha256": sha256_file(p)})
        dt = time.time() - t0
        print("[fx] 发出 %s  %d B  %.1f KB/s" % (req["path"], sent, sent / 1024 / max(dt, 1e-6)), flush=True)

    elif op == "put":
        p = _safe(root, req["path"])
        size = int(req["size"])
        off = int(req.get("offset") or 0)
        # 大小必须有个顶。原来 req["size"] 完全不看，一次会话就能把磁盘
        # 写满；分片上传（off > 0）时剩余空间也不查。
        if size < 0 or size > MAX_PUT:
            ch.send_json({"ok": 0, "err": "文件过大：%d 字节（上限 %d）"
                                         % (size, MAX_PUT)})
            return
        if off < 0 or off > size:
            ch.send_json({"ok": 0, "err": "偏移非法：%d" % off})
            return
        need = size - off
        try:
            st = os.statvfs(root)
            free = st.f_bavail * st.f_frsize
            if need > free:
                ch.send_json({"ok": 0, "err": "剩余空间不足：要 %d，剩 %d"
                                             % (need, free)})
                return
        except AttributeError:       # Windows 没有 statvfs
            pass
        os.makedirs(os.path.dirname(p) or root, exist_ok=True)
        ch.send_json({"ok": 1, "offset": off})
        h = hashlib.sha256()
        if off:
            with open(p, "rb") as f:
                for b in iter(lambda: f.read(1 << 20), b""):
                    h.update(b)
        got = 0
        t0 = time.time()
        with _open_checked(root, req["path"], "ab" if off else "wb") as f:
            while got < size - off:
                d = ch.recv()
                if d is None:
                    return
                if d[:1] != b"D":
                    break
                f.write(d[1:])
                h.update(d[1:])
                got += len(d) - 1
        dt = time.time() - t0
        print("[fx] 收到 %s  %d B  %.1f KB/s" % (req["path"], got, got / 1024 / max(dt, 1e-6)), flush=True)
        end = ch.recv_json()
        real = h.hexdigest()
        want = (end or {}).get("sha256")
        ok = (real == want) and (os.path.getsize(p) == size)
        ch.send_json({"ok": 1 if ok else 0, "sha256": real,
                      "err": "" if ok else "sha256/尺寸不符"})
    else:
        ch.send_json({"ok": 0, "err": "未知操作"})


def _resolve_token(a, ap):
    """口令解析：优先 --token-file / --token-stdin，--token 留个告警（argv 会进 ps）。

    空口令必须当成错误，不能放过去：psk 是 sha256("rc4-file-psk|" + token)，
    token 为空它就退化成一个所有人都会算的固定常数，等于没有认证。实测
    --token-file 指向空文件时服务端照常启动、ls 能读到沙箱里的东西。
    """
    if getattr(a, "token_file", None):
        with open(os.path.expanduser(a.token_file), "r", encoding="utf-8") as f:
            t = f.readline().strip()
        if not t:
            ap.error("--token-file %s 是空的：空口令等于没有口令" % a.token_file)
        return t
    if getattr(a, "token_stdin", False):
        t = sys.stdin.readline().strip()
        if not t:
            ap.error("--token-stdin 读到的是空口令")
        return t
    if getattr(a, "token", None):
        ap.error("--token 已停用：口令会进 ps / shell history，改用 --token-file 或 --token-stdin")
    ap.error("没有口令：用 --token-file（推荐）或 --token-stdin")


def _conn(args):
    s = socket.create_connection((args.host, args.port), timeout=30)
    return handshake_client(s, args.token)


def cmd_ls(args):
    ch = _conn(args)
    ch.send_json({"op": "ls", "path": args.path})
    r = ch.recv_json()
    if not r.get("ok"):
        print("失败：", r.get("err"))
        return 1
    for e in r["entries"]:
        print(("DIR  " if e["dir"] else "%9d " % e["size"]) + e["name"])
    return 0


def cmd_get(args):
    ch = _conn(args)
    ch.send_json({"op": "get", "path": args.remote, "offset": args.offset})
    meta = ch.recv_json()
    if not meta.get("ok"):
        print("失败：", meta.get("err"))
        return 1
    size = meta["size"]
    t0 = time.time()
    got = 0
    h = hashlib.sha256()
    with open(args.local, "ab" if args.offset else "wb") as f:
        while got < size - args.offset:
            d = ch.recv()
            if d is None or d[:1] != b"D":
                break
            f.write(d[1:])
            h.update(d[1:])
            got += len(d) - 1
    end = ch.recv_json() or {}
    dt = time.time() - t0
    same = h.hexdigest() == end.get("sha256") if not args.offset else None
    print("收到 %d B  %.1f KB/s  sha256 %s" % (got, got / 1024 / max(dt, 1e-6),
          "一致" if same else ("n/a（续传）" if same is None else "不一致！")))
    return 0 if same is not False else 1


def cmd_put(args):
    size = os.path.getsize(args.local)
    ch = _conn(args)
    ch.send_json({"op": "put", "path": args.remote, "size": size,
                  "offset": args.offset, "sha256": sha256_file(args.local)})
    r = ch.recv_json()
    if not r.get("ok"):
        print("失败：", r.get("err"))
        return 1
    off = r["offset"]
    t0 = time.time()
    sent = 0
    with open(args.local, "rb") as f:
        f.seek(off)
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            ch.send(b"D" + b)
            sent += len(b)
    ch.send_json({"done": 1, "sha256": sha256_file(args.local)})
    res = ch.recv_json() or {}
    dt = time.time() - t0
    print("发出 %d B  %.1f KB/s  校验 %s" % (sent, sent / 1024 / max(dt, 1e-6),
          "通过" if res.get("ok") else "失败：" + str(res.get("err"))))
    return 0 if res.get("ok") else 1


def _add_token_args(p):
    p.add_argument("--token", default="", help="不推荐：会进 ps")
    p.add_argument("--token-file", default="", help="从文件读口令（推荐，0600）")
    p.add_argument("--token-stdin", action="store_true", help="从标准输入读口令")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("serve")
    sp.add_argument("--port", type=int, default=7801)
    sp.add_argument("--bind", default="127.0.0.1")
    _add_token_args(sp)
    sp.add_argument("--root", required=True)
    for name in ("get", "put", "ls"):
        c = sub.add_parser(name)
        c.add_argument("--port", type=int, default=7801)
        c.add_argument("--host", default="127.0.0.1")
        _add_token_args(c)
        c.add_argument("--offset", type=int, default=0)
        if name == "ls":
            c.add_argument("--path", default=".")
        elif name == "get":
            c.add_argument("--remote", required=True)
            c.add_argument("--local", required=True)
        else:
            c.add_argument("--local", required=True)
            c.add_argument("--remote", required=True)
    a = ap.parse_args()
    if a.cmd in ("serve", "get", "put", "ls"):   # ls 以前漏了：既不走 --token 告警，空口令也照样连
        a.token = _resolve_token(a, ap)
    if a.cmd == "serve":
        return serve(a)
    return {"ls": cmd_ls, "get": cmd_get, "put": cmd_put}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
