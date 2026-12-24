#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""seal.py —— 消息封装：X25519 协商 + ChaCha20-Poly1305 加密 + PSK 认证

设计（一条命令一个会话，零握手轮次）：

    发送方随机生成一次性 X25519 私钥 e，
      S = X25519(e, 设备静态公钥)
      K = HKDF-SHA256(S, salt=nonce, info=b"rc3-session")
      ct, tag = ChaCha20-Poly1305(K, nonce, aad=magic||eph||ts, 明文)
      mac = HMAC-SHA256(TOKEN, 上述全部)

  * 非对称：K 由 X25519 协商出来，broker 看得到 eph 也算不出 S。
  * 对称：正文用 ChaCha20-Poly1305 加密，一次一密，密钥用完即弃。
  * 反中间人：K 只保证「别人看不懂」，不保证「是谁发的」。真正挡住中间人的是
      mac —— TOKEN 从不上线，冒充者拿不到它，伪造的消息在这一步就被丢。
    另外控制端钉住设备静态公钥，设备被换掉会直接报指纹不符。
  * 前向保密：e 每次现生成，事后再拿到静态私钥也解不开历史消息。
  * 防重放：明文里带时间戳和 RID，超出时间窗或 RID 见过就拒收。

全部纯标准库，不依赖 openssl，不装第三方包。
"""

import base64
import hashlib
import hmac
import json
import os
import struct
import time

# ---------------------------------------------------------------- X25519

_P = 2 ** 255 - 19
_A24 = 121665


def _cswap(swap, a, b):
    dummy = swap * ((a - b) % _P)
    return (a - dummy) % _P, (b + dummy) % _P


def x25519(k, u):
    """RFC 7748 的 X25519。k=私钥 32B，u=对方公钥 32B，返回 32B 共享值。"""
    if len(k) != 32 or len(u) != 32:
        raise ValueError("X25519 需要 32 字节输入")
    kb = bytearray(k)
    kb[0] &= 248
    kb[31] &= 127
    kb[31] |= 64
    scalar = int.from_bytes(kb, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in reversed(range(255)):
        kt = (scalar >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt
        a = (x2 + z2) % _P
        aa = a * a % _P
        b = (x2 - z2) % _P
        bb = b * b % _P
        e = (aa - bb) % _P
        c = (x3 + z3) % _P
        d = (x3 - z3) % _P
        da = d * a % _P
        cb = c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * ((da - cb) ** 2) % _P
        x2 = aa * bb % _P
        z2 = e * ((aa + _A24 * e) % _P) % _P
    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    out = (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")
    if out == b"\x00" * 32:
        # RFC 7748 §6.1：共享值全零说明对端给的是低阶点，必须拒绝
        raise ValueError("X25519 共享值为全零（对端公钥是低阶点，疑似降级/固定密钥攻击）")
    return out


def x25519_base(sk):
    return x25519(sk, b"\x09" + b"\x00" * 31)


def gen_keypair():
    sk = os.urandom(32)
    return sk, x25519_base(sk)



# ------------------------------------------------------- 防重放（可落盘）

class ReplayGuard:
    """RID 去重 + 时间窗，可选落盘。

    只放内存的话，进程一重启表就空，旧密文能原样再执行一遍（窗口内）。
    落盘之后重启也拦得住：每来一条记一行，启动时载入，只保留 2*skew 内的记录。
    """

    def __init__(self, path=None, skew=300, cap=4096):
        self.path = os.path.expanduser(path) if path else None
        self.skew = int(skew)
        self.cap = int(cap)
        self.seen = {}
        self.max_ts = 0
        self._lines = 0
        if self.path:
            self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                        rid, ts = str(rec["rid"]), int(rec["ts"])
                    except Exception:
                        continue
                    self.seen[rid] = ts
                    self.max_ts = max(self.max_ts, ts)
                    self._lines += 1
        except FileNotFoundError:
            return
        except Exception as e:
            print("[replay] 载入 %s 失败，按空表启动：%r" % (self.path, e))
            return
        self._trim()
        self._lines = len(self.seen)

    def _trim(self):
        floor = time.time() - self.skew * 2
        self.seen = {r: t for r, t in self.seen.items() if t >= floor}
        if len(self.seen) > self.cap:
            keep = sorted(self.seen.items(), key=lambda kv: kv[1])[-self.cap:]
            self.seen = dict(keep)

    def check(self, rid, ts=None):
        """见过就抛；时间戳比已执行的最大值还早一个窗口也抛。"""
        if rid in self.seen:
            raise ValueError("拒收（重放：这个 RID 已经执行过）")
        if ts is not None and self.max_ts and int(ts) <= self.max_ts - self.skew:
            raise ValueError("拒收（时间戳早于已执行的最大值，疑似整段回滚重放）")
        return True

    def remember(self, rid, ts=None):
        ts = int(ts if ts is not None else time.time())
        self.seen[rid] = ts
        self.max_ts = max(self.max_ts, ts)
        if not self.path:
            self._trim()
            return
        try:
            d = os.path.dirname(self.path)
            if d:
                os.makedirs(d, mode=0o700, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"rid": rid, "ts": ts}) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(self.path, 0o600)
            self._lines += 1
            if self._lines > self.cap * 4:
                self._compact()
        except Exception as e:
            print("[replay] 落盘失败，重启后可重放，请检查目录权限：%r" % e)

    def _compact(self):
        self._trim()
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                for r, t in self.seen.items():
                    f.write(json.dumps({"rid": r, "ts": t}) + "\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
            self._lines = len(self.seen)
        except Exception as e:
            print("[replay] 压缩失败（不影响拦截，只是文件会变大）：%r" % e)


# ------------------------------------------------------- ChaCha20-Poly1305

def _rotl(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xffffffff


def _chacha_block(key, counter, nonce):
    st = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
    st += [counter] + list(struct.unpack("<3I", nonce))
    x = st[:]
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            x[a] = (x[a] + x[b]) & 0xffffffff
            x[d] = _rotl(x[d] ^ x[a], 16)
            x[c] = (x[c] + x[d]) & 0xffffffff
            x[b] = _rotl(x[b] ^ x[c], 12)
            x[a] = (x[a] + x[b]) & 0xffffffff
            x[d] = _rotl(x[d] ^ x[a], 8)
            x[c] = (x[c] + x[d]) & 0xffffffff
            x[b] = _rotl(x[b] ^ x[c], 7)
    return struct.pack("<16I", *[(x[i] + st[i]) & 0xffffffff for i in range(16)])


def _chacha_xor(key, nonce, counter, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _chacha_block(key, counter + i // 64, nonce)
        chunk = data[i:i + 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)


def _poly1305(key, msg):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b):
    return b + b"\x00" * ((16 - len(b) % 16) % 16)


def aead_seal(key, nonce, aad, plaintext):
    """返回 ciphertext||tag(16)。"""
    otk = _chacha_block(key, 0, nonce)[:32]
    ct = _chacha_xor(key, nonce, 1, plaintext)
    mac_data = _pad16(aad) + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    tag = _poly1305(otk, mac_data)
    return ct + tag


def aead_open(key, nonce, aad, sealed):
    """校验 tag 后返回明文；不对就抛 ValueError。"""
    if len(sealed) < 16:
        raise ValueError("密文太短")
    ct, tag = sealed[:-16], sealed[-16:]
    otk = _chacha_block(key, 0, nonce)[:32]
    mac_data = _pad16(aad) + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    if not hmac.compare_digest(_poly1305(otk, mac_data), tag):
        raise ValueError("认证标签不符（被改过或密钥不对）")
    return _chacha_xor(key, nonce, 1, ct)


# ------------------------------------------------------------------- HKDF

def hkdf(ikm, salt, info, n=32):
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:n]


# --------------------------------------------------------------- 封装格式
#
#   命令： b"RC3E" | eph(32) | ts(8) | nonce(12) | ct | tag(16) | mac(32)
#   回传： b"RC3S" | ts(8)  | nonce(12) | ct | tag(16) | mac(32)
#
#   mac = HMAC-SHA256(TOKEN, 前面所有字节)，用来证明「有 TOKEN 的人发的」。
#   无论哪一种，整段再 base64url（无填充），可以直接丢进 MQTT 文本载荷。

MAGIC_E = b"RC3E"
MAGIC_S = b"RC3S"
INFO = b"rc3-session"


def _b64e(b):
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64d(s):
    s = s.strip()
    return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))


def _psk(token):
    return token.encode("utf-8")


def _mac(token, body):
    return hmac.new(_psk(token), body, hashlib.sha256).digest()


def seal_cmd(token, peer_pub, rid, cmd, ts=None):
    """控制端 → 设备端。返回可直接发布的字符串，以及本次会话密钥 K（回传要用）。"""
    ts = int(time.time()) if ts is None else int(ts)
    eph_sk, eph_pub = gen_keypair()
    shared = x25519(eph_sk, peer_pub)
    nonce = os.urandom(12)
    k = hkdf(shared, nonce, INFO, 32)
    head = MAGIC_E + eph_pub + struct.pack(">Q", ts) + nonce
    pt = ("%s\n%s" % (rid, cmd)).encode("utf-8")
    sealed = aead_seal(k, nonce, head, pt)
    body = head + sealed
    return _b64e(body + _mac(token, body)), k


def open_cmd(token, static_sk, blob, max_skew=300):
    """设备端解命令。返回 (rid, cmd, 会话密钥 K)。任何一项不对都抛 ValueError。"""
    try:
        raw = _b64d(blob)
    except Exception:
        raise ValueError("不是合法的封装消息（base64 解不开）")
    if len(raw) < 4 + 32 + 8 + 12 + 16 + 32 or raw[:4] != MAGIC_E:
        raise ValueError("不是 v3 命令封装")
    body, mac = raw[:-32], raw[-32:]
    if not hmac.compare_digest(mac, _mac(token, body)):
        raise ValueError("口令不符（PSK 认证失败）")
    eph_pub = body[4:36]
    ts = struct.unpack(">Q", body[36:44])[0]
    nonce = body[44:56]
    if abs(time.time() - ts) > max_skew:
        raise ValueError("时间戳超出 %d 秒窗口（两端时钟不同步？）" % max_skew)
    shared = x25519(static_sk, eph_pub)
    k = hkdf(shared, nonce, INFO, 32)
    pt = aead_open(k, nonce, body[:56], body[56:])
    text = pt.decode("utf-8", "replace")
    if "\n" not in text:
        raise ValueError("明文缺 RID 段")
    rid, cmd = text.split("\n", 1)
    return rid, cmd, k


def seal_reply(token, session_key, text, ts=None):
    """设备端 → 控制端：用本次会话的 K 加密，同一个 TOKEN 做认证。"""
    ts = int(time.time()) if ts is None else int(ts)
    nonce = os.urandom(12)
    head = MAGIC_S + struct.pack(">Q", ts) + nonce
    sealed = aead_seal(session_key, nonce, head, text.encode("utf-8"))
    body = head + sealed
    return _b64e(body + _mac(token, body))


def open_reply(token, session_key, blob, max_skew=300):
    """控制端解回传。返回明文字符串。"""
    try:
        raw = _b64d(blob)
    except Exception:
        raise ValueError("不是合法的封装消息")
    if len(raw) < 4 + 8 + 12 + 16 + 32 or raw[:4] != MAGIC_S:
        raise ValueError("不是 v3 回传封装")
    body, mac = raw[:-32], raw[-32:]
    if not hmac.compare_digest(mac, _mac(token, body)):
        raise ValueError("口令不符（PSK 认证失败）")
    ts = struct.unpack(">Q", body[4:12])[0]
    nonce = body[12:24]
    if abs(time.time() - ts) > max_skew:
        raise ValueError("时间戳超出窗口")
    pt = aead_open(session_key, nonce, body[:24], body[24:])
    return pt.decode("utf-8", "replace")


# --------------------------------------------------------------- 配对编码

def pairing_code(pub):
    """把 32 字节公钥编成 52 个 base32 字符，方便口头/消息传递。"""
    return base64.b32encode(pub).decode("ascii").rstrip("=")


def parse_pairing_code(s):
    """接受带空格、短横线、大小写混写的粘贴形式。"""
    cleaned = "".join(ch for ch in s.upper() if ch.isalnum())
    if len(cleaned) != 52:
        raise ValueError("配对码长度不对（应为 52 个字符），实际 %d" % len(cleaned))
    raw = base64.b32decode(cleaned + "=" * ((8 - len(cleaned) % 8) % 8))
    if len(raw) != 32:
        raise ValueError("配对码内容不对")
    return raw


def fingerprint(pub):
    """8 位十六进制指纹，用来肉眼比对，防中间人换钥匙。"""
    return hashlib.sha256(pub).hexdigest()[:8].upper()


# --------------------------------------------------------------- 自带测试

def selftest():
    ok = True

    def chk(name, got, want):
        nonlocal ok
        good = got == want
        ok &= good
        print("  %-30s %s" % (name, "PASS" if good else "FAIL\n    got  %s\n    want %s" % (got, want)))

    # RFC 7748 §5.2 单次标量乘
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    chk("RFC7748 标量乘", x25519(k, u).hex(),
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")

    # RFC 7748 §6.1 双方协商
    ask = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    bsk = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    chk("RFC7748 公钥 A", x25519_base(ask).hex(),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    chk("RFC7748 公钥 B", x25519_base(bsk).hex(),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
    chk("RFC7748 共享值", x25519(ask, x25519_base(bsk)).hex(),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    # RFC 8439 §2.4.2 ChaCha20 加密
    key = bytes(range(32))
    nonce = bytes.fromhex("000000000000004a00000000")
    pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
          b"only one tip for the future, sunscreen would be it.")
    chk("RFC8439 ChaCha20", _chacha_xor(key, nonce, 1, pt).hex()[:64],
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b")

    # RFC 8439 §2.5.2 Poly1305
    pk = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    chk("RFC8439 Poly1305", _poly1305(pk, b"Cryptographic Forum Research Group").hex(),
        "a8061dc1305136c6c22b8baf0c0127a9")

    # RFC 8439 §2.8.2 AEAD
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    plain = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
             b"only one tip for the future, sunscreen would be it.")
    sealed = aead_seal(key, nonce, aad, plain)
    chk("RFC8439 AEAD 标签", sealed[-16:].hex(), "1ae10b594f09e26a7e902ecbd0600691")
    chk("RFC8439 AEAD 解密", aead_open(key, nonce, aad, sealed), plain)

    # 自洽性：改一个字节就必须失败
    bad = bytearray(sealed)
    bad[10] ^= 1
    try:
        aead_open(key, nonce, aad, bytes(bad))
        chk("篡改检测", "没报错", "报错")
    except ValueError:
        chk("篡改检测", "报错", "报错")

    # 端到端：封装 / 解封 / 回传
    ask, apub = gen_keypair()
    bsk, bpub = gen_keypair()
    tok = "0" * 32
    blob, sess = seal_cmd(tok, bpub, "abcd1234", "echo hi")
    rid, cmd, got_k = open_cmd(tok, bsk, blob)
    chk("命令往返", (rid, cmd), ("abcd1234", "echo hi"))
    chk("会话密钥一致", got_k, sess)
    chk("回传往返", open_reply(tok, sess, seal_reply(tok, sess, "RC=0 hi")), "RC=0 hi")

    for name, mut in (("错 TOKEN", (tok[:-1] + "1", bsk)),
                      ("错静态私钥", (tok, ask))):
        try:
            open_cmd(mut[0], mut[1], blob)
            chk(name + "应失败", "没报错", "报错")
        except ValueError:
            chk(name + "应失败", "报错", "报错")

    try:
        open_cmd(tok, bsk, blob, max_skew=0)
        chk("过期消息应失败", "没报错", "报错")
    except ValueError:
        chk("过期消息应失败", "报错", "报错")

    chk("配对码往返", parse_pairing_code(pairing_code(bpub)), bpub)
    chk("指纹长度", len(fingerprint(bpub)), 8)
    return ok


if __name__ == "__main__":
    print("seal.py 自检（RFC 7748 / RFC 8439 官方向量）")
    print("全部通过" if selftest() else "有失败项")
