"""spake2.py —— SPAKE2 口令认证密钥交换（RFC 9382，Ed25519 上）

它解决什么问题
--------------
现在口令是直接当密钥材料用的：`ikm` 里混一个 SHA256(口令)，握手再带一个
HMAC(口令)。问题在于——一个能在线试口令的攻击者，试一次就能拿到「对/不对」
这个确定答案，可以拿字典一条条试。口令要是人选的，早晚被撞上。

SPAKE2 把「试口令」变成「试了也看不出对不对」：双方各自把口令当标量乘到一个
固定点上，和随机点搅在一起发出去。口令不对时，两人算出的密钥不同，但消息本身
不泄露任何关于口令的信息。攻击者每次尝试都只能拿到「后面通信失败」这一个结果，
和「猜错」这件事本身就分不开了。

原理（一句话）
-------------
M、N 是公开的固定点，谁都不知道它们的离散对数。
    A: x 随机, X = x·B + w·M          B: y 随机, Y = y·B + w·N
    A: K = x·(Y − w·N)               B: K = y·(X − w·M)
两边都化简成 x·y·B，所以 K 相同。攻击者看到 X、Y，但不知道 w，也就减不掉 w·M，
拿不到 x·y·B。

安全前提
--------
M、N 的离散对数必须无人可知。所以它们不能是 hash(label)·B 算出来的
（那样谁都能反算），必须走 hash_to_point——见 edw.hash_to_point。

用法
----
    st, X = spake2.start(psk)              # 先发 X
    K    = spake2.finish(st, Y_bytes)      # 收到对方的 Y 后算出共享点

start/finish 两边对称，不区分客户端服务端——谁先发谁就是 initiator。
"""
import hashlib
import os

import edw

# 固定点：标签里带项目名，避免和别的协议撞同一组点
M = edw.hash_to_point(b"remote-cmd SPAKE2 M v1")
N = edw.hash_to_point(b"remote-cmd SPAKE2 N v1")

PAD = b"remote-cmd SPAKE2 w v1"


def _w(psk):
    """口令 → 标量。走 hash_to_scalar，不会退化成 0。"""
    return edw.hash_to_scalar(PAD + psk.encode("utf-8"))


def start(psk, rand=None):
    """生成自己的份额。返回 (state, 32 字节的压缩点)。"""
    seed = rand if rand is not None else os.urandom(32)
    k = int.from_bytes(seed, "little") % edw.L or 1
    w = _w(psk)
    Pt = edw.add(edw.mul(k, edw.B), edw.mul(w, M))
    return {"k": k, "w": w, "side": "init"}, edw.compress(Pt)


def respond(psk, their_bytes, rand=None):
    """收到对方份额后回应。返回 (state, 自己的 32 字节, 尚未算出的 K 的占位)。

    实际用法是：先 respond 拿自己的份额发出去，等对方确认没再来 finish。
    """
    seed = rand if rand is not None else os.urandom(32)
    k = int.from_bytes(seed, "little") % edw.L or 1
    w = _w(psk)
    Pt = edw.add(edw.mul(k, edw.B), edw.mul(w, N))
    return {"k": k, "w": w, "their": their_bytes, "side": "resp"}, \
        edw.compress(Pt)


def finish(state, their_bytes=None):
    """算出共享点，压缩成 32 字节。

    their_bytes 省略时用 respond 里记下的那份。
    对方给的点解不出来（不是合法点）就抛 ValueError——这是攻击特征，不是意外。
    """
    raw = their_bytes if their_bytes is not None else state.get("their")
    if raw is None:
        raise ValueError("还没拿到对方的份额")
    Their = edw.decompress(raw)
    if Their is None:
        raise ValueError("对方给的份额不是合法曲线点")
    # 减掉对方那一侧的口令掩码：对方发的是 y·B + w·（他用的那个固定点）
    # initiator 收对方的 Y（用 N 掩的），responder 收对方的 X（用 M 掩的）
    other_mask = edw.mul(state["w"], N if state["side"] == "init" else M)
    shared = edw.mul(state["k"], edw.sub(Their, other_mask))
    return edw.compress(shared)


def confirm(key, transcript, tag):
    """密钥确认：把共享密钥和整个握手转录绑一起。"""
    return hashlib.sha256(b"rc4-spake2-confirm" + tag + key + transcript).digest()


def selftest(rounds=20):
    for _ in range(rounds):
        psk = os.urandom(16).hex()
        sa, Xb = start(psk)
        sb, Yb = respond(psk, Xb)
        ka = finish(sa, Yb)
        kb = finish(sb)
        assert ka == kb, "双方算出的密钥不一致"
        assert len(ka) == 32

    # 口令差一个字符 → 密钥不同
    psk = "correct-horse"
    sa, Xb = start(psk)
    sb, Yb = respond("correct-horsf", Xb)
    assert finish(sa, Yb) != finish(sb), "口令不同却算出同一密钥"

    # 篡改对方的份额 → 要么解不出来，要么密钥不同
    psk = "same"
    sa, Xb = start(psk)
    sb, Yb = respond(psk, Xb)
    good = finish(sa, Yb)
    bad = bytearray(Yb); bad[5] ^= 0xFF
    try:
        other = finish(sa, bytes(bad))
        assert other != good, "篡改份额后密钥没变"
        altered = "ok"
    except ValueError:
        altered = "拒绝"

    # 两份独立会话的密钥互不相同
    s1, X1 = start("k")
    t1, Y1 = respond("k", X1)
    s2, X2 = start("k")
    t2, Y2 = respond("k", X2)
    assert finish(s1, Y1) != finish(s2, Y2), "两次会话密钥相同"

    print("selfcheck  SPAKE2  %d 轮一致  口令敏感 OK  篡改份额 %s  会话独立 OK"
          % (rounds, altered))


if __name__ == "__main__":
    selftest()
