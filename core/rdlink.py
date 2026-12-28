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

配对（M1）：握手完成后、发元信息之前，双方再互相证明持有设备长期私钥，
被控端查本地授权表；不在表里的必须本机显示 6 位码、由控制端输入才能配对。
口令只负责「能不能连上来」，控制权由配对产生（详见 pairing.py / docs/SECURITY.txt）。

用法：
    python3 rdlink.py serve  --port 7901 --token-stdin [--fps 8]
    python3 rdlink.py client --host 1.2.3.4 --port 7901 --token-stdin --png out.png
    python3 rdlink.py selftest
    （口令只走 --token-stdin 或 --token-file；--token 已停用，会进 ps）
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
import threading
import time

import seal
try:
    import x11input
except Exception:      # 非 X11 平台
    x11input = None
import framed
import lease
import mlkem
import spake2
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

# 配对（M1）：走已加密通道，握手之后、元信息之前
T_PAIR_HELLO = 0x20     # S->C server_lt_pub(32) + nonce(16)
T_PAIR_PROOF = 0x21     # C->S client_lt_pub(32) + proof(32)
T_PAIR_OK = 0x22
T_PAIR_DENY = 0x23      # + 原因
T_PAIR_CODE = 0x24      # S->C 请控制端输入配对码
T_PAIR_CODE_IN = 0x25   # C->S 6 位 ascii

# exec 通道（默认 off，--exec 显式开）。只在配对通过之后才可用。
T_EXEC = 0x30           # C->S 命令行 utf-8
T_STDOUT = 0x31         # S->C >i 退出码 + >I out 长度 + out + err
T_EXEC_DENY = 0x32      # S->C 拒绝原因 utf-8

# 换钥（配对通过后一次，之后按 rekey_every 定期一次）。
# 让会话密钥绑定双方长期设备密钥，并刷新前向保密。
T_REKEY = 0x33          # S->C 服务端新临时公钥(32)
T_REKEY_ACK = 0x34      # C->S 客户端新临时公钥(32)
EXEC_ASK_TIMEOUT = 15.0 # 打断档：没人应答就拒
EXEC_MAX_OUT = 256 << 10


class LinkError(RuntimeError):
    pass

class PassFail(LinkError):
    """走到口令确认这一步之后才失败。只有这一种计入按来源的口令节流。

    界线画在「有没有进入确认阶段」，不是画在「服务器有没有亲自比出不对」：

    * 进入确认阶段之前的失败（MAGIC 不对、长度不对、SPAKE2 份额非法、
      ML-KEM 公钥非法）是免费噪声，谁都能制造，不能记账——否则发 4 个
      字节挂住等超时就能把某个 IP 锁死（v5.9 实测有效）。
    * 进入确认阶段之后的失败（等确认超时、对端在确认前断开、确认不匹配）
      全部记账。**关键在这里**：一个按协议实现的爆破客户端猜错口令时，
      它自己就能算出确认不匹配，然后直接挂电话——服务端根本收不到那个
      错误的确认包，看到的是「对端在确认口令前断开」。v6.0 只认「确认
      不匹配」，于是 14 次错误口令 0.32 秒跑完、节流桶一条没进、永不锁。
      这是 v6.0 引入的回归，这一版修掉。
    """


def _dec(b):
    if not b:
        return ""
    if isinstance(b, (bytes, bytearray)):
        return b.decode("utf-8", "replace")
    return str(b)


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


def _derive(shared, pake, salt, ceph, spub, pq):
    """会话密钥派生：X25519 共享值 + ML-KEM 共享值 + 口令 → 双向各一把。

    shared = X25519(临时私钥, 对方临时公钥)
    pq     = ML-KEM-768 的共享密钥（抗量子那一半）
    pake   = SPAKE2 算出的口令绑定密钥（口令不对时两人算出的不同）
    salt   = 客户端随机数(32) + 双方临时公钥(64)，每连接唯一
    info   = rc4-desktop/v4，域分离

    两把密钥分别给 C->S 和 S->C：反射回来的密文用错的密钥解，tag 直接不过。
    X25519 和 ML-KEM 的共享值都进了 ikm，所以攻击者必须同时破掉两条假设
    才能算出会话密钥——一条倒了，另一条还在。
    """
    prk = seal.hkdf(shared + pq + pake, salt + ceph + spub,
                    KDF_INFO + b"/v5", 64)
    return Cipher(prk[:32]), Cipher(prk[32:])


def _rekey_derive(kc_key, ks_key, sd, dh, pq):
    """换钥：静态 DH + 新一对临时 DH + 新一次 ML-KEM，一起混进新密钥。

    sd = X25519(本机长期私钥, 对方长期公钥)，配对通过后双方都能算，值相同。
    静态 DH 把会话密钥绑到设备身份：口令泄漏但拿不到那台设备的长期私钥，
    照样算不出会话密钥。
    dh = 这一轮新生成的临时密钥对，刷新经典前向保密。
    pq = 这一轮新做的一次 ML-KEM，刷新抗量子那一半——不然抗量子只覆盖握手初期，
         长连接跑几个小时后段的画面对「先录后解」就没有保护了。
    """
    prk = seal.hkdf(kc_key + ks_key + sd + dh + pq, b"rc4-rekey",
                    b"rc4-rekey/v2", 64)
    return Cipher(prk[:32]), Cipher(prk[32:])


FIRST_BYTE_TIMEOUT = float(os.environ.get("RC_FIRST_BYTE_TIMEOUT", "1.5"))
PRE_MAX = int(os.environ.get("RC_PRE_MAX", "32"))        # 认证前全局上限

# exec 通道的令牌桶。实测原来 600 条 exec 用 3.12 秒（192 次/秒）、零拒绝，
# 而这个通道每条命令都要 fork 一个 shell，日志写了还要 fsync，是唯一能用
# 一个已配对会话把被控端 CPU 和磁盘吃满的入口。正常运维手敲命令远远到不了
# 这个量级，脚本化批量也就十几条/秒，所以 20/秒 + 突发 60 给得很宽。
# 配对提示的节流，按设备分桶。
#
# v6.0 用的是「全局 60 秒最多 3 次」，两个毛病：
#   1. 计时只在 on_pair 存在时才累加，没配提示钩子就永远不耗尽——闸成了摆设。
#   2. 不分是谁在请求。持口令的人连发 3 次，就让所有合法新设备在接下来
#      60 秒内一律被拒（连交对码的也拒）。把「防刷屏」变成了「锁死配对」。
# 现在：同一设备 60 秒最多 1 次，全局 60 秒最多 10 次。一个人刷不出全局
# 配额，刷 10 次也会因为同一设备只有 1 次而被自己挡住。
PAIR_PROMPT_WINDOW = float(os.environ.get("RC_PAIR_PROMPT_WINDOW", "60"))
PAIR_PROMPT_PER_PEER = int(os.environ.get("RC_PAIR_PROMPT_PER_PEER", "1"))
PAIR_PROMPT_MAX = int(os.environ.get("RC_PAIR_PROMPT_MAX", "10"))

EXEC_RATE = float(os.environ.get("RC_EXEC_RATE", "20"))
EXEC_BURST = float(os.environ.get("RC_EXEC_BURST", "60"))


def server_handshake(conn, psk, timeout=6.0):
    # 第一包给短时限，整段握手给长时限。哑连接（只 connect 不发字节）只能
    # 占住 FIRST_BYTE_TIMEOUT 这么一会儿；真客户端在接手的那一刻就会发
    # MAGIC_C，1.5 秒对慢网络也够。这条和 _pre 配额叠起来，攻击者要维持
    # 占位就得把连接率提到原来的 4 倍以上。
    conn.settimeout(min(timeout, FIRST_BYTE_TIMEOUT))
    fr = FrameReader()
    first = None
    while first is None:
        d = conn.recv(65536)
        if not d:
            raise LinkError("对方在握手时断开")
        msgs = fr.feed(d)
        if msgs:
            first = msgs[0]
    conn.settimeout(timeout)      # 第一包到了，后面按正常时限走
    if len(first) < 4 or first[:4] != MAGIC_C:
        raise LinkError("握手包格式不对")
    want = 4 + 32 + 32 + mlkem.EK_SIZE + 32
    if len(first) != want:
        raise LinkError("握手包长 %d，只认 %d：对端是旧版。"
                        "v4.9 起密钥协商混入 ML-KEM-768（抗量子），"
                        "三端必须同时升到同一版本" % (len(first), want))
    ceph, salt = first[4:36], first[36:68]
    ek = first[68:68 + mlkem.EK_SIZE]
    try:
        st, ybytes = spake2.respond(psk, first[68 + mlkem.EK_SIZE:])
        pake = spake2.finish(st)
    except ValueError as e:
        raise LinkError("对端的 SPAKE2 份额不合法：%s" % e)
    sk, spub = seal.gen_keypair()
    try:
        pq, ct = mlkem.encaps(ek)
    except ValueError as e:
        raise LinkError("对端的 ML-KEM 公钥不合法：%s" % e)
    body = MAGIC_S + spub + ct + ybytes
    send_msg(conn, body + spake2.confirm(pake, body + ceph + salt, b" S"))
    shared = seal.x25519(sk, ceph)
    kc, ks = _derive(shared, pake, salt, ceph, spub, pq)
    # 等控制端回确认。口令不对时这里必然不匹配——这就是「口令错」的唯一信号，
    # 而攻击者从 Y 里看不出任何关于口令的信息。
    fr = FrameReader()
    mac_c = None
    rest = []
    deadline = time.time() + timeout
    while mac_c is None:
        left = deadline - time.time()
        if left <= 0:
            raise PassFail("等口令确认超时")
        conn.settimeout(left)
        d = conn.recv(65536)
        if not d:
            # 爆破客户端猜错就挂电话，走的就是这一条。必须记账。
            raise PassFail("对端在确认口令前断开")
        msgs = fr.feed(d)
        if msgs:
            mac_c = msgs[0]
            rest = msgs[1:]
    if not hmac.compare_digest(mac_c,
                               spake2.confirm(pake, body + ceph + salt, b" C")):
        raise PassFail("口令不对：对端的 SPAKE2 确认不匹配")
    conn.settimeout(None)
    return kc, ks, rest


def client_handshake(conn, psk, timeout=6.0):
    conn.settimeout(timeout)
    sk, cpub = seal.gen_keypair()
    salt = os.urandom(32)                       # 每次连接一个新随机盐
    ek, dk = mlkem.keygen()                     # 抗量子那一半
    st, xbytes = spake2.start(psk)              # 口令那一半
    body = MAGIC_C + cpub + salt + ek + xbytes
    send_msg(conn, body)
    fr = FrameReader()
    msgs = []
    while not msgs:
        d = conn.recv(65536)
        if not d:
            raise LinkError("对端在握手时断开")
        msgs = fr.feed(d)
    msg = msgs[0]
    leftover = msgs[1:]
    want = 4 + 32 + mlkem.CT_SIZE + 32 + 32
    if len(msg) != want or msg[:4] != MAGIC_S:
        raise LinkError("握手应答格式不对（长 %d，只认 %d）：对端可能是旧版"
                        % (len(msg), want))
    spub = msg[4:36]
    ct = msg[36:36 + mlkem.CT_SIZE]
    ybytes = msg[36 + mlkem.CT_SIZE:68 + mlkem.CT_SIZE]
    try:
        pake = spake2.finish(st, ybytes)
    except ValueError as e:
        raise LinkError("被控端的 SPAKE2 份额不合法：%s" % e)
    if not hmac.compare_digest(msg[-32:],
                               spake2.confirm(pake, msg[:-32] + cpub + salt, b" S")):
        raise LinkError("口令不对：被控端的 SPAKE2 确认不匹配")
    send_msg(conn, spake2.confirm(pake, msg[:-32] + cpub + salt, b" C"))
    pq = mlkem.decaps(dk, ct)
    shared = seal.x25519(sk, spub)
    kc, ks = _derive(shared, pake, salt, cpub, spub, pq)
    conn.settimeout(None)
    # 服务端常常把应答和元信息帧一起发过来，剩下的必须交回调用方，不能丢
    return kc, ks, leftover


PAD_BUCKETS = (256, 1024, 8192, 65536)


class Cipher:
    """一个方向的 AEAD：消息密钥链 + 计数器 nonce + 明文填桶。

    和 v5.5 的差别只有一处，但性质变了。v5.5 是「一个会话密钥不变，
    nonce 递增」——拿到那个密钥，整段会话的历史和未来全能解。现在是
    「每条消息用 HKDF 从上一个密钥推一个新密钥」，推过去就丢：
    某一条的密钥泄漏，只影响那一条，历史解不开，往前也推不动。

    这是 Signal 的对称棘轮，但没做 DH 棘轮那半——细粒度的前向保密已经
    由「每条消息换密钥」给到，backward secrecy（被长期入侵后恢复）靠
    现有的周期性 T_REKEY（X25519 + ML-KEM-768）顶上，没必要为它每个
    消息跑一次 DH。

    nonce 仍然是从 0 开始的计数，接收端要它来定位该推几步。允许向前跳
    （MQTT QoS1 可能重排、TCP 丢包后重连补发），跳过的密钥缓存在
    _skip 里等它到，缓存有上限，超了就把最旧的扔掉——那些消息就再也
    解不开，这是故意的，不能让对端用一个很大的序号把内存撑爆。

    明文 = u32 真实长度 + 内容 + 随机填充，填到最近的桶（256/1K/8K/64K）。
    """
    __slots__ = ("key", "tx", "rx", "pad", "_tk", "_rk", "_skip", "_lock",
                 "_degraded")

    _SKIP_MAX = 256          # 最多同时缓存多少个跳过的消息密钥

    def __init__(self, key, pad=True):
        self.key = key          # 链的根，只用于重建；实际加解密用 _tk/_rk
        self.tx = 0
        self.rx = 0
        self.pad = pad
        self._tk = key          # 发送侧当前密钥
        self._rk = key          # 接收侧当前密钥
        self._skip = {}         # seq -> 消息密钥
        self._lock = threading.Lock()
        self._degraded = 0      # 因缓存溢出而彻底解不开的消息数（只用于审计）

    @staticmethod
    def _nonce(n):
        return b"\x00\x00\x00\x00" + struct.pack(">Q", n)

    @staticmethod
    def _ratchet(k):
        # 用 HKDF 而不是直接 sha256(k)：要和其它所有派生域分开，
        # 换成 sha256 会让这条链和别处的哈希有结构上的关联
        return seal.hkdf(k, b"rc4-chain", b"rc4-chain-step", 32)

    def seal(self, aad, plain, pad=None):
        body = struct.pack(">I", len(plain)) + plain
        if self.pad if pad is None else pad:
            for b in PAD_BUCKETS:
                if len(body) <= b:
                    body += os.urandom(b - len(body))
                    break
            else:
                body += os.urandom(65536 - len(body) % 65536)
        with self._lock:
            self._tk = self._ratchet(self._tk)
            k = self._tk
            n = self._nonce(self.tx)
            self.tx += 1
        return n + seal.aead_seal(k, n, aad, body)

    def _key_for(self, n):
        """把接收链推到第 n 条，返回那条的消息密钥。调用方持锁。"""
        seq = struct.unpack(">Q", n[4:12])[0]
        if seq in self._skip:
            return self._skip.pop(seq)
        if seq < self.rx:
            # 比当前进度还旧、又不在缓存里：要么重放，要么缓存早被挤掉
            raise LinkError("消息序号过旧：重放，或跳过的密钥已过期")
        behind = seq - self.rx
        if behind > self._SKIP_MAX:
            # 一次跳太远，不跟。真丢这么多帧说明链路已经烂了，
            # 与其缓存一堆永远用不上的密钥，不如让它重连
            raise LinkError("消息序号跳得太远（%d 条），拒绝追" % behind)
        for _ in range(behind):
            self._rk = self._ratchet(self._rk)
            self._skip[self.rx] = self._rk
            self.rx += 1
        while len(self._skip) > self._SKIP_MAX:
            self._skip.pop(min(self._skip), None)
            self._degraded += 1
        self._rk = self._ratchet(self._rk)
        self.rx = seq + 1
        return self._rk

    def open(self, aad, blob):
        if len(blob) < 13:
            raise LinkError("消息太短")
        n = blob[:12]
        with self._lock:
            k = self._key_for(n)
        body = seal.aead_open(k, n, aad, blob[12:])
        if len(body) < 4:
            raise LinkError("明文体太短")
        ln = struct.unpack(">I", body[:4])[0]
        if 4 + ln > len(body):
            raise LinkError("明文体长度越界")
        return body[4:4 + ln]


# ------------------------------------------------------------- 服务端
class DeskServer:
    def __init__(self, psk, bind="127.0.0.1", port=7901, fps=8.0,
                 quality="light", tile=64, display=None, verbose=True,
                 use_damage=True, use_shm=True, screen=None, inp=None,
                 on_pair=None, pair_ttl=60.0,
                 exec_policy="off", console=None, rekey_every=600.0,
                 mqtt=None):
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
        self._on_pair = on_pair       # 新设备请求配对时的本机提示钩子
        self.pair_ttl = pair_ttl      # 等控制端输码的时长，超时即拒
        self.screen = None
        self.inp = None
        self.stats = {"frames": 0, "bytes": 0, "events": 0, "denied": 0,
                      "exec": 0, "exec_deny": 0}
        self.exec_policy = exec_policy   # off / allow / ask / deny
        self.console = console           # 常驻控制台，可为 None
        self.rekey_every = float(rekey_every)   # 定期换钥间隔（秒），0 = 只换一次
        self.pause_level = 0             # 0 正常 / 1 断会话 / 2 全面冻结 / 3 只冻结输入画面
        self._stop_ev = None
        self.mqtt = mqtt                 # (host, port, tls, user, pwd) 或 None
        self._listener = None

        # 并发：一个会话一个线程。以前是串行的——一条不发数据的空连接
        # 就能把后面所有正常连接堵在 accept 里，等到握手超时才放行。
        self._lock = threading.RLock()       # 保护 stats / 共享后端
        self._slots = threading.BoundedSemaphore(8)   # 认证后的并发会话上限
        # 当前占用数。以前只在 _slot_ready 里 +1、永远不减，还被当成
        # 「当前占用」展示过——那是错的，它只会一路涨。现在归还处同步减 1。
        self._slots_held = 0
        # 认证前的那一道闸。和 _slots 分开是必须的：哑连接（只 connect 不发
        # 一个字节）能占到握手超时才被清掉，如果它占的是会话槽，8 条就够把
        # 8 个槽全占死，合法的人连握手都进不来——实测正是这样。现在哑连接
        # 只能占 _pre 这一层（全局 32、陌生来源 4、认证过的来源不限），
        # 会话槽要握手成功才发。
        self._pre = {}                 # id(conn) -> (开始时间, ip, conn)
        self._exec_buckets = {}        # sid -> [剩余令牌, 上次补充时间]
        self._pair_prompt = {}         # peer 哈希 -> [弹窗时间戳...]
        # 认证前的连接配额。满了不硬拒，踢最老的腾位——硬拒的方案全都会
        # 被人用「先把位置占满」变成拒绝服务：
        #   * 全局 32 被一个 IP 占满，合法的人进不来（实测 32 条合法握手包
        #     就能做到，ML-KEM ek 和曲线点本地都能生成，不需要口令）。
        #   * 按 IP 卡死也不行：NAT 后面一整个办公室一个出口 IP，按 4 卡就
        #     连自己人一起拦。
        # 试过「认证过的 IP 豁免单 IP 限制」，结果是反向优化——那个 IP 一旦
        # 认证过一次，它的 32 条攻击连接就再也不受限，直接把全局占满。
        # 所以改成 LRU：全局 32、单来源 4，谁的连接最老就先让谁的位。
        # 攻击者要持续占位就得一直补连接，正常用户随时能挤进来。
        self._pre_ip_max = int(os.environ.get("RC_PRE_IP_MAX", "4"))
        self._pre_lock = threading.Lock()
        self._threads = []
        self._sid_seq = 0
        self._arb = lease.InputArbiter(lease_ms=800)   # 输入仲裁，多人连时防打架

    def _log(self, *a):
        if self.verbose:
            print("[%s] [desk-srv]" % time.strftime("%H:%M:%S"), *a, flush=True)

    def _new_screen(self):
        """给一个会话开独立的抓屏实例。

        frame_damage 的 prev 是会话态：两个会话共用一份 prev，A 收到增量后
        prev 变成 A 的认知，B 再拿自己的差分去套就乱了。所以每会话一份。
        注入后端（Windows / Android）没法复制，只能共用，那就靠 _lock 串行。
        """
        if self._screen_in is not None:
            return self._screen_in, "injected"
        if self.use_shm and x11shm is not None and x11screen is not None:
            return x11shm.open_best(self.display, tile=self.tile, prefer_shm=True)
        if x11screen is not None:
            return x11screen.X11Screen(self.display, tile=self.tile), "XGetImage"
        raise LinkError("没有抓屏后端：这一端请用 screen= 注入本平台后端")

    # ---------------------------------------------------------- 停止
    def request_stop(self):
        """控制台 quit / 托盘都能调。"""
        if self._stop_ev is not None:
            self._stop_ev.set()

    # ---------------------------------------------------------- 本机执行
    def run_local(self, cmd, timeout=30.0):
        """在这台机器上跑一条命令，返回 (rc, stdout, stderr)。控制台 exec 用。"""
        import subprocess
        try:
            p = subprocess.run(cmd, shell=True, capture_output=True,
                               timeout=timeout, cwd=os.path.expanduser("~"))
        except subprocess.TimeoutExpired as e:
            return 124, _dec(e.stdout), "超时 %ds" % timeout
        except Exception as e:
            return 126, "", repr(e)
        return p.returncode, _dec(p.stdout), _dec(p.stderr)

    # ---------------------------------------------------------- exec 通道
    def _ask_human(self, cmd, why):
        """打断档：在本机问一句。没人答就拒。"""
        c = self.console
        if c is None:
            return False        # 后台没人看着，直接拒
        c.out("[?] 控制端要执行：%s" % cmd)
        c.out("    %s" % why)
        c.out("    %d 秒内在控制台输 yes 放行；输别的、或者不管，都拒"
              % int(EXEC_ASK_TIMEOUT))
        end = time.time() + EXEC_ASK_TIMEOUT
        while time.time() < end:
            try:
                line = c.inbox.get(timeout=0.5)
            except Exception:
                continue
            return line.strip().lower() in ("yes", "y", "是")
        return False

    def _send_exec(self, conn, ks, t, payload=b"", rc=0, out="", err=""):
        if t == T_EXEC_DENY:
            body = bytes([t]) + (payload or b"")
        else:
            ob = out.encode("utf-8", "replace")[:EXEC_MAX_OUT]
            eb = err.encode("utf-8", "replace")[:EXEC_MAX_OUT]
            body = bytes([t]) + struct.pack(">iI", int(rc), len(ob)) + ob + eb
        try:
            send_msg(conn, ks.seal(AAD_S2C, body))
        except OSError:
            pass

    def _exec_allow(self, sid):
        """会话级令牌桶。返回 False 表示这条命令该拒。"""
        now = time.time()
        with self._lock:
            b = self._exec_buckets.get(sid)
            if b is None:
                b = [EXEC_BURST, now]
                self._exec_buckets[sid] = b
            b[0] = min(EXEC_BURST, b[0] + (now - b[1]) * EXEC_RATE)
            b[1] = now
            if b[0] < 1.0:
                return False
            b[0] -= 1.0
            return True

    def _handle_exec(self, conn, kc, ks, cmd, sid=None):
        import audit
        import execgate
        if sid is not None and not self._exec_allow(sid):
            self.stats["exec_deny"] += 1
            self._send_exec(conn, ks, T_EXEC_DENY,
                            ("命令太快了：限 %g 条/秒（突发 %g）"
                             % (EXEC_RATE, EXEC_BURST)).encode())
            audit.record("exec.rate", detail=cmd[:120])
            self._log("exec 被限速：%r" % cmd[:80])
            return
        self.stats["exec"] += 1
        verdict, why = execgate.decide(cmd, self.exec_policy)
        if self.console is not None:
            self.console.cmd(cmd, verdict)
        self._log("exec 请求 %r → %s" % (cmd[:120], verdict))

        if verdict == "off":
            self.stats["exec_deny"] += 1
            self._send_exec(conn, ks, T_EXEC_DENY,
                            "本机没开 exec 通道（--exec off）".encode())
            audit.record("exec.deny", detail=("通道未开：%s" % cmd)[:160])
            return
        if verdict == "deny":
            self.stats["exec_deny"] += 1
            self._send_exec(conn, ks, T_EXEC_DENY, why.encode())
            audit.record("exec.deny", detail=("%s ← %s" % (why, cmd))[:160])
            if self.console is not None:
                self.console.denied(cmd, why)
            return
        if verdict == "ask" and not self._ask_human(cmd, why):
            self.stats["exec_deny"] += 1
            self._send_exec(conn, ks, T_EXEC_DENY,
                            ("本机没人放行（%s）" % why).encode())
            audit.record("exec.deny", detail=("无人放行：%s" % cmd)[:160])
            if self.console is not None:
                self.console.denied(cmd, "没人放行")
            return

        rc, out, errout = self.run_local(cmd)
        audit.record("exec.run", detail=("%s → rc=%d" % (cmd, rc))[:160])
        if self.console is not None:
            self.console.out_of("(rc=%d) %s" % (rc, (out or errout or "（无输出）")))
        self._send_exec(conn, ks, T_STDOUT, rc=rc, out=out, err=errout)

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
        if self._inp_in is not None:
            self.inp = self._inp_in
        else:
            self.inp = x11input.X11Input(self.display) if x11input else None
            if self.inp is None:
                raise LinkError("没有可用的输入注入后端（无头环境请注入 inp=）")
        ls = None
        if self.mqtt:
            import mqttlink
            host, mport, tls, user, pwd = self.mqtt[:5]
            pin = self.mqtt[5] if len(self.mqtt) > 5 else None
            ca = self.mqtt[6] if len(self.mqtt) > 6 else None
            try:
                m = mqttlink.make_mqtt(host, mport, use_tls=tls, user=user, pwd=pwd,
                                       pin=pin, ca_file=ca)
            except Exception as e:
                # 证书不对 / broker 连不上，在这儿就干净停下，别把栈抛给用户。
                # 这条路径上还没建任何会话，停掉没有副作用。
                self._log("连不上 broker：%s" % (e,))
                return
            room = mqttlink.room_of(self.psk, "desktop")
            self._listener = mqttlink.MqttListener(
                m, room, verbose=self.verbose,
                broker_cfg=(host, mport, tls, user, pwd, pin, ca), psk=self.psk)
            self._log("走 MQTT 隧道：broker=%s:%d tls=%s room=%s  %dx%d  fps=%.1f 抓屏=%s"
                      % (host, mport, tls, room, self.screen.width,
                         self.screen.height, self.fps, self.backend))
        else:
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            ls.bind((self.bind, self.port))
            ls.listen(4)
            self._log("监听 %s:%d  %dx%d  fps=%.1f quality=%s  抓屏=%s"
                      % (self.bind, self.port, self.screen.width, self.screen.height,
                         self.fps, self.quality, self.backend))
        self._stop_ev = stop
        try:
            while True:
                if stop is not None and stop.is_set():
                    break
                if self.pause_level == 2:
                    time.sleep(0.2)      # 全面冻结：连 accept 都不做
                    continue
                if ls is None:
                    conn, addr = self._listener.accept(timeout=0.5)
                    if conn is None:
                        continue
                else:
                    r, _, _ = select.select([ls], [], [], 0.5)
                    if not r:
                        continue
                    conn, addr = ls.accept()
                import audit
                import pairing
                if isinstance(addr[1], int):
                    rmt = "%s:%d" % (addr[0], addr[1])
                else:
                    rmt = "%s/%s" % (addr[0], addr[1])
                # MQTT 隧道里没有「来源 IP」这个概念：所有控制端都是从 broker
                # 那一个连接进来的，对端地址一律是 broker。按 IP 分桶会把所有
                # 人捆成一个桶，一个人错 10 次全网锁 30 秒——那是给攻击者递刀。
                # 所以 MQTT 模式只保留全局软降速，不做 per-source 锁。
                src_key = addr[0] if isinstance(addr[1], int) else ""
                sdelay = pairing.soft_delay()
                if sdelay > 0:
                    self._log("全局口令错 %d 次/分钟，这条连接自己等 %.1f 秒"
                              % (pairing.global_rate(), sdelay))
                aleft = pairing.auth_locked(src_key) if src_key else 0
                if aleft > 0:
                    self._log("口令连续错 %d 次，%s 还要 %d 秒才能再连"
                              % (pairing._AUTH_MAX, addr[0], int(aleft)))
                    audit.record("auth.locked", remote=rmt,
                                 detail="口令在线猜节流")
                    self.stats["denied"] += 1
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
                if not self._pre_take(src_key, conn):
                    self._log("%s 被挡在认证前配额之外" % rmt)
                    audit.record("session.busy", remote=rmt,
                                 detail="认证前配额已满（全局 %d / 陌生来源 %d）"
                                        % (len(self._pre), self._pre_ip_max))
                    with self._lock:
                        self.stats["denied"] += 1
                    try:
                        conn.close()
                    except OSError:
                        pass
                    continue
                self._log("连入 %s，开始握手" % rmt)
                t_start = time.time()
                audit.record("session.start", remote=rmt)
                # 一个会话一个线程：以前串行处理，一条只连不发数据的连接
                # 就能把后面所有人堵在 accept 里，等到握手超时才放行。
                th = threading.Thread(target=self._serve_one,
                                      args=(conn, addr, stop, rmt, t_start,
                                            sdelay, src_key),
                                      daemon=True)
                th.start()
                self._threads = [x for x in self._threads if x.is_alive()]
                self._threads.append(th)
                continue
        finally:
            if ls is not None:
                ls.close()
            if self._listener is not None:
                self._listener.close()
            if self.screen:
                self.screen.close()
            if self.inp:
                self.inp.close()
            self._log("退出，统计 %s" % self.stats)

    def _pre_take(self, ip, conn):
        """认证前占一个位置。满了踢最老的，不硬拒。

        ip 为空（MQTT 隧道里没有可信来源）时只按全局算。
        """
        with self._pre_lock:
            self._pre = {k: v for k, v in self._pre.items()}
            if ip and self._pre_ip_max > 0:
                same = [k for k, v in self._pre.items() if v[1] == ip]
                while len(same) >= self._pre_ip_max:
                    victim = min(same, key=lambda k: self._pre[k][0])
                    self._kill_pre(victim)
                    same.remove(victim)
            while len(self._pre) >= PRE_MAX:
                victim = min(self._pre, key=lambda k: self._pre[k][0])
                self._kill_pre(victim)
            self._pre[id(conn)] = (time.time(), ip, conn)
            return True

    def _kill_pre(self, key):
        """踢掉一条认证前连接：关掉它，让那条线程自己收尾。调用时须持锁。"""
        item = self._pre.pop(key, None)
        if not item:
            return
        try:
            item[2].shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def _pre_give(self, conn):
        with self._pre_lock:
            self._pre.pop(id(conn), None)

    def _serve_one(self, conn, addr, stop, rmt, t_start, sdelay=0.0, pre_ip=""):
        """一个会话一个线程跑完整个生命周期，最后一定归还认证前的槽位。

        会话槽不在这里管：_session 自己拿的自己还（见 _slot_give）。
        以前判断「_session 正常返回了没有」来决定要不要 release，配对阶段
        一失败就永远不还，8 次之后整个服务拒连。
        """
        import audit
        said_why = False
        try:
            if sdelay > 0:
                # 软降速只拖这一条连接自己。以前是在 accept 循环里 sleep，
                # 一个人把口令猜错几十次，所有新连接一起陪睡。
                time.sleep(sdelay)
            self._session(conn, addr, stop, self._slot_ready)
            audit.record("session.end", remote=rmt,
                         duration=round(time.time() - t_start, 1))
        except (LinkError, OSError, ValueError) as e:
            with self._lock:
                self.stats["denied"] += 1
            said_why = True
            audit.record("session.deny", remote=rmt,
                         detail=str(e)[:120],
                         duration=round(time.time() - t_start, 1))
            self._log("会话结束：%s" % e)
        finally:
            self._close_politely(conn, drain=said_why)
            self._pre_give(conn)

    @staticmethod
    def _close_politely(conn, drain=False, timeout=0.5):
        """半关再关，让最后那条 DENY 真的送到对端。

        原来是 shutdown(SHUT_RDWR) 紧接着 close：对端还有没读走的入站数据
        时内核回 RST，排在发送队列里的「本机提示太频繁」「并发会话已满」
        「配对已临时锁定」全被丢掉，客户端只看得到「对端断开」——三种完全
        不同的拒绝原因退化成同一句话，出问题时没法判断是被哪道闸拦的。
        """
        try:
            conn.shutdown(socket.SHUT_WR)
        except Exception:
            pass
        if drain:
            try:
                conn.settimeout(timeout)
                while conn.recv(4096):
                    pass
            except Exception:
                pass
        try:
            conn.close()
        except Exception:
            pass

    def _slot_ready(self):
        """握手成功后的回调：这时候才发会话槽。

        认证前不发——没通过握手的连接不配占一个会话位。返回 False 表示
        满了，调用方要拒绝这次会话。
        """
        if not self._slots.acquire(blocking=False):
            return False
        with self._lock:
            self._slots_held += 1
        return True

    def _slot_give(self):
        """归还会话槽。必须和 _slot_ready 成对，由 _session 的 finally 兜住。

        以前只在 _session 正常返回后才归还：配对阶段任何一处抛异常（猜错码、
        提示配额满、对端拿到码就挂断、换钥超时、暂停中连入），槽就永远回不
        来。8 次之后 _slots 归零，连已配对设备都进不来，只能重启进程。
        """
        try:
            self._slots.release()
        except ValueError:
            pass
        with self._lock:
            if self._slots_held > 0:
                self._slots_held -= 1

    # ------------------------------------------------------------ 配对（M1）
    def _recv1(self, conn, kc, want, timeout=70.0, pending=()):
        """在配对阶段收一条指定类型的消息。

        pending 是握手阶段多读进来的字节（口令确认和数据帧可能挤在一个 TCP 段）。
        """
        fr = FrameReader()
        buf = list(pending)
        conn.settimeout(timeout)
        try:
            while True:
                while buf:
                    blob = buf.pop(0)
                    try:
                        plain = kc.open(AAD_C2S, blob)
                    except ValueError:
                        continue
                    if plain and plain[0] == want:
                        return plain
                d = conn.recv(65536)
                if not d:
                    return None
                buf.extend(fr.feed(d))
        finally:
            conn.settimeout(None)

    def _pair(self, conn, kc, ks, pending=()):
        """握手之后、发元信息之前：证明设备身份，并确认这台机器同意被控。

        token 过了只说明能连上来。能不能操作这台机器，要本机点头。
        """
        import audit
        import pairing
        sk, _ = pairing.identity()
        nonce = os.urandom(16)
        send_msg(conn, ks.seal(AAD_S2C,
                             bytes([T_PAIR_HELLO]) + pairing.pub_of(sk) + nonce))
        m = self._recv1(conn, kc, T_PAIR_PROOF, pending=pending)
        if m is None:
            raise LinkError("对端没有回应配对请求")
        cpub, prf = m[1:33], m[33:65]
        if len(prf) != 32 or not pairing.verify(cpub, sk, nonce, prf):
            send_msg(conn, ks.seal(AAD_S2C,
                                 bytes([T_PAIR_DENY]) + "配对证明不通过".encode()))
            audit.record("pair.deny", peer=cpub.hex(), detail="配对证明不通过")
            raise LinkError("配对证明不通过：对端不持有该设备长期私钥")
        sd = seal.x25519(sk, cpub)      # 长期静态 DH，换钥时混进密钥
        h = cpub.hex()
        if pairing.is_paired(h):
            pairing.touch(h)
            audit.record("pair.recheck", peer=h, remote="")
            send_msg(conn, ks.seal(AAD_S2C, bytes([T_PAIR_OK])))
            self._log("配对复核通过：已授权设备 %s…" % h[:16])
            return sd
        left = pairing.fail_locked(h)
        if left > 0:
            self._log("配对码已被连续猜错 %d 次，还剩 %d 秒才允许再试"
                      % (pairing._FAIL_MAX, int(left)))
            audit.record("pair.locked", peer=h,
                         detail="猜错次数过多，冷却中")
            send_msg(conn, ks.seal(AAD_S2C,
                                 bytes([T_PAIR_DENY]) + "配对已临时锁定".encode()))
            raise LinkError("配对已临时锁定：猜错次数过多，请 %d 秒后再试"
                            % int(left))
        with self._lock:
            _now = time.time()
            self._pair_prompt = {
                k: [t for t in v if _now - t < PAIR_PROMPT_WINDOW]
                for k, v in self._pair_prompt.items()}
            self._pair_prompt = {k: v for k, v in self._pair_prompt.items() if v}
            _total = sum(len(v) for v in self._pair_prompt.values())
            _mine = len(self._pair_prompt.get(h, []))
            # 只有「同一台设备」这一维才用来拒绝：它明确指向一个人在刷。
            _room = _mine < PAIR_PROMPT_PER_PEER
            if _room:
                self._pair_prompt.setdefault(h, []).append(_now)
        if not _room:
            # 同一台设备 60 秒内第二次要码：拒绝。这台机器看不到第二个码，
            # 继续走也只是干等超时。
            audit.record("pair.prompt_limit", peer=h,
                         detail="同一设备提示过频（%d 次 / %d 秒）"
                                % (PAIR_PROMPT_PER_PEER,
                                   int(PAIR_PROMPT_WINDOW)))
            send_msg(conn, ks.seal(AAD_S2C,
                                   bytes([T_PAIR_DENY]) +
                                   "本机提示太频繁".encode()))
            raise LinkError("配对提示过于频繁：同一设备 %d 次 / %d 秒"
                            % (PAIR_PROMPT_PER_PEER, int(PAIR_PROMPT_WINDOW)))
        if _total >= PAIR_PROMPT_MAX:
            # 全局这一维只用来降速，不拒绝。以前它是个共享闸门：一个人用
            # 不同密钥连发 10 次，60 秒内所有新设备一律被拒——包括真正
            # 拿着码的那台。窗口内总数超了，说明有人在刷，那就把弹窗节奏
            # 放缓，代价落在他自己身上，别人不受影响。
            delay = min(5.0, 1.0 + (_total - PAIR_PROMPT_MAX) * 0.5)
            self._log("提示总次数已超全局参考值（%d 次 / %ds），本条延后 %.1fs"
                      % (_total, int(PAIR_PROMPT_WINDOW), delay))
            time.sleep(delay)
        pair_nonce = os.urandom(16)
        code = pairing.code_for(h, sk, pair_nonce)
        self._log("新设备请求配对 %s…   配对码 %s   （%d 秒内在控制端输入；"
                  "不输入即拒绝）" % (h[:16], code, int(self.pair_ttl)))
        audit.record("pair.request", peer=h, detail="本机显示配对码")
        if self._on_pair:
            try:
                self._on_pair(h, code)
            except Exception:
                pass
        send_msg(conn, ks.seal(AAD_S2C, bytes([T_PAIR_CODE])))
        for i in range(3):
            m = self._recv1(conn, kc, T_PAIR_CODE_IN, timeout=self.pair_ttl)
            if m is None:
                break
            if pairing.check_code(h, m[1:].decode("ascii", "replace"),
                                  pair_nonce):
                pairing.add(h, "")
                pairing.note_ok(h)
                audit.record("pair.ok", peer=h, detail="本机确认通过")
                send_msg(conn, ks.seal(AAD_S2C, bytes([T_PAIR_OK])))
                self._log("配对成功，已写入 peers：%s…" % h[:16])
                return sd
            pairing.note_fail(h)
            self._log("配对码不对，还剩 %d 次、全局累计猜错 %d 次"
                      % (3 - i - 1, pairing._fail_cache["n"]))
            send_msg(conn, ks.seal(AAD_S2C, bytes([T_PAIR_CODE])))
        audit.record("pair.deny", peer=h, detail="配对码错误或超时")
        send_msg(conn, ks.seal(AAD_S2C,
                             bytes([T_PAIR_DENY]) + "配对码错误或超时".encode()))
        raise LinkError("配对被拒：本机没有完成确认，控制权不成立")

    def _rekey_srv(self, conn, kc, ks, sd):
        """服务端发起换钥：发新临时公钥 → 收对方的 → 双方各算一次新密钥。

        切换点在收到 ACK 之后：ACK 本身还用旧密钥，不会被新旧不一致卡住。
        等 ACK 期间收到的事件照常执行，不丢输入。
        """
        sk, spub = seal.gen_keypair()
        ek, dk = mlkem.keygen()
        send_msg(conn, ks.seal(AAD_S2C, bytes([T_REKEY]) + spub + ek))
        fr = FrameReader()
        deadline = time.time() + 10.0
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise LinkError("换钥没有回应")
            r, _, _ = select.select([conn], [], [], left)
            if not r:
                continue
            d = conn.recv(65536)
            if not d:
                raise LinkError("换钥时对端断开")
            for blob in fr.feed(d):
                try:
                    plain = kc.open(AAD_C2S, blob)
                except ValueError:
                    continue
                if (plain and plain[0] == T_REKEY_ACK
                        and len(plain) >= 33 + mlkem.CT_SIZE):
                    dh = seal.x25519(sk, plain[1:33])
                    pq = mlkem.decaps(dk, plain[33:33 + mlkem.CT_SIZE])
                    return _rekey_derive(kc.key, ks.key, sd, dh, pq)
                self._apply(plain)

    def _session(self, conn, addr, stop, slot_ready):
        import pairing
        try:
            kc, ks, pending = server_handshake(conn, self.psk)
        except PassFail:
            if isinstance(addr[1], int):    # MQTT 模式没有可信来源标识，只在本地记
                pairing.auth_fail(addr[0])
            raise
        if isinstance(addr[1], int):
            pairing.auth_ok(addr[0])
        if not slot_ready():
            # 连 DENY 都要发一条：不然客户端只看到「对端断开」，分不清是
            # 口令错、配对被拒还是服务端满了。这时候握手已经完成，有密钥。
            try:
                send_msg(conn, ks.seal(AAD_S2C,
                                       bytes([T_PAIR_DENY])
                                       + "本机并发会话已满".encode()))
            except Exception:
                pass
            raise LinkError("并发会话已满（认证后仍无空位）")

        # 从这里起这个会话已经占着槽了，不管下面怎么退出都要还回去。
        # 少了这层 finally，配对阶段任何一处抛异常都会把槽永久吃掉。
        try:
            with self._lock:
                self._sid_seq += 1
                sid = "s%d" % self._sid_seq
            self._arb.register(sid)
            screen = self.screen
            own_screen = False
            if self._screen_in is None and x11screen is not None:
                screen, self.backend = self._new_screen()   # 独立实例，prev 不串
                own_screen = True
            try:
                return self._run_session(conn, addr, stop, kc, ks, pending, sid, screen)
            finally:
                self._arb.unregister(sid)
                with self._lock:
                    self._exec_buckets.pop(sid, None)
                if own_screen:
                    try:
                        screen.close()
                    except Exception:
                        pass
        finally:
            self._slot_give()

    def _run_session(self, conn, addr, stop, kc, ks, pending, sid, screen):
        self._log("握手完成，会话密钥已协商（SRC 盐 + 口令混合 + 双向密钥）")
        sd = self._pair(conn, kc, ks, pending)
        kc, ks = self._rekey_srv(conn, kc, ks, sd)
        self._log("换钥完成：会话密钥已绑定双方设备长期密钥")
        meta = json.dumps({"w": screen.width, "h": screen.height,
                           "tile": self.tile, "fps": self.fps,
                           "quality": self.quality, "proto": "rc4-desktop",
                           "name": socket.gethostname()}).encode()
        send_msg(conn, ks.seal(AAD_S2C, b"\x01" + meta))
        if self.pause_level in (1, 2):
            raise LinkError("本机已暂停（%d 级），先 resume 再连" % self.pause_level)
        fr = FrameReader()
        if self._screen_in is not None:      # 注入后端是共享的，prev 也只能共享
            self.screen.prev = None
        next_frame = time.time()
        interval = 1.0 / self.fps
        last_rekey = time.time()
        while True:
            if stop is not None and stop.is_set():
                return
            if self.rekey_every > 0 and time.time() - last_rekey >= self.rekey_every:
                kc, ks = self._rekey_srv(conn, kc, ks, sd)
                last_rekey = time.time()
                self._log("定期换钥完成（每 %.0f 秒一次）" % self.rekey_every)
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
                        plain = kc.open(AAD_C2S, blob)
                    except ValueError as e:
                        self._log("事件解密失败，丢弃：%s" % e)
                        continue
                    if plain and plain[0] == T_EXEC:
                        self._handle_exec(conn, kc, ks,
                                          plain[1:].decode("utf-8", "replace"),
                                          sid)
                    else:
                        self._apply(plain, sid)
            if self.pause_level == 1:
                raise LinkError("本机暂停：断开当前会话")
            if time.time() >= next_frame and self.pause_level != 3:
                try:
                    with self._lock:
                        pkt = (screen.frame_damage(self.quality) if self.use_damage
                               else screen.frame(self.quality))
                    send_msg(conn, ks.seal(AAD_S2C, b"\x02" + pkt))
                    with self._lock:
                        self.stats["frames"] += 1
                        self.stats["bytes"] += len(pkt)
                except OSError:
                    return
                next_frame = time.time() + interval

    def _apply(self, plain, sid=None):
        if not plain:
            return
        if self.pause_level == 3:
            return          # 只冻结输入画面：键鼠不落地，帧也不发（在 _session 里挡）
        t = plain[0]
        if sid is None:
            return          # 没会话号的调用只可能来自控制台，不走仲裁
        # 多人同时连的时候，输入走仲裁：同一时刻只有一个会话能动键鼠，
        # 否则两路鼠标互相抢位置。没抢到租约的那一路这一次输入直接丢。
        if not self._arb.acquire(sid):
            return
        try:
            if t == 0x10:
                x, y = struct.unpack(">HH", plain[1:5])
                self._arb.inject(sid, self.inp.move, x, y)
            elif t == 0x11:
                self._arb.inject(sid, self.inp.button, plain[1], bool(plain[2]))
            elif t == 0x12:
                down = plain[1]
                n = struct.unpack(">H", plain[2:4])[0]
                self._arb.inject(sid, self.inp.key,
                                 plain[4:4 + n].decode("utf-8"), bool(down))
            elif t == 0x13:
                self._arb.inject(sid, self.inp.scroll,
                                 struct.unpack(">h", plain[1:3])[0])
            elif t == 0x04:
                self.screen.prev = None
            with self._lock:
                self.stats["events"] += 1
        except lease.Denied:
            pass            # 另一个会话正拿着租约，这次丢弃，不报错
        except Exception as e:
            self._log("注入失败：%r" % (e,))


# ------------------------------------------------------------- 客户端
class DeskClient:
    def __init__(self, psk, host="127.0.0.1", port=7901, timeout=8.0,
                 pair_code=None, pair_ident=None, mqtt=None):
        if not psk:
            raise LinkError("没有口令连不上")
        self.mqtt = mqtt        # 给了就走 MQTT 隧道，不给还是 TCP 直连
        self.psk = psk
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = None
        self._sd = None           # 与对端长期密钥的静态 DH（换钥时混入）
        self.kc = None            # 发（C->S）方向的密钥
        self.ks = None            # 收（S->C）方向的密钥
        self.pair_code = pair_code
        self.pair_ident = pair_ident
        self.meta = {}
        self.prev = None
        self.fr = FrameReader()

    def connect(self):
        if self.mqtt:
            import mqttlink
            host, port, tls, user, pwd = self.mqtt[:5]
            pin = self.mqtt[5] if len(self.mqtt) > 5 else None
            ca = self.mqtt[6] if len(self.mqtt) > 6 else None
            m = mqttlink.make_mqtt(host, port, use_tls=tls, user=user, pwd=pwd,
                                   timeout=self.timeout, pin=pin, ca_file=ca)
            room = mqttlink.room_of(self.psk, "desktop")
            s = mqttlink.MqttConnector(m, room, psk=self.psk).connect(timeout=self.timeout)
            self._mqtt_client = m
        else:
            s = socket.create_connection((self.host, self.port), timeout=self.timeout)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(self.timeout)
        self.sock = s
        self.kc, self.ks, leftover = client_handshake(s, self.psk)
        leftover, sd = self._pair_step(s, leftover)
        self.kc, self.ks = self._rekey_cli(s, sd, leftover)
        leftover = []
        for blob in leftover:
            plain = self.ks.open(AAD_S2C, blob)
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
                plain = self.ks.open(AAD_S2C, blob)
                if plain[0] == 0x01:
                    self.meta = json.loads(plain[1:].decode())
        s.settimeout(None)
        return self.meta

    # -------------------------------------------------------- 配对（M1）
    def _ask_code(self):
        try:
            return input("配对码（被控端屏幕上显示的 6 位）: ").strip()
        except EOFError:
            raise LinkError("需要配对码，但当前拿不到输入：加 --pair-code 参数")

    def _pair_step(self, s, leftover):
        """证明本机持有设备长期私钥；首次连接还要输被控端显示的配对码。"""
        import pairing
        fr = FrameReader()
        blobs = list(leftover)
        srv_pub = None
        csk, cpub = self.pair_ident or pairing.identity()
        while True:
            while blobs:
                blob = blobs.pop(0)
                try:
                    plain = self.ks.open(AAD_S2C, blob)
                except ValueError:
                    continue
                t = plain[0]
                if t == T_PAIR_HELLO:
                    spub, nonce = plain[1:33], plain[33:49]
                    srv_pub = spub
                    self._send(bytes([T_PAIR_PROOF]) + cpub
                               + pairing.proof(csk, spub, nonce))
                    continue
                if t == T_PAIR_CODE:
                    code = self.pair_code if self.pair_code is not None else self._ask_code()
                    self._send(bytes([T_PAIR_CODE_IN]) + code.encode())
                    continue
                if t == T_PAIR_OK:
                    if srv_pub is None:
                        raise LinkError("配对通过了但没收到对端长期公钥")
                    return blobs, seal.x25519(csk, srv_pub)
                if t == T_PAIR_DENY:
                    raise LinkError("被控端拒绝配对：%s"
                                    % plain[1:].decode("utf-8", "replace"))
                blobs.insert(0, blob)
                return blobs
            d = s.recv(65536)
            if not d:
                raise LinkError("配对阶段对端断开")
            blobs.extend(fr.feed(d))

    def _on_rekey(self, plain):
        """收到换钥请求：回 ACK，然后切新密钥。

        ACK 用旧密钥发，发完才切；对端也是收到 ACK 才切，两边切换点一致。
        """
        spub = plain[1:33]
        try:
            pq, ct = mlkem.encaps(plain[33:33 + mlkem.EK_SIZE])
        except ValueError as e:
            # 对端发来的 ML-KEM 公钥不合法。换钥失败不该带走正在跑的会话，
            # 继续用旧密钥，记一条日志。
            self._log("换钥请求里的 ML-KEM 公钥不合法，本次换钥跳过：%s" % e)
            return
        sk, cpub = seal.gen_keypair()
        self._send(bytes([T_REKEY_ACK]) + cpub + ct)
        self.kc, self.ks = _rekey_derive(self.kc.key, self.ks.key, self._sd,
                                         seal.x25519(sk, spub), pq)

    def _rekey_cli(self, s, sd, pending=()):
        """连上后等第一次换钥（服务端发起），完成前不进入正常收帧。

        pending 是配对阶段剩下还没处理的帧——服务端常常把 T_PAIR_OK 和
        T_REKEY 挤在同一个 TCP 段里，不把剩的接过来就会一直等不到。
        """
        self._sd = sd
        fr = FrameReader()
        buf = list(pending)
        while True:
            while buf:
                blob = buf.pop(0)
                try:
                    plain = self.ks.open(AAD_S2C, blob)
                except ValueError:
                    continue
                if plain[0] == T_REKEY and len(plain) >= 33 + mlkem.EK_SIZE:
                    self._on_rekey(plain)
                    return self.kc, self.ks
            d = s.recv(65536)
            if not d:
                raise LinkError("等换钥时对端断开")
            buf.extend(fr.feed(d))

    def _send(self, plain):
        send_msg(self.sock, self.kc.seal(AAD_C2S, plain))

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
            plain = self.ks.open(AAD_S2C, blob)
            if plain[0] == T_REKEY and len(plain) >= 33 + mlkem.EK_SIZE:
                self._on_rekey(plain)
                continue
            if plain[0] == 0x02:
                w, h, rgb = framed.decode_frame(plain[1:], self.prev)
                self.prev = rgb
                out = (w, h, rgb)
                cnt += 1
        return out, cnt, wire

    def exec_cmd(self, cmd, timeout=None):
        """在被控端执行一条命令。

        返回 (rc, out, err)；被拒时 rc 为 None，err 里是被拒原因。
        """
        if not self.sock:
            raise LinkError("还没连上，先 connect()")
        self._send(bytes([T_EXEC]) + cmd.encode("utf-8"))
        deadline = time.time() + (timeout if timeout else max(60.0, self.timeout))
        result = None
        while time.time() < deadline:
            r, _, _ = select.select([self.sock], [], [], 0.3)
            if not r:
                continue
            d = self.sock.recv(1 << 20)
            if not d:
                raise LinkError("对端在回命令结果之前断开了")
            # 必须把 feed 吐出来的每一帧都过一遍 ks.open，不能拿到结果就
            # return：一次 recv 常一次带进好几帧（结算帧后面往往还跟着画面帧），
            # feed 已经把字节从缓冲里删了，漏掉的那几帧不会再来，但它们的
            # 序号位置仍然被服务端占了——下一次 open 就报「序号不符」。
            for blob in self.fr.feed(d):
                plain = self.ks.open(AAD_S2C, blob)
                if not plain:
                    continue
                t = plain[0]
                if t == T_REKEY and len(plain) >= 33 + mlkem.EK_SIZE:
                    self._on_rekey(plain)
                    continue
                if t == T_STDOUT:
                    rc = struct.unpack(">i", plain[1:5])[0]
                    n = struct.unpack(">I", plain[5:9])[0]
                    out = plain[9:9 + n].decode("utf-8", "replace")
                    result = (rc, out, plain[9 + n:].decode("utf-8", "replace"))
                    continue
                if t == T_EXEC_DENY:
                    result = (None, "", plain[1:].decode("utf-8", "replace"))
                    continue
                if t == 0x02:
                    w, h, rgb = framed.decode_frame(plain[1:], self.prev)
                    self.prev = rgb
            if result is not None:
                return result
        raise LinkError("等命令结果超时了")

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


# ------------------------------------------------------------- 自检
class NullScreen:
    """不抓屏的抓屏后端：只回一帧纯色图。

    给自检和无头环境用。v5.6 把「必须有抓屏后端」变成硬检查之后，
    selftest 在没有 X 的机器上第一步就抛异常——自检从来没在 CI 里跑起来过，
    等于少了一道闸。这个后端让「协议 / 加密 / 帧流 / 输入 / 执行」这一整套
    可以在任何机器上验，只有「真的抓到桌面」那一项验不了。
    """
    name = "null"

    def __init__(self, w=640, h=480, tile=64):
        self.width = w
        self.height = h
        self.tile = tile
        self.prev = None

    def _raw(self):
        return bytes([40, 44, 52]) * (self.width * self.height)

    def frame(self, quality="light"):
        # 和 X11Screen 一样返回编码后的帧字节，不是 (w,h,rgb) 三元组——
        # 调用方直接 b"\x02" + pkt 塞进加密层。
        pkt = framed.encode_frame(self.width, self.height, self.tile,
                                  self._raw(), self.prev, quality)
        self.prev = bytearray(self._raw())
        return pkt

    def frame_damage(self, quality="light"):
        return self.frame(quality)

    def close(self):
        pass


class NullInput:
    """不注入的输入后端。和 NullScreen 配对，供自检和无头环境使用。

    它把收到的输入事件记下来（selftest 要断言「事件真的到了」），但不碰
    任何真实光标。事件计数在 `events` 里。
    """
    name = "null-inp"

    def __init__(self):
        self.events = []

    def move(self, x, y):
        self.events.append(("move", x, y))

    def button(self, btn, down):
        self.events.append(("button", btn, down))

    def click(self, btn=1):
        self.events.append(("click", btn))

    def scroll(self, dy):
        self.events.append(("scroll", dy))

    def key(self, name, down=True):
        self.events.append(("key", name, down))

    def key_sym(self, keysym, down=True):
        self.events.append(("key_sym", keysym, down))

    def close(self):
        pass


def selftest(port=7911, seconds=6.0):
    import secrets
    import threading

    psk = "selftest-" + secrets.token_hex(8)
    import pairing
    import seal as _sm

    stop = threading.Event()
    import os as _os

    # 判据不能只看 DISPLAY 有没有值：容器里常带着一个连不上的 :99，
    # 「有 DISPLAY」和「X 能用」是两回事。真去开一次，开不起来才退 null。
    def _probe_screen():
        if not _os.environ.get("DISPLAY"):
            return None
        try:
            if x11shm is not None:
                return x11shm.open_best(None, tile=64, prefer_shm=True)[0]
        except Exception:
            pass
        try:
            if x11screen is not None:
                return x11screen.X11Screen()
        except Exception:
            pass
        return None

    def _probe_input():
        if not _os.environ.get("DISPLAY") or x11input is None:
            return None
        try:
            return x11input.X11Input()
        except Exception:
            return None

    real_scr = _probe_screen()
    real_inp = _probe_input()
    headless = real_scr is None
    if real_scr is not None:
        try:
            real_scr.close()
        except Exception:
            pass
    if real_inp is not None:
        try:
            real_inp.close()
        except Exception:
            pass
    srv = DeskServer(psk, port=port, fps=8.0, pair_ttl=2.0,
                     screen=None if real_scr is not None else NullScreen(),
                     inp=None if real_inp is not None else NullInput())
    if headless:
        print("[自检] X 后端开不起来（DISPLAY=%r），用内置 null 抓屏后端"
              "（只验协议，不验真实抓屏）" % _os.environ.get("DISPLAY", ""))
    th = threading.Thread(target=srv.serve_forever, args=(stop,), daemon=True)
    th.start()
    time.sleep(0.8)

    # 控制端用一套独立身份（真实部署里在另一台机器上）
    csk, cpub = _sm.gen_keypair()
    ident = (csk, cpub)
    pairing.remove(cpub.hex())

    # M1 验收①：口令正确、但没配对 → 必须被拒
    t0 = time.time()
    try:
        DeskClient(psk, port=port, pair_ident=ident, pair_code="").connect()
        print("[M1 未配对] FAIL 口令对了不该放行")
    except (LinkError, OSError, ValueError) as e:
        print("[M1 未配对] OK  被拒 %.1fs：%s" % (time.time() - t0, e))

    # 本机确认一次（真机上这一步是托盘弹窗/控制台输码）
    pairing.add(cpub.hex(), "selftest")
    cli = DeskClient(psk, port=port, pair_ident=ident)
    t0 = time.time()
    meta = cli.connect()
    print("[M1 已配对] OK  握手 %.0f ms  meta=%s" % ((time.time() - t0) * 1000, meta))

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
    if headless:
        cli.move(321, 234)
        time.sleep(0.35)
        got = [e for e in srv.inp.events if e[0] == "move"]
        print("[注入] move(321,234) → 服务端收到 %r（null 后端只验事件到达）"
              % (got[-1] if got else None,))
    else:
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
        if headless:
            expect = NullScreen()._raw()[:len(rgb)]
            diff = sum(1 for i in range(0, len(rgb), 4099) if rgb[i] != expect[i])
            print("[帧流] 与 null 后端底色比对：%d 个采样点不一致（0 = 帧内容正确）" % diff)
        else:
            # 画面内容校验：和本地直抓比较
            s2 = x11screen.X11Screen()
            raw = s2.grab()
            s2.close()
            diff = sum(1 for i in range(0, len(raw), 4099) if raw[i] != rgb[i])
            print("[帧流] 与本地直抓抽样比对：%d 个采样点不一致（0 = 画面一致）" % diff)
    cli.close()
    time.sleep(0.3)

    # M1 验收②：撤销配对后，同一个控制端立刻进不来（服务没重启）
    pairing.remove(cpub.hex())
    t0 = time.time()
    try:
        DeskClient(psk, port=port, pair_ident=ident, pair_code="").connect()
        print("[M1 撤销] FAIL 撤销后还连得上")
    except (LinkError, OSError, ValueError) as e:
        print("[M1 撤销] OK  撤销后立即失效 %.1fs：%s" % (time.time() - t0, e))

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
        t = ""
        if getattr(a, "token", ""):
            ap.error("--token 已停用：口令会进 ps / /proc/<pid>/cmdline，改用 --token-stdin 或 --token-file")
    if not t:
        ap.error("没给口令：用 --token-stdin（推荐）/ --token-file")
    return t


def _default_log_path():
    """daemon 模式的默认日志：跟 audit.log 放一起。"""
    d = pairing.cfg_dir()
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        pass
    return os.path.join(d, "server.log")


def _daemonize(log_path=None):
    """转后台。父进程直接消失（终端立刻还回去），只剩脱离会话的后台进程继续跑。

    log_path 为空时按老样子把 0/1/2 全指 /dev/null——那就一个字都不剩，事后
    出了什么事都查不到。给了 log_path 就把 stdout/stderr 追加到它；stdin 仍然
    指 /dev/null（指日志文件的话，任何读 stdin 都会读到自己的输出）。
    """
    sys.stdout.flush()
    sys.stderr.flush()
    if sys.platform.startswith("win"):
        import subprocess
        argv = [x for x in sys.argv[1:] if x not in ("--daemon",)]
        argv.append("--_daemon_child")
        fl = 0
        for n in ("DETACHED_PROCESS", "CREATE_NEW_PROCESS_GROUP"):
            fl |= int(getattr(subprocess, n, 0))
        redir = subprocess.DEVNULL
        if log_path:
            redir = open(log_path, "ab", buffering=0)   # 子进程自己写，父进程不保留
        subprocess.Popen([sys.executable] + argv, creationflags=fl,
                         stdin=subprocess.DEVNULL, stdout=redir,
                         stderr=redir, close_fds=True)
        os._exit(0)

    if os.fork() > 0:
        os._exit(0)             # 第一次 fork：终端立刻回来
    os.setsid()                 # 脱离控制终端
    if os.fork() > 0:
        os._exit(0)             # 第二次 fork：永远拿不到终端
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    if devnull > 2:
        os.close(devnull)
    if log_path:
        out = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    else:
        out = os.open(os.devnull, os.O_WRONLY)
    for i in (1, 2):
        os.dup2(out, i)
    if out > 2:
        os.close(out)


def serve(a):
    """serve 入口：先问清怎么跑（后台/常驻、exec 档位），再起服务。"""
    import console
    import execgate
    import notice

    execgate.ensure_config()

    policy = a.exec_policy
    mode = a.run_mode

    if getattr(a, "_daemon_child", False):
        mode = "daemon"
        policy = policy or "off"
    else:
        if mode is None:
            mode = console.ask_run_mode(a.port)
        if policy is None:
            policy = console.ask_exec_policy()
    if policy not in execgate.POLICIES:
        policy = "off"

    sys.stdout.flush()

    if mode == "daemon":
        n_deny = len(execgate.load_patterns())
        logf = a.log_file or _default_log_path()
        print("[remote-cmd] 转后台跑。端口 %d，exec=%s，危险清单 %d 条（%s）"
              % (a.port, policy, n_deny, execgate.config_path()))
        print("[remote-cmd] 日志写 %s" % logf)
        print("[remote-cmd]   跟日志：tail -f %s" % logf)
        print("[remote-cmd] 终端还给你。要停：点托盘停止，或 kill 这个进程")
        _daemonize(logf)

    # 必须看得见（v4.5 硬约束）：托盘 / toast。放在 daemon 化之后，pid 才是真的
    rc = notice.gate(a.port, a.notice, os.getpid())
    if rc:
        return rc

    mqtt_cfg = None
    if getattr(a, "broker", ""):
        mpw = a.mqtt_pass or os.environ.get("RC_MQTT_PASS", "")
        if getattr(a, "mqtt_pass_file", ""):
            with open(a.mqtt_pass_file, encoding="utf-8") as f:
                mpw = f.read().strip()
        mqtt_cfg = (a.broker, a.broker_port, a.broker_tls,
                    a.mqtt_user or None, mpw or None,
                    a.broker_fp or None, a.broker_ca or None)

    srv = DeskServer(a.token, bind=a.bind, port=a.port, fps=a.fps,
                     quality=a.quality, tile=a.tile,
                     use_damage=a.damage, use_shm=a.shm,
                     exec_policy=policy, mqtt=mqtt_cfg)

    if mode == "console":
        c = console.Console(srv)
        srv.console = c
        console.banner(a.port, policy)
        c.pump()
        stop = threading.Event()
        srv._stop_ev = stop
        th = threading.Thread(target=srv.serve_forever, args=(stop,), daemon=True)
        th.start()
        try:
            while not stop.is_set() and th.is_alive():
                c.pump()
                time.sleep(0.2)
        except KeyboardInterrupt:
            print("\n[remote-cmd] Ctrl+C，停服务")
            stop.set()
        finally:
            stop.set()
            c.stop()
            th.join(3.0)
        return 0

    srv.serve_forever()
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    s1 = sub.add_parser("serve")
    s1.add_argument("--broker", default="",
                    help="走 MQTT 隧道：broker 主机名。给了就不再监听端口，"
                         "控制端和被控端都主动连 broker，适合 TCP 直连不通的网络")
    s1.add_argument("--broker-port", type=int, default=8883)
    s1.add_argument("--broker-tls", dest="broker_tls", action="store_true", default=True)
    s1.add_argument("--no-broker-tls", dest="broker_tls", action="store_false")
    s1.add_argument("--mqtt-user", default="")
    s1.add_argument("--mqtt-pass", default="",
                    help="broker 密码。会进 ps，生产请用 --mqtt-pass-file")
    s1.add_argument("--mqtt-pass-file", default="")
    s1.add_argument("--broker-ca", default="", help="broker 的 CA 证书文件（自签 broker 用）")
    s1.add_argument("--broker-fp", default="",
                    help="broker 证书的 SHA256 指纹（十六进制）。给了就只认这一张，"
                         "防系统 CA 被误签或中间设备塞自签根")
    s1.add_argument("--no-harden", action="store_true",
                    help="关掉进程自保（禁 core dump / 禁 ptrace）。只有要 gdb 查现场时才用")
    s1.add_argument("--log-file", default="",
                    help="daemon 模式下 stdout/stderr 写哪儿，默认 ~/.config/remote-cmd/server.log")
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
    s1.add_argument("--exec", dest="exec_policy", default=None,
                    choices=["off", "allow", "ask", "deny"],
                    help="远程命令策略：off 不开 / allow 全放 / ask 命中危险先问 / deny 直接拒。"
                         "不给则启动时问一次")
    s1.add_argument("--daemon", dest="run_mode", action="store_const", const="daemon",
                    help="后台跑，命令行立刻还给你")
    s1.add_argument("--foreground", dest="run_mode", action="store_const", const="console",
                    help="前台常驻，带控制台（看命令、看输出、随时暂停）")
    s1.add_argument("--_daemon_child", action="store_true", help=argparse.SUPPRESS)
    s1.set_defaults(run_mode=None)
    s2 = sub.add_parser("client")
    s2.add_argument("--broker", default="",
                    help="走 MQTT 隧道：broker 主机名（和被控端填同一个）")
    s2.add_argument("--broker-port", type=int, default=8883)
    s2.add_argument("--broker-tls", dest="broker_tls", action="store_true", default=True)
    s2.add_argument("--no-broker-tls", dest="broker_tls", action="store_false")
    s2.add_argument("--mqtt-user", default="")
    s2.add_argument("--mqtt-pass", default="")
    s2.add_argument("--mqtt-pass-file", default="")
    s2.add_argument("--broker-ca", default="")
    s2.add_argument("--broker-fp", default="")
    s2.add_argument("--no-harden", action="store_true",
                    help="关掉进程自保（禁 core dump / 禁 ptrace）")
    s2.add_argument("--host", default="127.0.0.1")
    s2.add_argument("--port", type=int, default=7901)
    s2.add_argument("--token", default="")
    s2.add_argument("--token-file", default="")
    s2.add_argument("--token-stdin", action="store_true")
    s2.add_argument("--pair-code", default=None,
                    help="首次配对的 6 位码（不给则交互输入）")
    s2.add_argument("--exec", dest="exec_cmd", default="",
                    help="在对端执行一条命令，回显 stdout/stderr/退出码")
    s2.add_argument("--png", default="")
    s2.add_argument("--seconds", type=float, default=5.0)
    s3 = sub.add_parser("selftest")
    s3.add_argument("--port", type=int, default=7911)
    s3.add_argument("--seconds", type=float, default=6.0)
    a = ap.parse_args()
    # --token 早就不许走 argv 了，broker 密码凭什么可以？同一个程序两套标准
    # 说不过去。密码落在 /proc/<pid>/cmdline 里，同机任意用户 ps 就能读。
    if getattr(a, "mqtt_pass", ""):
        ap.error("--mqtt-pass 不接受命令行密码（会进 ps，同机谁都能看）。"
                 "用 --mqtt-pass-file <文件> 或环境变量 RC_MQTT_PASS")
    # 先自保再干活：密钥从这一刻起就在堆里了
    if not getattr(a, "no_harden", False):
        try:
            import harden
            harden.apply(verbose=True)
        except Exception as e:
            print("[harden] 跳过：%r" % (e,), file=sys.stderr)
    else:
        # 关掉加固必须在审计里留一行。不然事后拿到日志，看不出「当时是有
        # 加固的」还是「当时被人用 --no-harden 起了个裸的」，这两种情况在
        # 事后追责里完全是两回事。
        print("[harden] 已按 --no-harden 关闭进程自保", file=sys.stderr)
        try:
            import audit
            audit.record("harden.state", detail="off（--no-harden）")
        except Exception:
            pass

    if a.mode in ("serve", "client"):     # selftest 自己造口令，不该要 --token
        a.token = _resolve_token(a, ap)
    if a.mode == "serve":
        return serve(a)
    elif a.mode == "client":
        cmq = None
        if getattr(a, "broker", ""):
            mpw = a.mqtt_pass or os.environ.get("RC_MQTT_PASS", "")
            if getattr(a, "mqtt_pass_file", ""):
                with open(a.mqtt_pass_file, encoding="utf-8") as f:
                    mpw = f.read().strip()
            cmq = (a.broker, a.broker_port, a.broker_tls,
                   a.mqtt_user or None, mpw or None,
                   a.broker_fp or None, a.broker_ca or None)
        c = DeskClient(a.token, a.host, a.port, pair_code=a.pair_code, mqtt=cmq)
        print("meta:", c.connect())
        if getattr(a, "exec_cmd", ""):
            rc, out, errout = c.exec_cmd(a.exec_cmd)
            if rc is None:
                print("[被拒] %s" % errout)
                c.close()
                return 4
            print("[退出码] %d" % rc)
            if out:
                print("--- stdout ---")
                print(out, end="" if out.endswith("\n") else "\n")
            if errout:
                print("--- stderr ---")
                print(errout, end="" if errout.endswith("\n") else "\n")
            c.close()
            return 0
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
