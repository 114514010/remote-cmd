"""mlkem.py —— ML-KEM-768（FIPS 203）纯 Python 实现，零外部依赖

为什么要它
----------
现在的会话密钥全部来自 X25519。X25519 的安全性建立在「椭圆曲线离散对数」上，
而这条假设会被足够大的量子计算机破掉——不是「以后某天」，是「今天录下的密文，
十年后解密」。远程控制的流量里有什么：你的屏幕、你的键鼠、你敲的密码。
存下来等以后再解，这个威胁是真实的。

做法是混合：会话密钥 = HKDF(X25519 共享值 + ML-KEM 共享值 + ...)。
攻击者要破必须同时破掉两条假设。一条倒了，另一条还在。

为什么自己写而不是引库
--------------------
三端包里不能假设用户装了 pqcrypto / oqs，也不能假设编译环境。
纯 Python 是最省事的交付方式。代价是慢：一次 keygen 约 3 毫秒，
每次连接跑一次完全够用。

正确性怎么保证
--------------
不是靠「看起来对」。本文件与 kyber_py（FIPS 203 官方参考实现的 Python 移植，
仓库自带 NIST KAT 测试）做双向互操作验证：
  - 我方 keygen → 对方 encaps → 我方 decaps，密钥必须相等
  - 对方 keygen → 我方 encaps → 对方 decaps，密钥必须相等
两个方向都对，才说明编码、NTT、压缩、采样全部一致。

参数（ML-KEM-768）
------------------
    n = 256, q = 3329, k = 3
    eta1 = 2, eta2 = 2, du = 10, dv = 4
    ek = 1184 字节, dk = 2400 字节, ct = 1088 字节, K = 32 字节
"""
import hashlib
import hmac
import os

N = 256
Q = 3329
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

EK_SIZE = 384 * K + 32          # 1184
DK_SIZE = 768 * K + 96          # 2400
CT_SIZE = 32 * (DU * K + DV)    # 1088
SS_SIZE = 32

_ZT = 3303                      # 128^-1 mod 3329


def _br(i, k=7):
    return int(format(i & ((1 << k) - 1), "0%db" % k)[::-1], 2)


# NTT 的旋转因子：17 是 GF(3329) 里的 256 次本原单位根
_ZETAS = [pow(17, _br(i), Q) for i in range(128)]


# ------------------------------------------------------------------ 多项式
def _ntt(f):
    f = list(f)
    k, ln = 1, 128
    while ln >= 2:
        start = 0
        while start < N:
            z = _ZETAS[k]
            k += 1
            for j in range(start, start + ln):
                t = z * f[j + ln]
                f[j + ln] = f[j] - t
                f[j] = f[j] + t
            start += 2 * ln
        ln >>= 1
    return [x % Q for x in f]


def _intt(f):
    f = list(f)
    k, ln = 127, 2
    while ln <= 128:
        start = 0
        while start < N:
            z = _ZETAS[k]
            k -= 1
            for j in range(start, start + ln):
                t = f[j]
                f[j] = t + f[j + ln]
                f[j + ln] = z * (f[j + ln] - t)
            start += 2 * ln
        ln <<= 1
    return [(x * _ZT) % Q for x in f]


def _basemul(a, b):
    """NTT 域逐点相乘。每 4 个系数一组，后一对的旋转因子取反（等价于 FIPS 的成对算法）。"""
    out = [0] * N
    for i in range(64):
        z = _ZETAS[64 + i]
        a0, a1, a2, a3 = a[4 * i], a[4 * i + 1], a[4 * i + 2], a[4 * i + 3]
        b0, b1, b2, b3 = b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]
        out[4 * i] = (a0 * b0 + z * a1 * b1) % Q
        out[4 * i + 1] = (a1 * b0 + a0 * b1) % Q
        out[4 * i + 2] = (a2 * b2 - z * a3 * b3) % Q
        out[4 * i + 3] = (a3 * b2 + a2 * b3) % Q
    return out


def _add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


# ------------------------------------------------------------------ 采样
def _sample_ntt(rho, i, j):
    """SampleNTT：SHAKE128(rho||i||j)，拒绝采样到 [0,q)。

    参考实现固定取 840 字节，理论上可能不够（概率极低但不为零）。
    这里不够就翻倍重取，保证一定能凑满 256 个系数。
    """
    seed = rho + bytes([i, j])
    want = 840
    while True:
        buf = hashlib.shake_128(seed).digest(want)
        out = []
        p = 0
        while p + 3 <= len(buf) and len(out) < N:
            d1 = buf[p] + 256 * (buf[p + 1] % 16)
            d2 = (buf[p + 1] // 16) + 16 * buf[p + 2]
            if d1 < Q:
                out.append(d1)
            if len(out) < N and d2 < Q:
                out.append(d2)
            p += 3
        if len(out) >= N:
            return out
        want *= 2


def _sample_cbd(seed, nonce, eta):
    """SamplePolyCBD：SHAKE256(seed||nonce)，每组 2η 个比特，前 η 个之和减后 η 个之和。"""
    buf = hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)
    v = int.from_bytes(buf, "little")
    mask = (1 << eta) - 1
    m2 = (1 << (2 * eta)) - 1
    out = [0] * N
    for i in range(N):
        x = v & m2
        a = (x & mask).bit_count()
        b = ((x >> eta) & mask).bit_count()
        v >>= 2 * eta
        out[i] = (a - b) % Q
    return out


# ------------------------------------------------------------ 编码与压缩
def _encode(f, d):
    v = 0
    for i, c in enumerate(f):
        v |= (c & ((1 << d) - 1)) << (i * d)
    return v.to_bytes(32 * d, "little")


def _decode(b, d):
    v = int.from_bytes(b, "little")
    m = (1 << d) - 1
    return [(v >> (i * d)) & m for i in range(N)]


def _compress(f, d):
    t = 1 << d
    return [((t * (x % Q) + 1664) // Q) % t for x in f]


def _decompress(f, d):
    t = 1 << (d - 1)
    return [(Q * x + t) >> d for x in f]


# ------------------------------------------------------------- K-PKE
def _matrix(rho, transpose=False):
    """Â[i][j] = SampleNTT(rho||j||i)；transpose 时把下标对调。"""
    if transpose:
        return [[_sample_ntt(rho, i, j) for j in range(K)] for i in range(K)]
    return [[_sample_ntt(rho, j, i) for j in range(K)] for i in range(K)]


def _k_pke_keygen(d):
    rho, sigma = (lambda h: (h[:32], h[32:]))(
        hashlib.sha3_512(d + bytes([K])).digest())
    a = _matrix(rho)
    n = 0
    s = [_sample_cbd(sigma, n + i, ETA1) for i in range(K)]
    n += K
    e = [_sample_cbd(sigma, n + i, ETA1) for i in range(K)]
    sh = [_ntt(x) for x in s]
    eh = [_ntt(x) for x in e]
    th = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, _basemul(a[i][j], sh[j]))
        th.append(_add(acc, eh[i]))
    return b"".join(_encode(x, 12) for x in th) + rho, \
        b"".join(_encode(x, 12) for x in sh)


def _k_pke_encrypt(ek_pke, m, r):
    if len(ek_pke) != 384 * K + 32:
        raise ValueError("封装公钥长度不对")
    tb, rho = ek_pke[:-32], ek_pke[-32:]
    th = [_decode(tb[384 * i:384 * (i + 1)], 12) for i in range(K)]
    if b"".join(_encode(x, 12) for x in th) != tb:
        raise ValueError("封装公钥不是规范编码")
    # 光上位打包往返不够：_decode/_encode 是纯位操作，什么都原样还回来。
    # 全 0xFF 的假公钥解出 4095，往返照样相等，但 4095 >= q 根本不是合法系数。
    for x in th:
        for c in x:
            if c >= Q:
                raise ValueError("封装公钥里有超范围系数 %d（应 < %d）" % (c, Q))
    at = _matrix(rho, transpose=True)
    n = 0
    y = [_sample_cbd(r, n + i, ETA1) for i in range(K)]
    n += K
    e1 = [_sample_cbd(r, n + i, ETA2) for i in range(K)]
    n += K
    e2 = _sample_cbd(r, n, ETA2)
    yh = [_ntt(x) for x in y]
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, _basemul(at[i][j], yh[j]))
        u.append(_add(_intt(acc), e1[i]))
    acc = [0] * N
    for i in range(K):
        acc = _add(acc, _basemul(th[i], yh[i]))
    mu = _decompress(_decode(m, 1), 1)
    v = _add(_add(_intt(acc), e2), mu)
    c1 = b"".join(_encode(_compress(x, DU), DU) for x in u)
    c2 = _encode(_compress(v, DV), DV)
    return c1 + c2


def _k_pke_decrypt(dk_pke, c):
    n = 32 * DU * K
    c1, c2 = c[:n], c[n:]
    u = [_decompress(_decode(c1[32 * DU * i:32 * DU * (i + 1)], DU), DU)
         for i in range(K)]
    v = _decompress(_decode(c2, DV), DV)
    sh = [_decode(dk_pke[384 * i:384 * (i + 1)], 12) for i in range(K)]
    uh = [_ntt(x) for x in u]
    acc = [0] * N
    for i in range(K):
        acc = _add(acc, _basemul(sh[i], uh[i]))
    w = _sub(v, _intt(acc))
    return _encode(_compress(w, 1), 1)


# ------------------------------------------------------------------ KEM
def keygen():
    """返回 (ek 1184 字节, dk 2400 字节)。"""
    d, z = os.urandom(32), os.urandom(32)
    ek_pke, dk_pke = _k_pke_keygen(d)
    ek = ek_pke
    dk = dk_pke + ek + hashlib.sha3_256(ek).digest() + z
    return ek, dk


def _encaps_internal(ek, m):
    K2, r = (lambda h: (h[:32], h[32:]))(
        hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest())
    return K2, _k_pke_encrypt(ek, m, r)


def encaps(ek):
    """返回 (共享密钥 32 字节, 密文 1088 字节)。"""
    return _encaps_internal(ek, os.urandom(32))


def decaps(dk, c):
    """解封装。密文不合法时返回的是伪随机值（隐式拒绝），不抛错——这是 FIPS 203 的要求。"""
    if len(c) != CT_SIZE:
        raise ValueError("密文长度不对：%d，应为 %d" % (len(c), CT_SIZE))
    if len(dk) != DK_SIZE:
        raise ValueError("私钥长度不对：%d，应为 %d" % (len(dk), DK_SIZE))
    dk_pke = dk[:384 * K]
    ek_pke = dk[384 * K:768 * K + 32]
    h = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:]
    if hashlib.sha3_256(ek_pke).digest() != h:
        raise ValueError("私钥里的公钥指纹不符")
    mp = _k_pke_decrypt(dk_pke, c)
    kp, rp = (lambda x: (x[:32], x[32:]))(
        hashlib.sha3_512(mp + h).digest())
    kbar = hashlib.shake_256(z + c).digest(32)
    cp = _k_pke_encrypt(ek_pke, mp, rp)
    # 常量时间选择：密文一致给真密钥，不一致给垃圾（隐式拒绝，不报错）
    pick = 0 if hmac.compare_digest(cp, c) else 0xFF
    return bytes(a ^ (pick & (a ^ b)) for a, b in zip(kp, kbar))


def selftest(rounds=20):
    """自洽 + 参数自检。跨实现互操作见 tools/check_mlkem.py。"""
    import time
    t0 = time.time()
    for _ in range(rounds):
        ek, dk = keygen()
        assert len(ek) == EK_SIZE and len(dk) == DK_SIZE
        k1, c = encaps(ek)
        assert len(c) == CT_SIZE and len(k1) == SS_SIZE
        k2 = decaps(dk, c)
        assert k1 == k2, "解封装密钥不一致"
    dt = (time.time() - t0) / rounds
    # 坏密文必须给出不同的密钥（隐式拒绝），且不抛错
    ek, dk = keygen()
    k1, c = encaps(ek)
    bad = bytearray(c)
    bad[100] ^= 0x01
    k3 = decaps(dk, bytes(bad))
    assert k3 != k1, "篡改密文后密钥没变"
    # 换一把私钥解同一个密文，必须不同
    _, dk2 = keygen()
    assert decaps(dk2, c) != k1, "换了私钥还能解出同一密钥"
    print("selfcheck  ML-KEM-768  %d 轮  %.2f ms/轮  长度 %d/%d/%d  "
          "坏密文拒 %s  换私钥拒 %s"
          % (rounds, dt * 1000, EK_SIZE, DK_SIZE, CT_SIZE, "OK", "OK"))


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "selftest":
        selftest()
    else:
        print(__doc__)
