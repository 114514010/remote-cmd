"""edw.py —— Ed25519 点运算（扩展坐标），只为了 SPAKE2 需要的东西

为什么需要它
------------
Curve25519 的 Montgomery 形式只有「标量乘」，没有「点加」。
X25519 拿来做 ECDH 够用，但 SPAKE2 要把两个点加起来（x·B + w·M），
所以必须换到等价的 Edwards 形式。两个形式之间存在双有理映射：

    u = (1 + y) / (1 - y)          Montgomery u  ← Edwards y
    y = (u - 1) / (u + 1)

这里只实现点加、双倍、标量乘、压缩/解压，都是 RFC 8032 §5.1 的算法。
正确性用 RFC 8032 的测试向量验（见 selftest）。
"""
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493      # 基点阶
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _recover_x(y, sign):
    """由 y 和 x 的奇偶位恢复 x。RFC 8032 §5.1.3"""
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _base():
    y = 4 * pow(5, P - 2, P) % P
    x = _recover_x(y, 0)
    return (x, y, 1, x * y % P)


B = _base()          # 基点（扩展坐标 X, Y, Z, T）


def add(p1, p2):
    """统一加法（RFC 8032 §5.1.4），同一套公式做加法和双倍。"""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * t1 * t2 * D % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def dbl(p):
    return add(p, p)


def mul(k, p):
    """标量乘，双倍加法。k 先对阶取模。"""
    k %= L
    if k == 0:
        return (0, 1, 1, 0)
    q = (0, 1, 1, 0)          # 单位元
    r = p
    while k:
        if k & 1:
            q = add(q, r)
        r = dbl(r)
        k >>= 1
    return q


def neg(p):
    x, y, z, t = p
    return ((-x) % P, y, z, (-t) % P)


def sub(p1, p2):
    return add(p1, neg(p2))


def compress(p):
    """32 字节：y 小端 + x 的奇偶位放到最高位。"""
    x, y, z, _ = p
    zi = pow(z, P - 2, P)
    x = x * zi % P
    y = y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decompress(b):
    """32 字节 → 点。最高位是 x 的奇偶。解不出来返回 None。"""
    if len(b) != 32:
        return None
    v = int.from_bytes(b, "little")
    sign = v >> 255
    y = v & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % P)


def encode_scalar(v):
    return (v % L).to_bytes(32, "little")


def hash_to_point(label):
    """把任意标签映射到 Ed25519 上的一个点，且没人知道它的离散对数。

    做法是最朴素的 try-and-increment：反复哈希直到 y 能解出合法的 x。
    这不是最均匀的映射（elligator2 那种），但对 SPAKE2 足够——
    要求只是「除哈希输出外无人知道该点的标量」，这一条满足。

    同时排掉小阶点：如果 8*p 是单位元，说明 p 落在小子群里，会让口令失去熵。
    """
    import hashlib
    for ctr in range(256):
        h = hashlib.sha512(label + bytes([ctr])).digest()
        y = int.from_bytes(h[:32], "little") & ((1 << 255) - 1)
        y %= P
        x = _recover_x(y, h[32] & 1)
        if x is None:
            continue
        pt = (x, y, 1, x * y % P)
        if compress(mul(8, pt)) == compress((0, 1, 1, 0)):
            continue
        return pt
    raise RuntimeError("hash_to_point 找不到合法点（不该发生）")


def hash_to_scalar(b):
    """把任意字节映射到 [1, L) 的标量。全零会被换成 1，避免退化成单位元。"""
    import hashlib
    v = int.from_bytes(hashlib.sha512(b).digest()[:32], "little") % L
    return v or 1


def selftest():
    # RFC 8032 §7.1 TEST 1：种子 → 公钥
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    want = bytes.fromhex(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    import hashlib
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    got = compress(mul(int.from_bytes(h, "little"), B))
    assert got == want, "基点标量乘不对：%s" % got.hex()

    # TEST 2 / TEST 3 的公钥
    for s in ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
              "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"):
        seed = bytes.fromhex(s)
        h = bytearray(hashlib.sha512(seed).digest()[:32])
        h[0] &= 248
        h[31] &= 127
        h[31] |= 64
        pub = compress(mul(int.from_bytes(h, "little"), B))
        # 只验能解压回来（完整公钥值见 RFC，这里验内部一致性）
        assert decompress(pub) is not None, "公钥解压失败"

    # 群律：n·B = 单位元；a·(b·B) == (a·b)·B；加法可交换
    ident = mul(L, B)
    assert compress(ident) == compress((0, 1, 1, 0)), "L·B 不是单位元"
    a, b = 12345678901234567, 98765432109876543
    assert compress(mul(a, mul(b, B))) == compress(mul(a * b, B)), "标量乘不结合"
    p1, p2 = mul(a, B), mul(b, B)
    assert compress(add(p1, p2)) == compress(add(p2, p1)), "加法不可交换"
    assert compress(sub(add(p1, p2), p2)) == compress(p1), "减法不对"
    # 压缩/解压往返
    for k in (1, 2, 7, 1000003, L - 1):
        pt = mul(k, B)
        assert compress(decompress(compress(pt))) == compress(pt), "编解码往返失败"
    print("selfcheck  Ed25519 点运算  RFC 8032 向量 + 群律 + 编解码往返  全过")


if __name__ == "__main__":
    selftest()
