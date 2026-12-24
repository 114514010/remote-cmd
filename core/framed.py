"""framed.py —— 帧线格式（wire format）与 PNG 编解码

这一层跟平台无关：Linux 用 X11 抓屏、Windows 用 GDI、Android 用 screencap，
抓到的都是 RGB 整屏，之后一律走这里的 encode_frame / decode_frame。
谁改抓屏都碰不到协议，谁改协议也碰不到抓屏。

帧包：
    HDR  >BHHH I    ver=1, w, h, tile, nblocks
    BLK  >HHHH I    x, y, w, h, comp_len
    每块后面跟 comp_len 字节的 zlib 数据
"""
import struct
import zlib


HDR = struct.Struct(">BHHH I")  # ver, w, h, tile, nblocks
BLK = struct.Struct(">HHHH I")  # x, y, w, h, comp_len

# 解析不可信输入的天花板。以前这里什么都不查：一个 44 字节的头声明
# 8000×8000 就直接 bytearray(192 MB)，zlib 还能再放大上千倍，越界的块头
# 抛 struct.error 把整条连接带崩。
MAX_W = 8192
MAX_H = 8192
MAX_PIXELS = 16 * 1024 * 1024          # 16 MP，比 4K 还宽裕


def encode_frame(w, h, tile, rgb, prev, quality="light"):
    level = 6 if quality == "light" else 1
    blocks = []
    full = prev is None or len(prev) != len(rgb)
    if not full and rgb == prev:
        return HDR.pack(1, w, h, tile, 0)      # 整屏没变，一字节都不用压
    row_bytes = w * 3
    for ty in range(0, h, tile):
        bh = min(tile, h - ty)
        if not full:
            # 先按"tile 高 × 整宽"这一条横带整块比，没变就跳过整行 tile
            y0 = ty * row_bytes
            span = bh * row_bytes
            if rgb[y0:y0 + span] == prev[y0:y0 + span]:
                continue
        for tx in range(0, w, tile):
            bw = min(tile, w - tx)
            if full:
                changed = True
            else:
                changed = False
                for row in range(bh):
                    off = ((ty + row) * w + tx) * 3
                    if rgb[off:off + bw * 3] != prev[off:off + bw * 3]:
                        changed = True
                        break
            if not changed:
                continue
            chunk = bytearray()
            for row in range(bh):
                off = ((ty + row) * w + tx) * 3
                chunk += rgb[off:off + bw * 3]
            blocks.append((tx, ty, bw, bh, zlib.compress(bytes(chunk), level)))
    out = bytearray(HDR.pack(1, w, h, tile, len(blocks)))
    for tx, ty, bw, bh, z in blocks:
        out += BLK.pack(tx, ty, bw, bh, len(z))
        out += z
    return bytes(out)


def decode_frame(pkt, prev=None):
    if len(pkt) < HDR.size:
        raise ValueError("帧包太短")
    ver, w, h, tile, n = HDR.unpack_from(pkt, 0)
    if ver != 1:
        raise ValueError("未知帧版本 %d" % ver)
    if not (1 <= w <= MAX_W and 1 <= h <= MAX_H) or w * h > MAX_PIXELS:
        raise ValueError("帧尺寸不合理：%d×%d" % (w, h))
    if not (1 <= tile <= MAX_W):
        raise ValueError("tile 不合理：%d" % tile)
    ncol = (w + tile - 1) // tile
    nrow = (h + tile - 1) // tile
    if not (0 <= n <= ncol * nrow):
        raise ValueError("块数不合理：%d（上限 %d）" % (n, ncol * nrow))

    rgb = bytearray(prev) if prev is not None and len(prev) == w * h * 3 else bytearray(w * h * 3)
    off = HDR.size
    for _ in range(n):
        if off + BLK.size > len(pkt):
            raise ValueError("块头越过包尾")
        tx, ty, bw, bh, cl = BLK.unpack_from(pkt, off)
        off += BLK.size
        if bw < 1 or bh < 1 or tx + bw > w or ty + bh > h:
            raise ValueError("块范围越界：%d,%d %d×%d" % (tx, ty, bw, bh))
        if cl < 1 or off + cl > len(pkt):
            raise ValueError("块数据越过包尾")
        z = pkt[off:off + cl]
        off += cl
        want = bw * bh * 3
        d = zlib.decompressobj()
        try:
            chunk = d.decompress(z, want + 1)
        except zlib.error as e:
            raise ValueError("块解压失败：%s" % e)
        if len(chunk) != want or d.unconsumed_tail:
            raise ValueError("块解压后长度不符：%d ≠ %d（压缩炸弹）"
                             % (len(chunk), want))
        for row in range(bh):
            src = row * bw * 3
            dst = ((ty + row) * w + tx) * 3
            rgb[dst:dst + bw * 3] = chunk[src:src + bw * 3]
    return w, h, bytes(rgb)


def png_bytes(w, h, rgb, level=1):
    """RGB → PNG 字节（Tk 8.6 内置 PNG 解码，PhotoImage 能直接吃）"""
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        off = y * w * 3
        raw += rgb[off:off + w * 3]

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    out = b"\x89PNG\r\n\x1a\n"
    out += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    out += chunk(b"IDAT", zlib.compress(bytes(raw), level))
    out += chunk(b"IEND", b"")
    return out


def write_png(path, w, h, rgb):
    """把 RGB 写成 PNG（手写，不依赖 PIL）"""
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        off = y * w * 3
        raw += rgb[off:off + w * 3]

    def chunk(tag, data):
        c = struct.pack(">I", len(data)) + tag + data
        return c + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(raw), 6))
    png += chunk(b"IEND", b"")
    with open(path, "wb") as f:
        f.write(png)
    return len(png)


def encode_empty(w, h):
    return bytes(HDR.pack(1, w, h, 64, 0))


def encode_rect(w, h, x, y, bw, bh, chunk, quality="light"):
    """把一块区域编成一个只含单块的帧包（x,y 是整屏坐标）"""
    level = 6 if quality == "light" else 1
    z = zlib.compress(chunk, level)
    out = bytearray(HDR.pack(1, w, h, 64, 1))
    out += BLK.pack(x, y, bw, bh, len(z))
    out += z
    return bytes(out)
