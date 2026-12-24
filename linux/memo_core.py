"""memo_core.py —— 备忘核心：取词 / 存储 / OCR / 加密分享

    python3 memo_core.py selftest              # 存储 + 加密导出导入 + 篡改检测
    python3 memo_core.py add "要记的东西"
    python3 memo_core.py list
    python3 memo_core.py search 关键词
    python3 memo_core.py export out.rcm --password 你的长密码
    python3 memo_core.py import out.rcm --password 你的长密码
    python3 memo_core.py export out.json              # 不加密
    python3 memo_core.py ocr 200,300,600,120          # 框一块屏幕区域 OCR

存储：JSONL，一行一条，追加写，坏了也只坏一行。
加密分享：PBKDF2-HMAC-SHA256(20 万轮) 派生密钥 + ChaCha20-Poly1305 认证加密，
密文自带 salt/nonce，换机器只要密码对就能解。不加密就是可读 JSON。
"""
import argparse
import base64
import ctypes
import ctypes.util
import hashlib
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
import time

import seal

MAGIC = b"RCMEM1\n"
AAD = b"rcmemo1"
ITERS = 200000

# 导入时 iters 来自文件，是不可信输入。不设上限的话，一个 103 字节的 .rcm
# 把 iters 写成 0xFFFFFFFF，PBKDF2 就要跑 40 亿轮——导入一次 70 多分钟，
# 看着像卡死。下限是防「降级到 1 轮」的假文件，上限比默认值宽 25 倍留余量。
ITERS_MIN = 1000
ITERS_MAX = 5000000


# ---------------------------------------------------------------- 存储
def store_dir():
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "rcmemo")
    if "com.termux" in os.environ.get("PREFIX", ""):
        return os.path.expanduser("~/rcmemo")
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "rcmemo")


class MemoStore:
    def __init__(self, path=None):
        self.dir = store_dir()
        os.makedirs(self.dir, exist_ok=True)
        self.path = path or os.path.join(self.dir, "memo.jsonl")

    def add(self, text, src="manual", tags=None):
        text = (text or "").strip()
        if not text:
            return None
        rec = {"ts": time.time(), "text": text, "src": src, "tags": tags or []}
        line = json.dumps(rec, ensure_ascii=False) + "\n"
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        return rec

    def all(self):
        out = []
        if not os.path.exists(self.path):
            return out
        with open(self.path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except Exception:
                    continue          # 单行坏了不影响其它
        return out

    def search(self, q):
        q = (q or "").lower()
        return [r for r in self.all() if q in r.get("text", "").lower()]

    def count(self):
        return len(self.all())


# ---------------------------------------------------------------- 取词（X11）
def _x11():
    L = ctypes.CDLL(ctypes.util.find_library("X11") or "libX11.so.6")
    L.XOpenDisplay.restype = ctypes.c_void_p
    L.XOpenDisplay.argtypes = [ctypes.c_char_p]
    L.XInternAtom.restype = ctypes.c_ulong
    L.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    L.XDefaultRootWindow.restype = ctypes.c_ulong
    L.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
    L.XCreateSimpleWindow.restype = ctypes.c_ulong
    L.XCreateSimpleWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int,
                                      ctypes.c_int, ctypes.c_uint, ctypes.c_uint,
                                      ctypes.c_uint, ctypes.c_ulong, ctypes.c_ulong]
    L.XGetSelectionOwner.restype = ctypes.c_ulong
    L.XGetSelectionOwner.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    L.XConvertSelection.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
                                    ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    L.XNextEvent.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    L.XPending.argtypes = [ctypes.c_void_p]
    L.XFlush.argtypes = [ctypes.c_void_p]
    L.XGetWindowProperty.restype = ctypes.c_int
    L.XGetWindowProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong,
                                     ctypes.c_long, ctypes.c_long, ctypes.c_int,
                                     ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong),
                                     ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_ulong),
                                     ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_void_p)]
    L.XCloseDisplay.argtypes = [ctypes.c_void_p]
    # XGetWindowProperty 返回的内存必须用 XFree 还，而且 XFree 要声明 argtypes：
    # 直接 ctypes.CDLL("libc.so.6").free(pd) 会把 64 位指针截断，一取词就 SIGSEGV。
    L.XFree.argtypes = [ctypes.c_void_p]
    L.XFree.restype = ctypes.c_int
    return L


class XClip:
    """读 X11 选区文本（PRIMARY = 选中即取，CLIPBOARD = Ctrl+C 那条）。"""

    def __init__(self, display=None):
        self.L = _x11()
        self.dpy = self.L.XOpenDisplay(display.encode() if display else None)
        if not self.dpy:
            raise RuntimeError("打不开 X display（取词需要图形会话）")
        self.root = self.L.XDefaultRootWindow(self.dpy)
        self.win = self.L.XCreateSimpleWindow(self.dpy, self.root, 0, 0, 1, 1, 0, 0, 0)
        self.buf = ctypes.create_string_buffer(24 * ctypes.sizeof(ctypes.c_long))

    def _atom(self, n):
        return self.L.XInternAtom(self.dpy, n.encode(), 0)

    def get(self, which="PRIMARY", timeout=1.0):
        L = self.L
        sel = self._atom(which)
        if not L.XGetSelectionOwner(self.dpy, sel):
            return ""
        prop = self._atom("RCMEMO_TXT")
        utf8 = self._atom("UTF8_STRING")
        L.XConvertSelection(self.dpy, sel, utf8, prop, self.win, 0)
        L.XFlush(self.dpy)
        deadline = time.time() + timeout
        got = False
        while time.time() < deadline:
            if L.XPending(self.dpy):
                L.XNextEvent(self.dpy, ctypes.byref(self.buf))
                if int.from_bytes(self.buf.raw[0:4], "little") == 31:
                    got = True
                    break
            else:
                time.sleep(0.02)
        if not got:
            return ""
        at = ctypes.c_ulong()
        af = ctypes.c_int()
        ni = ctypes.c_ulong()
        ba = ctypes.c_ulong()
        pd = ctypes.c_void_p()
        st = L.XGetWindowProperty(self.dpy, self.win, prop, 0, 0x1FFFFFFF, 0, 0,
                                  ctypes.byref(at), ctypes.byref(af), ctypes.byref(ni),
                                  ctypes.byref(ba), ctypes.byref(pd))
        if st != 0 or not pd:
            return ""
        raw = ctypes.string_at(pd, ni.value * (af.value // 8 or 1))
        L.XFree(pd)
        return raw.decode("utf-8", "replace").strip()

    def close(self):
        self.L.XCloseDisplay(self.dpy)


def grab_words(which="PRIMARY"):
    """三端统一的“取词”入口：Linux 走 X11 选区，Windows/Android 见各自文件。"""
    if sys.platform.startswith("win"):
        import memo_win
        return memo_win.clipboard_text()
    if "com.termux" in os.environ.get("PREFIX", ""):
        import memo_droid
        return memo_droid.clipboard_text()
    c = XClip()
    try:
        return c.get(which)
    finally:
        c.close()


# ---------------------------------------------------------------- OCR
def ocr_png(png_path, lang="chi_sim+eng"):
    exe = "tesseract.exe" if sys.platform.startswith("win") else "tesseract"
    try:
        r = subprocess.run([exe, png_path, "stdout", "-l", lang, "--psm", "6"],
                           capture_output=True, timeout=60)
    except FileNotFoundError:
        raise RuntimeError("没装 tesseract（或不在 PATH）——OCR 不可用")
    if r.returncode != 0:
        raise RuntimeError("tesseract 失败：%s" % r.stderr.decode("utf-8", "replace")[:200])
    return r.stdout.decode("utf-8", "replace").strip()


def ocr_region(x, y, w, h, lang="chi_sim+eng"):
    """抓屏幕一块区域做 OCR。日志/图片/不可选文字都靠这个。"""
    import x11screen
    s = x11screen.X11Screen()
    try:
        rgb = s.grab_rect(int(x), int(y), int(w), int(h))
        fd, path = tempfile.mkstemp(suffix=".png")
        os.close(fd)
        x11screen.write_png(path, int(w), int(h), rgb)
        try:
            return ocr_png(path, lang)
        finally:
            os.unlink(path)
    finally:
        s.close()


def ocr_available():
    exe = "tesseract.exe" if sys.platform.startswith("win") else "tesseract"
    try:
        r = subprocess.run([exe, "--list-langs"], capture_output=True, timeout=10)
        langs = [l for l in r.stdout.decode("utf-8", "replace").splitlines()[1:] if l.strip()]
        return True, langs
    except Exception:
        return False, []


# ---------------------------------------------------------------- 加密分享
def _derive(password, salt, iters=ITERS):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, 32)


def export_encrypted(records, out_path, password, iters=ITERS):
    if not password or len(password) < 6:
        raise ValueError("密码太短（至少 6 位，建议一长串）")
    payload = json.dumps({"v": 1, "created": time.time(), "items": records},
                         ensure_ascii=False).encode("utf-8")
    salt = os.urandom(16)
    key = _derive(password, salt, iters)
    nonce = os.urandom(12)
    ct = seal.aead_seal(key, nonce, AAD, payload)
    blob = MAGIC + salt + struct.pack(">I", iters) + nonce + ct
    with open(out_path, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    return {"path": out_path, "bytes": len(blob), "items": len(records),
            "plain_bytes": len(payload)}


def import_encrypted(path, password):
    with open(path, "rb") as f:
        blob = f.read()
    if not blob.startswith(MAGIC):
        raise ValueError("不是 remote-cmd 备忘加密文件")
    off = len(MAGIC)
    if len(blob) < off + 32 + 16:
        raise ValueError("文件太短，不是完整的 .rcm")
    salt = blob[off:off + 16]
    iters = struct.unpack(">I", blob[off + 16:off + 20])[0]
    nonce = blob[off + 20:off + 32]
    ct = blob[off + 32:]
    if not (ITERS_MIN <= iters <= ITERS_MAX):
        raise ValueError("文件里的迭代次数 %d 超出允许范围 %d–%d："
                         "要么文件坏了，要么是拿来耗你 CPU 的"
                         % (iters, ITERS_MIN, ITERS_MAX))
    key = _derive(password, salt, iters)
    payload = seal.aead_open(key, nonce, AAD, ct)     # 密码错/PBKDF2 不匹配 → ValueError
    return json.loads(payload.decode("utf-8")).get("items", [])


def export_plain(records, out_path):
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump({"v": 1, "created": time.time(), "items": records},
                  f, ensure_ascii=False, indent=2)
    return {"path": out_path, "items": len(records)}


# ---------------------------------------------------------------- 自检
def selftest():
    import shutil
    tmp = tempfile.mkdtemp(prefix="rcmemo-")
    ok = True
    try:
        st = MemoStore(os.path.join(tmp, "memo.jsonl"))
        st.add("第一条：修一下 backup 脚本的时区问题", src="hotkey")
        st.add("第二条：nginx 日志里 502 从 14:03 开始", src="ocr")
        st.add("   ", src="manual")            # 空内容不该落盘
        print("写入 3 条（含 1 条空白）→ 实际 %d 条" % st.count())
        ok = ok and st.count() == 2
        print("搜索 '502' → %d 条" % len(st.search("502")))
        ok = ok and len(st.search("502")) == 1

        recs = st.all()
        p1 = os.path.join(tmp, "a.rcm")
        r = export_encrypted(recs, p1, "my-long-passphrase-2026")
        print("加密导出：%d 条 → %d B（明文 %d B）"
              % (r["items"], r["bytes"], r["plain_bytes"]))
        with open(p1, "rb") as f:
            head = f.read(16)
        print("文件头 %r（看不到明文，可安全外发）" % head)

        back = import_encrypted(p1, "my-long-passphrase-2026")
        same = (back == recs)
        print("正确密码解密：%d 条，与原数据%s" % (len(back), "一致" if same else "不一致"))
        ok = ok and same

        try:
            import_encrypted(p1, "wrong-password")
            print("错误密码 → 竟然解开了，FAIL")
            ok = False
        except ValueError:
            print("错误密码 → 拒绝（认证标签不符）✓")

        # 篡改一个字节
        with open(p1, "rb") as f:
            b = bytearray(f.read())
        b[-1] ^= 0x01
        p2 = os.path.join(tmp, "b.rcm")
        with open(p2, "wb") as f:
            f.write(b)
        try:
            import_encrypted(p2, "my-long-passphrase-2026")
            print("篡改 1 字节 → 竟然通过了，FAIL")
            ok = False
        except ValueError:
            print("篡改 1 字节 → 拒绝 ✓")

        p3 = os.path.join(tmp, "c.json")
        export_plain(recs, p3)
        print("不加密导出：%d B（明文 JSON，能直接打开看）" % os.path.getsize(p3))

        ok_ocr, langs = ocr_available()
        print("OCR：%s" % ("可用，语言 %s" % langs if ok_ocr else "不可用（没装 tesseract）"))
        print("存储目录：%s" % store_dir())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("结论：%s" % ("通过" if ok else "失败"))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    sub.add_parser("list")
    a = sub.add_parser("add")
    a.add_argument("text")
    a.add_argument("--src", default="manual")
    s = sub.add_parser("search")
    s.add_argument("q")
    e = sub.add_parser("export")
    e.add_argument("path")
    e.add_argument("--password", default="")
    i = sub.add_parser("import")
    i.add_argument("path")
    i.add_argument("--password", default="")
    o = sub.add_parser("ocr")
    o.add_argument("region")            # x,y,w,h
    g = sub.add_parser("grab")
    g.add_argument("--which", default="PRIMARY")
    x = sub.add_parser("grab-add")
    x.add_argument("--which", default="PRIMARY")
    args = ap.parse_args()

    if args.cmd == "selftest":
        return selftest()
    st = MemoStore()
    if args.cmd == "add":
        print(st.add(args.text, src=args.src))
    elif args.cmd == "list":
        for r in st.all():
            print("%s  [%s]  %s" % (time.strftime("%m-%d %H:%M", time.localtime(r["ts"])),
                                    r["src"], r["text"].replace("\n", " ⏎ ")))
        print("共 %d 条 → %s" % (st.count(), st.path))
    elif args.cmd == "search":
        for r in st.search(args.q):
            print("%s  %s" % (time.strftime("%m-%d %H:%M", time.localtime(r["ts"])), r["text"]))
    elif args.cmd == "export":
        if args.password:
            print(export_encrypted(st.all(), args.path, args.password))
        else:
            print(export_plain(st.all(), args.path))
    elif args.cmd == "import":
        recs = import_encrypted(args.path, args.password) if args.password \
            else json.load(open(args.path, encoding="utf-8"))["items"]
        n = 0
        for r in recs:
            st.add(r.get("text", ""), src=r.get("src", "import"))
            n += 1
        print("导入 %d 条 → %s" % (n, st.path))
    elif args.cmd == "ocr":
        x, y, w, h = [int(v) for v in args.region.split(",")]
        print(ocr_region(x, y, w, h))
    elif args.cmd == "grab":
        print(grab_words(args.which))
    elif args.cmd == "grab-add":
        t = grab_words(args.which)
        print(st.add(t, src="hotkey") if t else "没有选中文字")
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
