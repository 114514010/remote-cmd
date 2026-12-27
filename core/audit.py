"""audit.py —— 审计日志（S2）

谁、何时、从哪、做了什么、持续多久。JSONL 一行一条，追加入库，可直接导出。
文件 0600；不记录口令、不记录配对码原文（只记是否通过）。

每条带一个 HMAC，串成链：mac_n = HMAC(key, mac_{n-1} || 本条 JSON)。

为什么要有这个：审计日志的价值全在「事后能当证据」。一份纯 JSONL 谁都能
改一行、删一行、把 exec 的记录抹掉，事后看不出来。加了链之后，改任何一条
的任何一个字段，那条的 mac 就对不上；删一条，下一条的 prev 就断了。
密钥和日志分开存在 audit.key（0600），只拿到日志文件推不出 mac。

局限说清楚：有 root 的对手能连密钥一起改，链也挡不住。这一层防的是
「拿到日志文件但拿不到密钥」的场景——日志被拷走、被同步到云盘、被交给
第三方分析时，改动会露出来。真要抗 root 得往外发（syslog 远端 / 只追加
存储），那是部署层面的事，不在这一层。
"""
import hashlib
import threading
import hmac as _hmac
import json
import os
import time

import pairing

PATH = os.path.join(pairing.cfg_dir(), "audit.log")
KEY_PATH = os.path.join(pairing.cfg_dir(), "audit.key")
HEAD_PATH = os.path.join(pairing.cfg_dir(), "audit.head")

_KEY = {"k": None, "mtime": None}


def _key():
    """审计密钥。首次启动生成 32 字节随机数，0600 落盘。"""
    try:
        st = os.stat(KEY_PATH)
        if _KEY["k"] is not None and _KEY["mtime"] == st.st_mtime:
            return _KEY["k"]
        with open(KEY_PATH, "rb") as f:
            k = f.read()
        if len(k) == 32:
            _KEY["k"], _KEY["mtime"] = k, st.st_mtime
            return k
    except OSError:
        pass
    k = os.urandom(32)
    try:
        os.makedirs(os.path.dirname(KEY_PATH), exist_ok=True)
        fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(k)
    except OSError:
        return None
    _KEY["k"], _KEY["mtime"] = k, os.stat(KEY_PATH).st_mtime
    return k


def _body(rec):
    """算 mac 时的规范化字节。字段顺序、分隔符、编码全部钉死，
    否则同一份内容换个 dumps 参数就得到不同的 mac。"""
    return json.dumps(rec, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _last_mac():
    """取上一条的 mac 作为本条的前驱。读不到就当链的起点。"""
    try:
        with open(PATH, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 4096))
            tail = f.read().decode("utf-8", "replace")
        for ln in reversed(tail.splitlines()):
            ln = ln.strip()
            if not ln:
                continue
            try:
                return json.loads(ln).get("mac") or ""
            except ValueError:
                return ""
    except OSError:
        pass
    return ""


# 一条日志的写入要串行：读上一条 mac、追加、写锚点三步之间有竞态，
# 并发时两条可能拿到同一个 prev，链就分叉了。以前没锁，只是没人灌得进来。
_lock = threading.RLock()

# 同一份日志可能被不止一个进程写：serve 主进程、运维脚本、排障时随手
# `python3 -c "import audit; audit.record(...)"`。threading.RLock 只管本进
# 程，跨进程等于没有。以前就出过这事：父进程写 5 条、子进程写 1 条、父再
# 写 1 条，父用的还是自己缓存的 5，于是锚点写 6、文件实际 7 行，verify()
# 报「条数比锚点多（7 > 6）：锚点文件被改过或被回滚」——正常运维动作被记
# 成篡改，取证时这条假警报会把真篡改的可信度一起冲掉。
try:
    import fcntl as _fcntl
except ImportError:                 # Windows 没有 fcntl，退化成进程内串行
    _fcntl = None

# 条数缓存。原来 _write_head 每次都把整个日志数一遍行 —— 那是 O(n)，
# 每写一条数一遍就是 O(n²)。实测 5 万行时单条 4.48 ms，是空日志的 34 倍；
# 真实会话 20 MB 日志下 exec 从 192 次/秒掉到 38 次/秒。改成内存计数，
# 只在首次（或 PATH 变了）时扫一遍。
_n_state = [None, -1]          # [path, 已知条数]
# 再记一个「上次见到的字节数」：字节数变了说明别的进程往里追加过，缓存
# 作废。不这样做的话单条写入仍是 O(1)，但跨进程一写就把锚点写小。
_size_state = [None, -1]       # [path, 上次见到的字节数]


def _rescan():
    n = 0
    sz = 0
    try:
        with open(PATH, "rb") as f:
            for ln in f:
                if ln.strip():
                    n += 1
            sz = f.tell()
    except OSError:
        pass
    _n_state[0] = PATH
    _n_state[1] = n
    _size_state[0] = PATH
    _size_state[1] = sz
    return n


def _count_locked():
    if _n_state[0] != PATH:
        return _rescan()
    try:
        sz = os.path.getsize(PATH)
    except OSError:
        sz = 0
    if sz != _size_state[1]:
        return _rescan()
    return _n_state[1]


def record(event, peer="", remote="", **extra):
    rec = {"ts": int(time.time()), "event": event,
           "peer": (peer or "")[:16], "remote": remote or ""}
    rec.update({k: v for k, v in extra.items() if v is not None})
    with _lock:
        k = _key()
        try:
            fd = os.open(PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        except OSError:
            return rec
        try:
            # 跨进程排他。锁在日志文件本身上，不开旁路的 .lock 文件——
            # 少一个要清理的东西，也不会出现锁文件和日志不同步。
            if _fcntl is not None:
                try:
                    _fcntl.flock(fd, _fcntl.LOCK_EX)
                except OSError:
                    pass
            # 必须在写之前数，写之后再数会把自己算进去。有了 flock，这
            # 一步读到的条数就是全世界的真实条数。
            n_before = _count_locked()
            if k:
                prev = _last_mac()
                rec["mac"] = _hmac.new(k, (prev + "|").encode("ascii") + _body(rec),
                                       hashlib.sha256).hexdigest()
            line = json.dumps(rec, ensure_ascii=False, sort_keys=True)
            os.write(fd, (line + "\n").encode("utf-8"))
            n = n_before + 1
            _n_state[1] = n
            _size_state[1] = os.path.getsize(PATH)
            if k and "mac" in rec:
                _write_head(rec["mac"], n)
        except OSError:
            pass
        finally:
            if _fcntl is not None:
                try:
                    _fcntl.flock(fd, _fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass
    return rec


def _write_head(mac, n):
    """把链的末尾锚点写出去。

    光有链内 HMAC 挡不住「把最后 N 条抹掉」——最后一条没有外部锚点，
    删掉之后剩下的部分自己验自己，永远通过。而取证时最想抹的恰恰是最后
    那几条（刚做完的操作）。这个文件记「一共有多少条、最后一条的 mac」，
    verify() 先比这两个数。
    """
    try:
        fd = os.open(HEAD_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"n": n, "mac": mac}, f)
    except OSError:
        pass


def _read_head():
    try:
        with open(HEAD_PATH, encoding="utf-8") as f:
            d = json.load(f)
        return int(d["n"]), str(d["mac"])
    except Exception:
        return None, None


def verify():
    """从头验整条链。返回 (条数, 第一个断点或 None)。

    旧版本写的记录没有 mac，遇到就算「链从这里才开始」，不算篡改——
    升级前的日志本来就没有保护，事后也没法补。"""
    k = _key()
    if not k:
        return 0, "拿不到审计密钥，无法校验"
    if not os.path.exists(PATH):
        return 0, None
    prev = ""
    n = 0
    started = False
    with open(PATH, encoding="utf-8") as f:
        for i, ln in enumerate(f, 1):
            ln = ln.strip()
            if not ln:
                continue
            try:
                rec = json.loads(ln)
            except ValueError:
                return n, "第 %d 行不是合法 JSON" % i
            got = rec.pop("mac", None)
            if got is None:
                if not started:
                    continue            # 升级前的旧记录，跳过
                return n, "第 %d 行缺 mac（链在此被截断或被删行后拼接）" % i
            want = _hmac.new(k, (prev + "|").encode("ascii") + _body(rec),
                             hashlib.sha256).hexdigest()
            if not _hmac.compare_digest(got, want):
                return n, "第 %d 行 mac 不符（内容被改过）" % i
            prev = got
            started = True
            n += 1
    hn, hmac_ = _read_head()
    if hn is None:
        return n, None             # 旧版本还没有锚点文件，只能验到这儿
    if n < hn:
        return n, ("尾部被截断：链里只剩 %d 条，锚点记的是 %d 条"
                   "（末尾 %d 条被删掉了）" % (n, hn, hn - n))
    if n > hn:
        return n, "条数比锚点多（%d > %d）：锚点文件被改过或被回滚" % (n, hn)
    if prev != hmac_:
        return n, "末条 mac 与锚点不符：最后一条被替换过"
    return n, None


def read(limit=0):
    if not os.path.exists(PATH):
        return []
    out = []
    with open(PATH, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                out.append(json.loads(ln))
            except ValueError:
                continue
    return out[-limit:] if limit else out


def export_csv(path):
    rows = read()
    keys = ["ts", "event", "peer", "remote", "detail", "duration", "result"]
    with open(path, "w", encoding="utf-8") as f:
        f.write(",".join(keys) + "\n")
        for r in rows:
            f.write(",".join(_cell(r.get(k, "")) for k in keys) + "\n")
    return len(rows)


_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _cell(v):
    """CSV 单元格。detail 里有远端可控内容，以 = + - @ 开头会被 Excel 当公式执行，
    前面加个单引号把它钉成纯文本。

    换行也必须进引号：exec 记录的是整条命令，命令里带 \n 时，不加引号就会
    把一行拆成两行，导出来的 CSV 直接错位。
    """
    if v is None:
        return ""
    s = str(v)
    if s[:1] in _FORMULA_LEAD:
        s = "'" + s
    need = ("," in s or '"' in s or "\n" in s or "\r" in s)
    return '"' + s.replace('"', '""') + '"' if need else s
