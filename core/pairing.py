"""pairing.py —— 配对授权（M1）

token 只是「传输层准入」。控制权必须由被控端本机确认才产生。
配对绑的是设备长期公钥，不是口令：口令泄露也进不来，除非本机亲手放行。

证明方式（零依赖，X25519 对称性）：
    shared = X25519(我的长期私钥, 对方长期公钥)          # 双方算出同一个值
    k      = HKDF(shared, salt=nonce, info="rc4-pair")
    proof  = HMAC(k, 我的长期公钥)
nonce 每次会话随机 → proof 绑定本次会话，不能重放。

落盘（全部 0600）：
    ~/.config/remote-cmd/device.id     32 hex，被控端唯一身份
    ~/.config/remote-cmd/device.key    32 B 长期私钥，不出本机
    ~/.config/remote-cmd/peers.json    已授权的对端公钥列表
"""
import hashlib
import hmac
import json
import os
import secrets
import time

import seal

NAME = "remote-cmd"
INFO = b"rc4-pair"
CODE_MOD = 1000000


# ----------------------------------------------------------------- 存储
def cfg_dir():
    d = os.path.join(os.path.expanduser("~"), ".config", NAME)
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _p(*parts):
    return os.path.join(cfg_dir(), *parts)


def _write0600(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def device_id():
    p = _p("device.id")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            v = f.read().strip()
        if v:
            return v
    v = secrets.token_hex(16)
    _write0600(p, v)
    return v


_IDENT = None


def identity():
    """返回 (长期私钥 32B, 长期公钥 32B)。首次调用生成并落盘。"""
    global _IDENT
    if _IDENT is not None:
        return _IDENT
    p = _p("device.key")
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            sk = bytes.fromhex(f.read().strip())
        if len(sk) != 32:
            raise ValueError("device.key 长度不对：%d" % len(sk))
    else:
        sk = os.urandom(32)
        _write0600(p, sk.hex())
    _IDENT = (sk, seal.x25519_base(sk))
    return _IDENT


def pub_of(sk):
    return seal.x25519_base(sk)


# ----------------------------------------------------------------- 证明
def _k(shared, nonce):
    return seal.hkdf(shared, nonce, INFO, 32)


def proof(my_sk, peer_pub, nonce):
    """算出「我持有这把长期私钥」的证明。"""
    shared = seal.x25519(my_sk, peer_pub)
    return hmac.new(_k(shared, nonce), pub_of(my_sk), hashlib.sha256).digest()


def verify(peer_pub, my_sk, nonce, got):
    """校验对方的 proof。

    shared 两边相同（X25519 对称），但 HMAC 的 message 必须是「发送方的公钥」——
    本端看到的就是 peer_pub，所以这里用 peer_pub，不能复用 proof() 的写法。
    """
    shared = seal.x25519(my_sk, peer_pub)
    want = hmac.new(_k(shared, nonce), peer_pub, hashlib.sha256).digest()
    return hmac.compare_digest(want, got)


def code_for(peer_pub, my_sk=None, nonce=b""):
    """6 位配对码：被控端显示，控制端输入。

    nonce 必须每次配对请求新生成。以前这里只吃 (私钥, 对端公钥)，两者都是常量，
    所以同一对设备永远得到同一个码——旧码永久有效，被撤销的设备拿旧码就能
    重新配对，撤销等于没做。现在把一次性 nonce 混进去，码跟着换。
    """
    sk = my_sk or identity()[0]
    if isinstance(peer_pub, str):
        peer_pub = bytes.fromhex(peer_pub)
    d = hmac.new(sk, b"code/v2" + bytes(nonce) + peer_pub,
                 hashlib.sha256).digest()
    return "%06d" % (int.from_bytes(d[:8], "big") % CODE_MOD)


# ------------------------------------------------- 配对失败节流
# 6 位码只有 10^6 种，本地一次猜 8 毫秒，不限速一个多小时就能刷完。
# 计数放在进程外：断连重连、重启服务都清不掉。
#
# 锁必须按设备分。做成全局锁等于把「防爆破」变成「给你上锁」：
# 攻击者每 300 秒送 5 次错码，任何新设备就永远配不上对了。
# 全局计数只留作告警（_GLOBAL_WARN），不参与拦截。
_FAIL_MAX = 5          # 同一台设备连续错 5 次
_LOCK_SEC = 300        # 锁 300 秒
_GLOBAL_WARN = 20      # 全局错 20 次：记审计、让控制台显眼，但不拦人
_fail_cache = {"peers": {}, "n": 0, "last": 0.0, "loaded": False}


def _fail_path():
    return _p("pairfail.json")


def _load_fail():
    if _fail_cache["loaded"]:
        return
    _fail_cache["loaded"] = True
    try:
        with open(_fail_path(), encoding="utf-8") as f:
            d = json.load(f)
    except (ValueError, OSError):
        return
    # 旧格式只有一个全局计数，没法归到某台设备头上：
    # 只把它当告警基数留着，不继承成任何设备的锁。
    _fail_cache["n"] = int(d.get("n", 0))
    _fail_cache["last"] = float(d.get("last", 0.0))
    for k, v in (d.get("peers") or {}).items():
        try:
            _fail_cache["peers"][str(k)] = {"n": int(v["n"]),
                                            "last": float(v["last"])}
        except (KeyError, TypeError, ValueError):
            continue


_MAX_BUCKETS = 1000


def _trim_buckets():
    """桶数量封顶。攻击者换公钥、换 IP 刷，pairfail.json 会无限长大。

    光按 last 淘汰不够：持续被刷的时候，真正在锁人的那个桶的 last 反而不动，
    会被新垃圾挤掉。所以先按「是不是还在锁人」分两堆——正在锁人的先全留下，
    剩下名额才按 last 淘汰。两边阈值不同（配对码 5/300s、口令 10/60s），
    靠键名前缀 auth: 区分。
    """
    p = _fail_cache["peers"]
    if len(p) <= _MAX_BUCKETS:
        return False
    now = time.time()
    locked, rest = [], []
    for k, v in p.items():
        if k.startswith("auth:"):
            thr, lim = _AUTH_MAX, _AUTH_LOCK
        else:
            thr, lim = _FAIL_MAX, _LOCK_SEC
        if v["n"] >= thr and now - v["last"] < lim:
            locked.append((k, v))
        else:
            rest.append((k, v))
    room = _MAX_BUCKETS - len(locked)
    if room < 0:                    # 全在锁人还超了：只能按时间留最新的
        locked.sort(key=lambda kv: kv[1]["last"], reverse=True)
        keep = locked[:_MAX_BUCKETS]
    else:
        rest.sort(key=lambda kv: kv[1]["last"], reverse=True)
        keep = locked + rest[:room]
    _fail_cache["peers"] = dict(keep)
    return True


_fail_write_at = [0.0]
_FAIL_WRITE_GAP = 1.0          # 同一秒内最多落盘一次


def _save_fail():
    """把失败计数落盘，但节流到每秒一次。

    原来每次失败尝试都整表重写，桶表满 1000 条时单次 2.07 ms、写 107 KB——
    是空表的 8.6 倍 / 34 倍，和「输入越多越贵」同构。计数在内存里立即
    生效，磁盘最多落后 1 秒，攻击者省不下什么。
    """
    _trim_buckets()
    now = time.time()
    if now - _fail_write_at[0] < _FAIL_WRITE_GAP:
        return
    _fail_write_at[0] = now
    try:
        _write0600(_fail_path(), json.dumps(
            {"n": _fail_cache["n"], "last": _fail_cache["last"],
             "peers": _fail_cache["peers"]}, sort_keys=True))
    except OSError:
        pass


def fail_locked(peer_pub=""):
    """这台设备还在锁定期就返回剩余秒数，0 表示可以试。

    必须带 peer_pub。不带就不拦——宁可少拦一次，也不能让某个人
    用错码把所有人的配对入口锁死。
    """
    _load_fail()
    if not peer_pub:
        return 0.0
    b = _fail_cache["peers"].get(peer_pub)
    if not b or b["n"] < _FAIL_MAX:
        return 0.0
    left = _LOCK_SEC - (time.time() - b["last"])
    if left <= 0:
        _fail_cache["peers"].pop(peer_pub, None)
        _save_fail()
        return 0.0
    return left


def note_fail(peer_pub=""):
    _load_fail()
    _tick_global()
    _fail_cache["n"] += 1
    _fail_cache["last"] = time.time()
    if peer_pub:
        b = _fail_cache["peers"].setdefault(peer_pub, {"n": 0, "last": 0.0})
        b["n"] += 1
        b["last"] = _fail_cache["last"]
    _save_fail()


def note_ok(peer_pub=""):
    _load_fail()
    if peer_pub and _fail_cache["peers"].pop(peer_pub, None):
        _save_fail()


def fail_alert():
    """全局错码够多就返回 True：给控制台/审计一个显眼的信号。只告警不拦人。"""
    _load_fail()
    return _fail_cache["n"] >= _GLOBAL_WARN


# ------------------------------------------------- 口令在线猜节流
# 配对码有锁了，口令这条路原来一点都没有：实测 20 次错口令 0.5 秒跑完，
# 25 毫秒一次、零拦截。口令是第一道门槛，裸着比配对码裸着更致命。
# 桶按来源 IP 分，键名加 auth: 前缀，和配对码的 pub 桶互不干扰。
_AUTH_MAX = 10         # 同一 IP 连续错 10 次
_AUTH_LOCK = 30        # 锁 30 秒。不能长：同一 NAT 后面的人会互相连累，
                       # 30 秒是「够挡爆破」和「别让整栋楼等太久」的折中。
                       # 30 秒 × 每 10 次 = 每小时 1200 次，10^6 空间要 833 小时。


def _auth_key(ip):
    return "auth:" + (ip or "?")


def auth_locked(ip):
    """这个来源还要等多少秒。0 = 可以连。"""
    _load_fail()
    b = _fail_cache["peers"].get(_auth_key(ip))
    if not b or b["n"] < _AUTH_MAX:
        return 0.0
    left = _AUTH_LOCK - (time.time() - b["last"])
    if left <= 0:
        _fail_cache["peers"].pop(_auth_key(ip), None)
        _save_fail()
        return 0.0
    return left


def auth_fail(ip):
    note_fail(_auth_key(ip))


def auth_ok(ip):
    note_ok(_auth_key(ip))


# ------------------------------------------------- 全局软降速（多 IP 分布刷）
# 按 IP 分桶挡不住换 IP 的分布式爆破。全局计数不能用来「拒绝」——那等于
# 让任何人用错口令把所有人锁在门外（v5.1 的教训）。所以这里只降速不拒绝：
# 全局失败超过阈值，每个新连接先睡一会儿，合法用户慢一点，爆破方成本指数涨。
_GLOBAL_SOFT = 200     # 每分钟全局失败 200 次以上开始降速
_global_win = {"start": 0.0, "n": 0}


def _tick_global():
    now = time.time()
    if now - _global_win["start"] > 60:
        _global_win["start"] = now
        _global_win["n"] = 0
    _global_win["n"] += 1


def global_rate():
    """最近一分钟的全局失败次数（低于阈值时一律返回 0）。"""
    now = time.time()
    if now - _global_win["start"] > 60:
        return 0
    return _global_win["n"]


def soft_delay():
    """该让新连接先睡多少秒。0 = 不用睡。只拖慢，不拒绝。"""
    r = global_rate()
    if r < _GLOBAL_SOFT:
        return 0.0
    return min(2.0, 0.5 * ((r // _GLOBAL_SOFT)))


# ----------------------------------------------------------------- 对端库
def _peers_path():
    return _p("peers.json")


def peers():
    p = _peers_path()
    if not os.path.exists(p):
        return {"peers": []}
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d.get("peers"), list):
            raise ValueError("peers 不是数组")
        return d
    except (ValueError, OSError):
        return {"peers": []}


def _save(d):
    _write0600(_peers_path(), json.dumps(d, ensure_ascii=False, indent=1, sort_keys=True))


def find(pub_hex):
    for x in peers()["peers"]:
        if x.get("pub") == pub_hex:
            return x
    return None


def is_paired(pub_hex):
    return find(pub_hex) is not None


def add(pub_hex, label=""):
    d = peers()
    now = int(time.time())
    for x in d["peers"]:
        if x.get("pub") == pub_hex:
            x["label"] = label or x.get("label", "")
            x["last_seen"] = now
            _save(d)
            return x
    rec = {"id": secrets.token_hex(6), "pub": pub_hex, "label": label or "",
           "added": now, "last_seen": now}
    d["peers"].append(rec)
    _save(d)
    return rec


def touch(pub_hex):
    d = peers()
    for x in d["peers"]:
        if x.get("pub") == pub_hex:
            x["last_seen"] = int(time.time())
            _save(d)
            return True
    return False


def remove(key):
    """按 id 或 pub 前缀撤销。返回被删条数。撤销后下次连接立即失效（每次连接重读文件）。"""
    d = peers()
    keep, n = [], 0
    for x in d["peers"]:
        if x.get("id") == key or x.get("pub", "").startswith(key):
            n += 1
        else:
            keep.append(x)
    if n:
        d["peers"] = keep
        _save(d)
    return n


def listing():
    return peers()["peers"]


def check_code(peer_pub, got, nonce=b""):
    return hmac.compare_digest(code_for(peer_pub, None, nonce),
                               (got or "").strip())


# ----------------------------------------------------------------- CLI
def main():
    import argparse
    ap = argparse.ArgumentParser(description="配对管理")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("id")
    sub.add_parser("list")
    r = sub.add_parser("remove")
    r.add_argument("key", help="peer id 或 pub 前缀")
    a = ap.parse_args()

    if a.cmd == "id":
        sk, pub = identity()
        print("device_id : %s" % device_id())
        print("pub       : %s" % pub.hex())
        print("key 文件  : %s" % _p("device.key"))
        return 0
    if a.cmd == "list":
        ls = listing()
        if not ls:
            print("没有任何已配对设备")
            return 0
        for x in ls:
            print("%s  %s  %s  added=%d  last=%d"
                  % (x.get("id"), x.get("pub", "")[:16] + "…",
                     x.get("label") or "-", x.get("added", 0), x.get("last_seen", 0)))
        return 0
    n = remove(a.key)
    print("撤销 %d 条" % n if n else "没找到匹配的对端")
    return 0 if n else 1


if __name__ == "__main__":
    raise SystemExit(main() or 0)
