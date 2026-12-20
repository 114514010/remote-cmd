#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""chancfg.py —— 通道配置：首次初始化、重配、配对

四个东西必须两端一致或互相对应：
  * HOST / PORT / TLS / TOPIC_IN / TOPIC_OUT  —— 怎么连上 broker
  * TOKEN                                     —— 预共享口令（同时当认证用的 PSK）
  * STATIC_SK                                 —— 本机静态私钥，各生成各的，不外传
  * PEER_PUB                                  —— 对端（设备端）静态公钥，只控制端要

TOKEN 从头到尾不上线，只用来给每条消息做 HMAC；真正保证「别人看不懂」的是
X25519 协商出来的会话密钥。详见 seal.py。

配置以 0600 原子落盘，默认 ~/.config/remote-cmd/chan.cfg，可用 RC_CFG 覆盖。

    python3 chancfg.py --setup      # 配置 / 改配置（回车＝沿用）
    python3 chancfg.py --show       # 看配置（口令和私钥打码）
    python3 chancfg.py --trust <配对码>   # 重新钉设备公钥（控制端用）
"""
import os
import secrets
import stat
import sys

try:
    import seal
except ImportError:
    raise SystemExit("缺文件：seal.py 必须和 chancfg.py 在同一目录")

DEFAULT_PATH = os.path.expanduser("~/.config/remote-cmd/chan.cfg")
FIELDS = ("HOST", "PORT", "TLS", "TOPIC_IN", "TOPIC_OUT", "TOKEN")
LOCAL = ("STATIC_SK",)                       # 本机私钥，只存本地
PEER = ("PEER_PUB",)                         # 对端公钥，只有控制端需要
DEFAULTS = {"PORT": "1883", "TLS": "0", "CMD_TIMEOUT": "1800", "MAX_OUT": "3300"}
BAD_TOPICS = {"cmd", "out", "test", "test/cmd", "test/out", "dev/cmd", "dev/out",
              "dev/test/cmd", "dev/test/out", "a/cmd", "a/out", "topic", "topics"}
# 双向节点（node.py）多出来的两个话题；单向端用不到，但写了也不能丢
PEER_TOPICS = ("PEER_IN", "PEER_OUT")
WRITE_ORDER = (FIELDS + LOCAL + ("MQTT_USER", "MQTT_PASS") + PEER + PEER_TOPICS
               + ("COMPAT_V2", "PROTO", "CMD_TIMEOUT", "MAX_OUT"))


def path():
    return os.environ.get("RC_CFG") or DEFAULT_PATH


def read(p):
    cfg = {}
    if not os.path.exists(p):
        return cfg
    with open(p, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            cfg[k.strip()] = v.strip()
    return cfg


def complete(cfg):
    return all(cfg.get(k) for k in FIELDS)


def topic_ok(t):
    if len(t) < 8 or t in BAD_TOPICS:
        return False
    return any(len(s) >= 8 for s in t.split("/"))


def _ask(label, default=None, allow_empty=False):
    tip = label + (" [%s]" % default if default else "") + "："
    while True:
        try:
            v = input(tip).strip()
        except EOFError:
            raise SystemExit("\n输入中断，配置未保存")
        if v:
            return v
        if default:
            return default
        if allow_empty:
            return ""
        print("  ↑ 这一项不能留空")


def _gen_token():
    return secrets.token_hex(16)


def _mask(t, keep=4):
    if not t:
        return "(空)"
    return t[:keep] + "*" * (len(t) - keep * 2) + t[-keep:] if len(t) > keep * 2 else "*" * len(t)


def _write_private(p, text):
    d = os.path.dirname(os.path.abspath(p))
    os.makedirs(d, exist_ok=True)
    tmp = p + ".tmp.%d" % os.getpid()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def save(p, cfg):
    lines = ["# remote-cmd 通道配置，含私钥与口令：勿上传、勿截图、勿贴聊天记录\n"]
    # 白名单按固定顺序写，便于人和 diff 看；白名单之外的自定义键也照写不丢
    order = list(WRITE_ORDER) + sorted(k for k in cfg if k not in WRITE_ORDER)
    for k in order:
        if k in cfg and cfg[k] != "":
            lines.append("%s=%s\n" % (k, cfg[k]))
    _write_private(p, "".join(lines))


def ensure_keypair(p, cfg):
    """没有本机私钥就现生成一份并落盘。"""
    if cfg.get("STATIC_SK"):
        try:
            sk = bytes.fromhex(cfg["STATIC_SK"])
            if len(sk) == 32:
                return cfg, sk
        except ValueError:
            pass
        print("  ! STATIC_SK 坏了，重新生成（控制端的钉住的指纹会失配，需重新配对）")
    sk, _pk = seal.gen_keypair()
    cfg["STATIC_SK"] = sk.hex()
    save(p, cfg)
    return cfg, sk


def wizard(p, role):
    cur = read(p)
    reconfig = complete(cur)
    tag = "设备端" if role == "pad" else "控制端"
    print("\n=== 通道配置 · %s%s ===" % (tag, "（修改现有配置）" if reconfig else "（首次运行）"))
    print("方括号里是当前值，直接回车＝沿用。保存到 %s。\n" % p)

    host = _ask("broker 域名（例如你自建的 mqtt 域名）", cur.get("HOST"))
    port = _ask("端口", cur.get("PORT") or DEFAULTS["PORT"])
    tls = _ask("是否 TLS（0 否 / 1 是）", cur.get("TLS") or DEFAULTS["TLS"])

    while True:
        print("  （话题必须含一段至少 8 位的随机串，生成："
              "python3 -c \"import secrets;print(secrets.token_hex(6))\"）")
        t_in = _ask("命令话题（设备端订阅这个）", cur.get("TOPIC_IN"))
        t_out = _ask("回传话题", cur.get("TOPIC_OUT"))
        if t_in == t_out:
            print("  ↑ 两个话题不能相同")
            continue
        if not topic_ok(t_in) or not topic_ok(t_out):
            print("  ↑ 话题太短或过于常见（公共 broker 上会被扫到），请换成含随机串的名字")
            continue
        break

    if cur.get("TOKEN"):
        print("\n预共享口令（至少 16 位；回车＝沿用；输入 = 重新设置。两端必须一致）")
        token = input("口令 [%s]：" % _mask(cur["TOKEN"])).strip() or cur["TOKEN"]
    else:
        print("\n预共享口令（至少 16 位；直接回车 = 现场随机生成一个 32 位）")
        token = input("口令：").strip() or _gen_token()
    while len(token) < 16:
        print("  ↑ 少于 16 位，重新输入（回车=随机生成）")
        token = input("口令：").strip() or _gen_token()

    print("\nbroker 需要用户名密码认证才填，不需要就直接回车跳过。")
    user = _ask("broker 用户名（直接回车＝不需要认证）", cur.get("MQTT_USER"), allow_empty=True)
    passwd = cur.get("MQTT_PASS", "")
    if user:
        passwd = input("broker 密码 [%s]：" % (_mask(passwd) if passwd else "空")).strip() or passwd
    else:
        passwd = ""

    cfg = {"HOST": host, "PORT": port,
           "TLS": "1" if tls.strip() == "1" else "0",
           "TOPIC_IN": t_in, "TOPIC_OUT": t_out, "TOKEN": token,
           "CMD_TIMEOUT": cur.get("CMD_TIMEOUT") or DEFAULTS["CMD_TIMEOUT"],
           "MAX_OUT": cur.get("MAX_OUT") or DEFAULTS["MAX_OUT"]}
    if user:
        cfg["MQTT_USER"] = user
        cfg["MQTT_PASS"] = passwd
    if cur.get("STATIC_SK"):
        cfg["STATIC_SK"] = cur["STATIC_SK"]
    if cur.get("PEER_PUB"):
        cfg["PEER_PUB"] = cur["PEER_PUB"]

    cfg, sk = ensure_keypair(p, cfg)
    own_pub = seal.x25519_base(sk)

    if role == "pad":
        print("\n是否允许旧版 v2 控制端用明文命令打进来？")
        print("  0 = 只认 v3 加密（默认，推荐）——旧控制端会被拒收，命令正文对 broker 不可见")
        print("  1 = 允许，但 v2 那条路是明文（命令正文和 TOKEN 都会被 broker 看到）")
        print("      只在旧控制端还没升级、必须临时通一下的时候开，升完记得改回 0")
        v = _ask("兼容 v2 明文命令（1/0）", cur.get("COMPAT_V2", "0"))
        cfg["COMPAT_V2"] = "1" if v.strip() == "1" else "0"

    if role == "ctl":
        print("\n钉住设备端公钥（防止连到假设备）。设备端 --setup 结束时会打印一串 52 位配对码。")
        got = _ask("粘贴设备端配对码（回车＝先跳过，之后用 --trust 补）",
                   cur.get("PEER_PUB") and seal.pairing_code(bytes.fromhex(cur["PEER_PUB"])),
                   allow_empty=True)
        if got:
            try:
                peer = seal.parse_pairing_code(got)
                cfg["PEER_PUB"] = peer.hex()
                print("  已钉住设备指纹 %s" % seal.fingerprint(peer))
            except ValueError as e:
                print("  ! %s —— 这次先不钉，之后用 --trust 补" % e)

    save(p, cfg)

    print("\n已写入 %s （权限 600）" % p)
    print("broker=%s:%s tls=%s auth=%s" % (cfg["HOST"], cfg["PORT"], cfg["TLS"],
                                          "on" if user else "off"))
    print("in =%s" % cfg["TOPIC_IN"])
    print("out=%s" % cfg["TOPIC_OUT"])
    print("token=%s" % _mask(token))
    print("本机指纹   %s" % seal.fingerprint(own_pub))
    if cfg.get("PEER_PUB"):
        print("对端指纹   %s（已钉住）" % seal.fingerprint(bytes.fromhex(cfg["PEER_PUB"])))
    else:
        print("对端指纹   未钉住（v3 发不出去，用 --trust <配对码> 补；只跑 v2 可以不钉）")

    if role == "pad":
        print("\n把这串配对码抄给控制端，在它 --setup 时粘贴（或在它上面 --trust）：\n")
        print("    " + seal.pairing_code(own_pub) + "\n")
        print("这串是公钥，可以截图发送；它对应的私钥在 chan.cfg 里，不要外传。")
    else:
        print("\n配对码只在传输中起「钉住对方」的作用，本身是公钥，不算机密。")

    if cfg["TLS"] == "0":
        print("\n提醒：TLS=0 时 topic 和 MQTT 元数据仍是明文（正文已加密），公网 broker 建议用 1。")
    print("\n两端 TOKEN / 两个话题必须完全一致，否则发出去没人应答。\n")
    return cfg


def trust(code):
    """控制端重新钉设备公钥。"""
    p = path()
    cfg = read(p)
    peer = seal.parse_pairing_code(code)
    old = cfg.get("PEER_PUB")
    cfg["PEER_PUB"] = peer.hex()
    save(p, cfg)
    if old and old != peer.hex():
        print("已更新钉住的设备公钥")
        print("  旧指纹 %s" % seal.fingerprint(bytes.fromhex(old)))
        print("  新指纹 %s" % seal.fingerprint(peer))
        print("如果不是你主动换了设备，就该怀疑中间人了。")
    else:
        print("已钉住设备指纹 %s" % seal.fingerprint(peer))


def set_proto(p, proto):
    """记住对端版本（v2 / v3），免得每条命令都重新探测。"""
    cfg = read(p)
    cfg["PROTO"] = proto
    save(p, cfg)


def guess_role():
    """单独运行 chancfg.py 时，靠同目录里有没有 server.py / ctl.py 判断是哪一端。"""
    d = os.path.dirname(os.path.abspath(__file__))
    if os.path.exists(os.path.join(d, "server.py")):
        return "pad"
    if os.path.exists(os.path.join(d, "ctl.py")):
        return "ctl"
    return "pad"


def load(role=None, allow_wizard=True):
    role = role or guess_role()
    p = path()
    cfg = read(p)
    if "--setup" in sys.argv or "--reconfig" in sys.argv:
        return wizard(p, role), p

    if complete(cfg):
        for k, v in DEFAULTS.items():
            cfg.setdefault(k, v)
        cfg, _sk = ensure_keypair(p, cfg)
        return cfg, p

    if allow_wizard and sys.stdin.isatty():
        print("没有找到完整配置：%s" % p)
        return wizard(p, role), p

    raise SystemExit(
        "没有找到完整配置：%s\n"
        "先跑一次配置向导（会问 broker、两个话题、口令，然后存到本地）：\n"
        "    python3 %s --setup\n"
        "后台常驻时 stdin 是 /dev/null，所以必须先这样配好再起。"
        % (p, os.path.basename(sys.argv[0])))


def show():
    p = path()
    cfg = read(p)
    if not complete(cfg):
        print("尚未配置（或字段不全）：%s" % p)
        return
    for k, v in DEFAULTS.items():
        cfg.setdefault(k, v)
    for k in WRITE_ORDER:
        if k not in cfg:
            continue
        v = cfg.get(k, "")
        if k in ("TOKEN", "MQTT_PASS", "STATIC_SK"):
            v = _mask(v, 6)
        print("%-12s %s" % (k, v))
    if cfg.get("STATIC_SK"):
        try:
            print("%-12s %s" % ("本机指纹", seal.fingerprint(seal.x25519_base(bytes.fromhex(cfg["STATIC_SK"])))))
        except ValueError:
            print("%-12s (私钥损坏)" % "本机指纹")
    if cfg.get("PEER_PUB"):
        try:
            print("%-12s %s" % ("对端指纹", seal.fingerprint(bytes.fromhex(cfg["PEER_PUB"]))))
        except ValueError:
            pass
    else:
        print("%-12s 未钉住（v3 发不出去，用 --trust <配对码> 补；只跑 v2 可以不钉）" % "对端指纹")
    if "COMPAT_V2" in cfg:
        print("%-12s %s" % ("兼容 v2", "开（收明文命令，不安全）" if cfg["COMPAT_V2"] != "0" else "关（只收 v3 加密）"))
    print("%-12s %s" % ("对端版本", cfg.get("PROTO") or "未定（首次发令自动探测）"))


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--show" in args:
        show()
    elif "--trust" in args:
        i = args.index("--trust")
        if i + 1 >= len(args):
            raise SystemExit("用法: python3 chancfg.py --trust <52 位配对码>")
        try:
            trust(args[i + 1])
        except ValueError as e:
            raise SystemExit("配对码不对：%s" % e)
    else:
        load()
