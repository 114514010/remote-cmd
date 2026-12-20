#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""chancfg.py —— 通道配置的读取、首次初始化与重配

规则：
  * 不发默认通道。包里没有 broker、没有话题、没有口令，全部由使用者自己填。
  * 首次运行若没有完整配置（或字段不全），在没有 tty 的情况下直接退出并提示用 --setup；
    有 tty 则当场问一遍，答完写盘。
  * --setup 永远进入向导；已有的值会作为默认值显示出来，直接回车＝沿用原值。
    所以既能首次配置，也能原地改通道，不用先删文件。
  * 配置以 0600 原子落盘，位置默认 ~/.config/remote-cmd/chan.cfg，可用 RC_CFG 覆盖。

单独跑配置向导：
    python3 chancfg.py              # 首次配置 / 已有配置则直接读
    python3 chancfg.py --setup      # 强制进入向导（改通道用这个）
    python3 chancfg.py --show       # 看当前配置（口令打码）
"""
import os
import secrets
import stat
import sys

DEFAULT_PATH = os.path.expanduser("~/.config/remote-cmd/chan.cfg")
FIELDS = ("HOST", "PORT", "TLS", "TOPIC_IN", "TOPIC_OUT", "TOKEN")
OPTIONAL = ("MQTT_USER", "MQTT_PASS")          # broker 要认证时才填，可留空
DEFAULTS = {"PORT": "1883", "TLS": "0", "CMD_TIMEOUT": "1800", "MAX_OUT": "3300"}
BAD_TOPICS = {"cmd", "out", "test", "test/cmd", "test/out", "dev/cmd", "dev/out",
              "dev/test/cmd", "dev/test/out", "a/cmd", "a/out", "topic", "topics"}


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
    """话题必须自带一段随机串：至少有一个 / 分段长度 >= 8，且不是常见词。"""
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


def _mask(t):
    if not t:
        return "(空)"
    return t[:4] + "*" * (len(t) - 8) + t[-4:] if len(t) > 8 else "*" * len(t)


def _write_private(p, text):
    """0600 原子落盘：先写临时文件再 rename，避免出现中间态权限。"""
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


def wizard(p):
    cur = read(p)
    reconfig = complete(cur)
    print("\n=== 通道配置%s ===" % ("（修改现有配置）" if reconfig else "（首次运行）"))
    print("这里不预设任何通道，broker / 话题 / 口令都由你自己填。")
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
        print("\n口令（至少 16 位；回车＝沿用当前口令；输入 = 重新设置）")
        token = input("口令 [%s]：" % _mask(cur["TOKEN"])).strip() or cur["TOKEN"]
    else:
        print("\n口令（至少 16 位；直接回车 = 现场随机生成一个 32 位）")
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

    lines = ["# remote-cmd 通道配置，勿上传、勿截图\n"]
    for k in FIELDS + OPTIONAL + ("CMD_TIMEOUT", "MAX_OUT"):
        if k in cfg:
            lines.append("%s=%s\n" % (k, cfg[k]))
    _write_private(p, "".join(lines))

    print("\n已写入 %s （权限 600）" % p)
    print("broker=%s:%s tls=%s auth=%s" % (cfg["HOST"], cfg["PORT"], cfg["TLS"],
                                          "on" if user else "off"))
    print("in =%s" % cfg["TOPIC_IN"])
    print("out=%s" % cfg["TOPIC_OUT"])
    print("token=%s" % _mask(token))
    if cfg["TLS"] == "0":
        print("\n提醒：TLS=0 时口令和命令在网络上明文传输，公网 broker 建议改成 1。")
    print("\n把同一份配置拷到另一端（另一端 --setup 时照填即可），两端必须完全一致。\n")
    return cfg


def load(allow_wizard=True):
    p = path()
    cfg = read(p)
    if "--setup" in sys.argv or "--reconfig" in sys.argv:
        return wizard(p), p
    if complete(cfg):
        for k, v in DEFAULTS.items():
            cfg.setdefault(k, v)
        return cfg, p

    if allow_wizard and sys.stdin.isatty():
        return wizard(p), p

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
    for k in FIELDS + OPTIONAL + ("CMD_TIMEOUT", "MAX_OUT"):
        if k not in cfg:
            continue
        v = cfg.get(k, "")
        print("%-12s %s" % (k, _mask(v) if k in ("TOKEN", "MQTT_PASS") else v))


if __name__ == "__main__":
    if "--show" in sys.argv:
        show()
    else:
        load()
