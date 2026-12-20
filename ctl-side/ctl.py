#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ctl.py —— 控制端 v3.1：默认只走加密

    python3 ctl.py "uname -a"            # 默认：只发 v3 加密，对端不是 v3 就报错不降级
    python3 ctl.py "cmd" 120             # 第二个参数是最多等几秒
    python3 ctl.py --probe               # 探活（只探加密，顺便确认对端是 v3）
    python3 ctl.py --proto v3|v2|auto    # 指定 / 重新探测协议
    python3 ctl.py --setup --trust --show

v3 加密：临时 X25519 协商会话密钥 → ChaCha20-Poly1305 → HMAC 认证，口令不上线。
v2 明文：<TOKEN> <RID> <命令>，只在 --compat（或 --proto v2）时才会走，默认禁止。

四端组合（默认只有第一行能通）：
    v3ctl↔v3pad  加密 —— 默认状态，唯一推荐
    v3ctl↔v2pad  需 ctl 加 --compat，降级成明文
    v2ctl↔v3pad  需设备端开兼容（COMPAT_V2=1 / --compat）
    v2ctl↔v2pad  旧版原样（明文）

退出码：0 成功且 RC=0｜1 收到回传但 RC≠0｜2 超时｜3 设备端忙｜4 连接/协议/未配对
"""
import os
import secrets
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE, os.path.expanduser("~")):
    if _p and _p not in sys.path:
        sys.path.insert(0, _p)
try:
    import chancfg
    import mqtt_min
    import seal
except ImportError as e:
    raise SystemExit("缺文件：%s —— ctl.py / mqtt_min.py / chancfg.py / seal.py 必须同目录" % e)

DETECT_WAIT = 6.0


def _progress(t0, wait, last):
    if not sys.stderr.isatty():
        return last
    now = time.time() - t0
    if now - last >= 5:
        sys.stderr.write("\r[ctl] 已等 %.0fs / %.0fs ..." % (now, wait))
        sys.stderr.flush()
        return now
    return last


def _peer(cfg):
    try:
        p = bytes.fromhex(cfg["PEER_PUB"])
        return p if len(p) == 32 else None
    except (KeyError, ValueError):
        return None


def send_and_wait(c, proto, token, peer_pub, t_in, t_out, cmd, wait):
    """发一条、等回传。返回 (明文结果或 None, 往返秒数, 解密失败原因列表)。"""
    rid = secrets.token_hex(4)
    prefix = "@%s " % rid
    if proto == "v3":
        blob, sess = seal.seal_cmd(token, peer_pub, rid, cmd)
    else:
        blob, sess = "%s %s %s" % (token, rid, cmd), None

    t0 = time.time()
    c.publish(t_in, blob, qos=1)

    got, last, bounce = None, 0.0, []
    while time.time() - t0 < wait:
        m = c.poll(timeout=1.0)
        if m:
            topic, payload = m
            if topic != t_out:
                continue
            txt = payload.decode("ascii", "replace").strip()
            if txt == "@@relay":
                continue                        # 设备端上线通告
            if not txt.startswith(prefix):
                continue                        # 别的 ctl 的回传
            body = txt[len(prefix):]
            if proto == "v3":
                try:
                    got = seal.open_reply(token, sess, body)
                except ValueError as e:
                    bounce.append(str(e))
                    continue
            else:
                got = body
            break
        last = _progress(t0, wait, last)
    if sys.stderr.isatty() and last:
        sys.stderr.write("\r" + " " * 40 + "\r")
    return got, time.time() - t0, bounce


def detect(c, cfg, token, peer_pub, t_in, t_out, allow_v2=False):
    """探活 + 定版本：默认只试 v3 加密；allow_v2 时才退一步试 v2 明文。
    返回 ('v3'|'v2'|None, 往返秒数)。"""
    if peer_pub:
        if sys.stderr.isatty():
            sys.stderr.write("[ctl] 试 v3 加密（设备指纹 %s）...\n" % seal.fingerprint(peer_pub))
        got, el, _b = send_and_wait(c, "v3", token, peer_pub, t_in, t_out, "true", DETECT_WAIT)
        if got is not None:
            return "v3", el
    if not allow_v2:
        return None, 0.0
    if sys.stderr.isatty():
        sys.stderr.write("[ctl] 试 v2 明文（对端可能是旧版）...\n")
    got, el, _b = send_and_wait(c, "v2", token, None, t_in, t_out, "true", DETECT_WAIT)
    if got is not None:
        return "v2", el
    return None, 0.0


def main():
    args = sys.argv[1:]
    if "--show" in args:
        chancfg.show()
        return 0
    if "--trust" in args:
        i = args.index("--trust")
        if i + 1 >= len(args):
            raise SystemExit("用法: python3 ctl.py --trust <52 位配对码>")
        try:
            chancfg.trust(args[i + 1])
        except ValueError as e:
            raise SystemExit("配对码不对：%s" % e)
        return 0
    if "--setup" in args or "--reconfig" in args:
        chancfg.load("ctl")
        return 0

    cfg, cfg_path = chancfg.load("ctl")
    token = cfg["TOKEN"]
    peer_pub = _peer(cfg)

    want = None
    if "--proto" in args:
        i = args.index("--proto")
        v = args[i + 1] if i + 1 < len(args) else ""
        if v not in ("v3", "v2", "auto"):
            raise SystemExit("用法: python3 ctl.py --proto v3|v2|auto")
        want = None if v == "auto" else v

    pos, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "--proto":
            i += 2          # 跳过 --proto 和它的值，值不能当成命令
            continue
        if a.startswith("--"):
            i += 1
            continue
        pos.append(a)
        i += 1
    probe_only = "--probe" in args
    # 默认不允许往明文走。要看懂旧版设备端，必须显式加 --compat（或 --proto v2）
    compat = ("--compat" in args) or (want == "v2")
    if probe_only:
        cmd, wait = "true", DETECT_WAIT
    else:
        if not pos:
            raise SystemExit('用法: python3 ctl.py "<命令>" [等待秒数]  |  --probe | --proto v3|v2|auto | --show | --setup | --trust')
        cmd = pos[0]
        wait = float(pos[1]) if len(pos) > 1 else float(cfg.get("CMD_TIMEOUT", "1800"))

    proto = want or cfg.get("PROTO") or None
    if proto == "v3" and not peer_pub:
        print("[ctl] 要发 v3 加密，但还没钉住设备公钥。", file=sys.stderr)
        print("[ctl] 去设备端 --setup 拿 52 位配对码，再 python3 ctl.py --trust <配对码>", file=sys.stderr)
        return 4
    if proto is None and not peer_pub and not compat:
        print("[ctl] 还没钉住设备公钥，没法发加密命令。", file=sys.stderr)
        print("[ctl] 先去设备端 --setup 拿 52 位配对码：python3 ctl.py --trust <配对码>", file=sys.stderr)
        print("[ctl] （只有在对方还是旧版 v2、且你接受明文的情况下，才用 --compat）", file=sys.stderr)
        return 4

    t_in, t_out = cfg["TOPIC_IN"], cfg["TOPIC_OUT"]
    c = mqtt_min.MQTT(cfg["HOST"], int(cfg["PORT"]), cfg["TLS"] == "1",
                      client_id="rcctl%s" % secrets.token_hex(4),
                      username=cfg.get("MQTT_USER") or None,
                      password=cfg.get("MQTT_PASS") or None)
    try:
        c.connect(timeout=8)
        c.subscribe(t_out, qos=1)
    except Exception as e:
        print("[ctl] 连不上或订阅失败：%r" % (e,), file=sys.stderr)
        print("[ctl] 检查 broker 地址/端口/TLS、以及 broker 是否要用户名密码", file=sys.stderr)
        return 4

    detected = False
    if proto is None:
        proto, el = detect(c, cfg, token, peer_pub, t_in, t_out, allow_v2=compat)
        detected = True
        if proto is None:
            c.close()
            print("设备端没有响应加密探测（v3）。", file=sys.stderr)
            print("\n两种可能：\n"
                  "  1. 链路本身不通 —— tail 设备端 server.log，看有没有「执行 rid=...」；\n"
                  "     再对一遍 TOKEN / 两个话题 / broker 地址端口 TLS / 两端时钟（±300s）\n"
                  "  2. 对方还是旧版 v2（只会明文）—— 那就升它；实在要临时通，\n"
                  "     控制端加 --compat、设备端也开兼容（COMPAT_V2=1 或 --compat），\n"
                  "     但那条路是明文的，命令和 TOKEN 都会被 broker 看到", file=sys.stderr)
            return 2
        chancfg.set_proto(cfg_path, proto)
        if sys.stderr.isatty():
            sys.stderr.write("[ctl] 对端是 %s（往返 %.2fs），已记住；以后用 --proto auto 重新探测\n"
                             % (proto, el))
    elif "--proto" in args:
        chancfg.set_proto(cfg_path, proto)

    if proto == "v2":
        print("[ctl] 注意：对端是 v2，这条链路是明文（口令和命令都可见），升完建议 --proto auto 重探",
              file=sys.stderr)
    elif sys.stderr.isatty():
        sys.stderr.write("[ctl] v3 加密，设备指纹 %s\n" % seal.fingerprint(peer_pub))

    if probe_only and detected:
        c.close()                       # 探测那一条 true 就是探活结果
        print("设备端在线（%s，往返 %.2fs）" % (proto, el))
        return 0

    if probe_only:
        got, el, _b = send_and_wait(c, proto, token, peer_pub, t_in, t_out, "true", wait)
        c.close()
        print(("设备端在线（%s，往返 %.2fs）" % (proto, el)) if got is not None else "设备端无应答")
        return 0 if got is not None else 2

    got, elapsed, bounce = send_and_wait(c, proto, token, peer_pub, t_in, t_out, cmd, wait)
    c.close()

    if got is None:
        if bounce:
            print("(收到 %d 条回传但认证/解密失败：%s)" % (len(bounce), bounce[-1]))
            print("\n这通常意味着：回传不是这台设备发的，或者途中被改过。")
        else:
            print("(超时，%.0fs 内未收到可解密回传)" % wait)
            print("\n按顺序查：\n"
                  "  1. 设备端进程还在不在（tail server.log 最后一行）\n"
                  "  2. 两边 chan.cfg 是否一致（TOKEN、两个话题、broker/端口/TLS）\n"
                  "  3. 设备端日志有没有「拒收（认证失败）」——有就是 TOKEN 不同\n"
                  "  4. 设备端日志有没有「拒收（时间戳越界）」——两端时钟差超过 5 分钟\n"
                  "  5. 设备端当时是否离线（离线期间的命令不补发，先 --probe 探活）\n"
                  "  6. 是不是换了设备端？--proto auto 重新探测，或 --trust 重新配对")
        print("\n[ctl] 往返 %.2fs（%s）" % (elapsed, proto))
        return 2

    print(got)
    print("\n[ctl] 往返 %.2fs（%s）" % (elapsed, proto))
    if got.startswith("RC=busy"):
        return 3
    if got.startswith("RC=0"):
        return 0
    return 1


sys.exit(main())
