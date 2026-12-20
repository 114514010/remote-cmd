#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ctl.py —— 控制端：发一条命令、等回传、打印往返耗时

    python3 ctl.py "uname -a"
    python3 ctl.py "tail -5 /var/log/app.log" 120
    python3 ctl.py --probe              # 只探活：发一条 true，看设备端在不在
    python3 ctl.py --setup              # 配置向导（改通道、换设备都靠它）
    python3 ctl.py --trust <配对码>     # 重新钉设备公钥（换设备时用）
    python3 ctl.py --show               # 看当前配置（口令打码）

命令在本地封装好才上线：临时 X25519 → 与设备静态公钥协商 → ChaCha20-Poly1305
加密 → HMAC-SHA256(口令) 认证。broker 上只有密文，口令一个字节都不出去。

发出前会核对设备公钥指纹。指纹不符就直接拒绝发送（除非你主动 --trust 换），
这条是给「连到了假设备 / 设备被换掉 / 有人在中间转发」准备的。

退出码：0 成功且 RC=0｜1 收到回传但 RC≠0｜2 超时｜3 设备端忙｜4 连接或协议错误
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


def _progress(t0, wait, last):
    if not sys.stderr.isatty():
        return last
    now = time.time() - t0
    if now - last >= 5:
        sys.stderr.write("\r[ctl] 已等 %.0fs / %.0fs ..." % (now, wait))
        sys.stderr.flush()
        return now
    return last


def main():
    if "--show" in sys.argv:
        chancfg.show()
        return 0
    if "--trust" in sys.argv:
        i = sys.argv.index("--trust")
        if i + 1 >= len(sys.argv):
            raise SystemExit("用法: python3 ctl.py --trust <52 位配对码>")
        try:
            chancfg.trust(sys.argv[i + 1])
        except ValueError as e:
            raise SystemExit("配对码不对：%s" % e)
        return 0
    if "--setup" in sys.argv or "--reconfig" in sys.argv:
        chancfg.load("ctl")
        return 0

    cfg, cfg_path = chancfg.load("ctl")
    try:
        peer_pub = bytes.fromhex(cfg["PEER_PUB"])
        if len(peer_pub) != 32:
            raise ValueError
    except (KeyError, ValueError):
        print("[ctl] 还没钉住设备公钥，不能发命令。", file=sys.stderr)
        print("[ctl] 去设备端跑一次 python3 server.py --setup，它最后会打印一串 52 位配对码；"
              "把那串拿过来执行：", file=sys.stderr)
        print("[ctl]     python3 ctl.py --trust <配对码>", file=sys.stderr)
        return 4

    pos = [a for a in sys.argv[1:] if not a.startswith("--")]
    probe = "--probe" in sys.argv
    if probe:
        cmd, wait = "true", 8.0
    else:
        if not pos:
            raise SystemExit('用法: python3 ctl.py "<命令>" [等待秒数]  |  --probe | --show | --setup | --trust')
        cmd = pos[0]
        wait = float(pos[1]) if len(pos) > 1 else float(cfg.get("CMD_TIMEOUT", "1800"))

    t_in, t_out = cfg["TOPIC_IN"], cfg["TOPIC_OUT"]
    token = cfg["TOKEN"]
    rid = secrets.token_hex(4)
    prefix = "@%s " % rid

    blob, sess = seal.seal_cmd(token, peer_pub, rid, cmd)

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
    if sys.stderr.isatty():
        sys.stderr.write("[ctl] 设备指纹 %s，已加密 %d 字节明文\n"
                         % (seal.fingerprint(peer_pub), len(cmd.encode("utf-8"))))

    t0 = time.time()
    try:
        c.publish(t_in, blob, qos=1)
    except Exception as e:
        print("[ctl] 发送失败：%r" % (e,), file=sys.stderr)
        return 4

    got, last, bounce = None, 0.0, []
    while time.time() - t0 < wait:
        m = c.poll(timeout=1.0)
        if m:
            topic, payload = m
            if topic != t_out:
                continue
            txt = payload.decode("ascii", "replace").strip()
            if txt == "@@relay":
                continue                        # 设备端上线通告，不带内容
            if not txt.startswith(prefix):
                continue                        # 别的 ctl 的回传
            try:
                got = seal.open_reply(token, sess, txt[len(prefix):])
            except ValueError as e:
                bounce.append(str(e))
                continue                        # 解不开/被改过，继续等真回传
            break
        last = _progress(t0, wait, last)
    if sys.stderr.isatty() and last:
        sys.stderr.write("\r" + " " * 40 + "\r")
    c.close()

    elapsed = time.time() - t0
    if probe:
        print(("设备端在线（往返 %.2fs）" % elapsed) if got is not None else "设备端无应答")
        return 0 if got is not None else 2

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
                  "  6. 你自己这台机器是不是换了设备端？--show 看对端指纹对不对")
        print("\n[ctl] 往返 %.2fs" % elapsed)
        return 2

    print(got)
    print("\n[ctl] 往返 %.2fs" % elapsed)
    if got.startswith("RC=busy"):
        return 3
    if got.startswith("RC=0"):
        return 0
    return 1


sys.exit(main())
