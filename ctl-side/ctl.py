#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ctl.py —— 控制端：发一条命令、等回传、打印往返耗时

首次运行同样要求先填通道（存到 ~/.config/remote-cmd/chan.cfg），
必须和设备端那份完全一致。

    python3 ctl.py "uname -a"
    python3 ctl.py "tail -5 /var/log/app.log" 120
    python3 ctl.py --probe        # 只探活：发一条 true，看设备端在不在
    python3 ctl.py --setup        # 进配置向导（改通道也用它，回车沿用原值）
    python3 ctl.py --show         # 看当前配置（口令打码）

退出码：0 成功且 RC=0｜1 收到回传但 RC≠0｜2 超时｜3 设备端忙｜4 连接/协议错误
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
except ImportError as e:
    raise SystemExit("缺文件：%s —— ctl.py / mqtt_min.py / chancfg.py 必须在同一目录" % e)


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
    if "--setup" in sys.argv or "--reconfig" in sys.argv:
        chancfg.load()
        return 0

    cfg, cfg_path = chancfg.load()
    pos = [a for a in sys.argv[1:] if not a.startswith("--")]
    probe = "--probe" in sys.argv
    if probe:
        cmd, wait = "true", 8.0
    else:
        if not pos:
            raise SystemExit('用法: python3 ctl.py "<命令>" [等待秒数]  |  --probe | --show | --setup')
        cmd = pos[0]
        wait = float(pos[1]) if len(pos) > 1 else float(cfg.get("CMD_TIMEOUT", "1800"))

    t_in, t_out = cfg["TOPIC_IN"], cfg["TOPIC_OUT"]
    rid = secrets.token_hex(4)
    prefix = "@%s " % rid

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

    t0 = time.time()
    try:
        c.publish(t_in, "%s %s %s" % (cfg["TOKEN"], rid, cmd), qos=1)
    except Exception as e:
        print("[ctl] 发送失败：%r" % (e,), file=sys.stderr)
        return 4

    got, last = None, 0.0
    while time.time() - t0 < wait:
        m = c.poll(timeout=1.0)
        if m:
            topic, payload = m
            if topic != t_out:
                continue
            txt = payload.decode("utf-8", "replace")
            if not txt.startswith(prefix):
                continue          # 别的 ctl 的回传，或 "@@relay" 上线通告，都不是给我的
            got = txt[len(prefix):]
            break
        last = _progress(t0, wait, last)
    if sys.stderr.isatty() and last:
        sys.stderr.write("\r" + " " * 40 + "\r")
    c.close()

    elapsed = time.time() - t0
    if probe:
        print("设备端在线（往返 %.2fs）" % elapsed if got is not None else "设备端无应答")
        return 0 if got is not None else 2

    if got is None:
        print("(超时，%.0fs 内未收到回传)" % wait)
        print("\n按顺序查：\n"
              "  1. 设备端进程还在不在（tail server.log 最后一行）\n"
              "  2. 两边 chan.cfg 是否一模一样（尤其 TOKEN 和两个话题）\n"
              "  3. 设备端日志有没有「拒收（口令不符）」——有就是口令不同\n"
              "  4. broker 是否同一个（端口、TLS 也要一致）\n"
              "  5. 设备端当时是否离线（离线期间的命令不补发，用 --probe 先探活）")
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
