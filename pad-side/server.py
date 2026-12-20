#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""server.py —— 设备端：订阅命令话题 → bash -c 执行 → 回传结果

首次启动会要求你填通道（broker / 命令话题 / 回传话题 / 口令），存到
~/.config/remote-cmd/chan.cfg，之后每次启动直接读，不再问。

    python3 server.py --setup     # 进配置向导（改通道也用它，回车沿用原值）
    python3 server.py             # 没配置就当场问；配好就开跑
    setsid -f nohup python3 server.py >> server.log 2>&1 </dev/null

协议：命令 = "<TOKEN> <RID> <命令>"，回传 = "@<RID> RC=... 输出"
      RID 由控制端生成，用来把回传对上号；上线通告是 "@@relay ..."，不带 RID。

安全模型：公共 broker 上任何人都能订阅，所以话题名含随机串是第一道门，
"<TOKEN> <RID> <命令>" 的口令校验是第二道门（hmac.compare_digest），
口令不对直接丢、不回任何东西，只计数。
"""
import fcntl
import hashlib
import hmac
import os
import queue
import signal
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE, os.path.expanduser("~")):
    if _p and _p not in sys.path:
        sys.path.insert(0, _p)
try:
    import chancfg
    from mqtt_min import MQTT
except ImportError as e:
    raise SystemExit("缺文件：%s —— server.py / mqtt_min.py / chancfg.py 必须在同一目录" % e)

BUSY = "RC=busy 上一条命令还没跑完，本条未执行"


def log(*a):
    print(time.strftime("%F %T"), "[relay]", *a, flush=True)


def _cmd_tag(cmd):
    """默认不把命令原文写日志（可能带密码/令牌）；要看原文设 RC_LOG_CMD=1。"""
    if os.environ.get("RC_LOG_CMD") == "1":
        return cmd[:120].replace("\n", " ")
    return "len=%d sha1=%s" % (len(cmd), hashlib.sha1(cmd.encode("utf-8", "replace")).hexdigest()[:8])


def _kill_tree(p):
    try:
        os.killpg(os.getpgid(p.pid), signal.SIGTERM)
    except Exception:
        try:
            p.terminate()
        except Exception:
            pass


def _runner(cmd, timeout, outq):
    """在后台线程里跑命令，主线程才能继续发心跳。"""
    t0 = time.time()
    try:
        p = subprocess.Popen(["bash", "-c", cmd], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True,
                             errors="replace", start_new_session=True)
    except Exception as e:
        outq.put("RC=err %r" % (e,))
        return
    try:
        out, _ = p.communicate(timeout=timeout)
        outq.put("RC=%d  %.1fs\n%s" % (p.returncode, time.time() - t0, out or ""))
    except subprocess.TimeoutExpired:
        _kill_tree(p)
        try:
            out, _ = p.communicate(timeout=5)
        except Exception:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGKILL)
            except Exception:
                pass
            out = ""
        outq.put("RC=timeout(%ds) 进程组已终止\n%s" % (timeout, (out or "")[-400:]))


def _clip(text, max_out):
    """超长就砍，但砍了必须留痕，且标记放在最前面避免被自己裁掉。"""
    if len(text) <= max_out:
        return text
    mark = "...[输出已截断：共 %d 字符，仅保留末尾 %d 字符]\n" % (len(text), max_out)
    return mark + text[-max_out:]


def parse(raw, token):
    """返回 (状态, RID, 命令)。状态：ok / no-rid / bad-token / empty-cmd"""
    if not raw:
        return "no-rid", "", ""
    parts = raw.split(" ", 2)
    if len(parts) < 2:
        return "no-rid", "", ""
    got, rid = parts[0], parts[1]
    cmd = parts[2].strip() if len(parts) > 2 else ""
    if not (1 <= len(rid) <= 32) or not all(c in "0123456789abcdefABCDEF" for c in rid):
        return "no-rid", "", ""
    if not hmac.compare_digest(got, token):
        return "bad-token", rid, ""
    if not cmd:
        return "empty-cmd", rid, ""
    return "ok", rid, cmd


def main():
    cfg, cfg_path = chancfg.load()
    if "--setup" in sys.argv:
        return

    host, port = cfg["HOST"], int(cfg["PORT"])
    use_tls = cfg["TLS"] == "1"
    t_in, t_out, token = cfg["TOPIC_IN"], cfg["TOPIC_OUT"], cfg["TOKEN"]
    cmd_timeout, max_out = int(cfg["CMD_TIMEOUT"]), int(cfg["MAX_OUT"])
    user = cfg.get("MQTT_USER") or None
    passwd = cfg.get("MQTT_PASS") or None
    if len(token) < 16:
        raise SystemExit("口令少于 16 位，拒绝启动")

    lock_path = "/tmp/remote-cmd-%s.lock" % hashlib.sha1(t_out.encode()).hexdigest()[:8]
    fh = open(lock_path, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("已有实例在跑（锁 %s），退出" % lock_path)
        return

    log("配置 %s" % cfg_path)
    log("启动 pid=%d %s:%d tls=%d auth=%s in=%s 超时=%ds 回传上限=%d"
        % (os.getpid(), host, port, use_tls, "on" if user else "off",
           t_in, cmd_timeout, max_out))
    if not use_tls:
        log("警告：TLS=0，口令和命令在网络上明文传输")
    client_id = "rc-%s" % hashlib.sha1(t_out.encode()).hexdigest()[:8]
    rejected_bad = 0
    rejected_mal = 0

    state = {"worker": None, "rid": ""}

    while True:
        c = None
        try:
            c = MQTT(host, port, use_tls, client_id=client_id, keepalive=60,
                     username=user, password=passwd, clean=True).connect(12)
            c.subscribe(t_in, qos=1)
            try:
                c.publish(t_out, "@@relay 上线 %s pid=%d" % (time.strftime("%F %T"), os.getpid()))
            except Exception as e:
                log("上线通告失败", repr(e))
            log("已连上，等待命令")

            outq = queue.Queue()
            worker = None
            rid = ""

            while True:
                # 先给已跑完的命令收尾，再收新命令：
                # 避免"刚跑完还没来得及回传"被误判成忙
                if worker is not None and not worker.is_alive():
                    try:
                        text = outq.get_nowait()
                    except queue.Empty:
                        text = "RC=err 执行线程无返回"
                    worker = None
                    state["worker"] = None
                    text = _clip(text, max_out)
                    try:
                        c.publish(t_out, "@%s %s" % (rid, text), qos=1)
                    except Exception as e:
                        log("回传失败", repr(e))
                        raise
                    log("已回传 rid=%s %d 字符" % (rid, len(text)))

                # 有命令在跑时用短超时轮询：既能马上回“忙”，又能维持心跳
                m = c.poll(0.3 if worker else 5.0)
                if m:
                    topic, payload = m
                    if topic != t_in:
                        continue
                    st, got_rid, cmd = parse(payload.decode("utf-8", "replace").strip(), token)
                    if st == "bad-token":
                        rejected_bad += 1
                        log("拒收（口令不符）累计 %d" % rejected_bad)
                    elif st == "no-rid":
                        rejected_mal += 1
                        log("拒收（缺 RID / 格式不对）累计 %d" % rejected_mal)
                    elif st == "empty-cmd":
                        log("忽略空命令 rid=%s" % got_rid)
                    elif worker is not None:
                        c.publish(t_out, "@%s %s" % (got_rid, BUSY))
                        log("忙，回绝 rid=%s" % got_rid)
                    else:
                        rid = got_rid
                        worker = threading.Thread(target=_runner,
                                                  args=(cmd, cmd_timeout, outq), daemon=True)
                        worker.start()
                        state["worker"], state["rid"] = worker, rid
                        log("执行 rid=%s %s" % (rid, _cmd_tag(cmd)))
        except Exception as e:
            log("连接异常", repr(e), "3 秒后重连")
            if state["worker"] is not None and state["worker"].is_alive():
                log("注意：断线时 rid=%s 的命令仍在跑，其结果将无法回传" % state["rid"])
            try:
                if c:
                    c.close()
            except Exception:
                pass
            time.sleep(3)


if __name__ == "__main__":
    main()
