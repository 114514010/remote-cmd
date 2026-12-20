#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""server.py —— 设备端：订阅命令话题 → 解密 → bash -c 执行 → 加密回传

v3.1：双栈。默认只认 v3 加密命令；要收 v2 明文必须显式开（--compat 或
COMPAT_V2=1，安装向导里默认就是 0）。开了之后这几种组合能通：
     v3 ctl ↔ v3 pad   全加密（默认，也是唯一推荐的状态）
     v3 ctl ↔ v2 pad   ctl 探测后降级（需 ctl 加 --compat）
     v2 ctl ↔ v3 pad   本文件兼容解析（需本端开兼容）
     v2 ctl ↔ v2 pad   旧版原样
关掉兼容：默认就是关的；COMPAT_V2=0 或启动加 --strict 强制关。

    python3 server.py --setup   # 配置向导（改通道也用它，回车沿用原值）
    python3 server.py           # 没配置就当场问；配好就开跑
    setsid -f nohup python3 server.py >> server.log 2>&1 </dev/null

安全边界（说实话的版本）：
  * v3 通道能防：公共 broker 上有人订阅到你的话题，看到的是密文；没有口令发不出能
    通过认证的命令；改任何一个字节都会被认证标签拒掉；旧消息重放会被时间戳和 RID 拦住。
  * 但开了 v2 兼容，v2 那条路就是明文的：只要有人拿到口令，命令正文对 broker 可见。
    兼容是给"旧版还没升级"的过渡用的，升完就该 COMPAT_V2=0。
  * 不能防：本机被拿下（chan.cfg 里的私钥和口令都是明文文件）；口令泄露。
    这台机器能执行任何命令，所以它的账号权限就是命令的权限 —— 别拿 root 跑。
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
    import seal
    from mqtt_min import MQTT
except ImportError as e:
    raise SystemExit("缺文件：%s —— server.py / mqtt_min.py / chancfg.py / seal.py 必须同目录" % e)

BUSY = "RC=busy 上一条命令还没跑完，本条未执行"
SEEN_MAX = 512          # 记住最近多少个 RID 用来挡重放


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
    """超长就砍，但砍了必须留痕，且标记放最前面，避免被自己裁掉。"""
    if len(text) <= max_out:
        return text
    mark = "...[输出已截断：共 %d 字符，仅保留末尾 %d 字符]\n" % (len(text), max_out)
    return mark + text[-max_out:]


def parse_v2(raw, token):
    """v2 明文：<TOKEN> <RID> <命令>。返回 (rid, cmd)，不对抛 ValueError。"""
    parts = raw.split(" ", 2)
    if len(parts) < 2:
        raise ValueError("既不是 v3 封装，也不是 v2 明文格式")
    got, rid = parts[0], parts[1]
    cmd = parts[2].strip() if len(parts) > 2 else ""
    if not (1 <= len(rid) <= 32) or not all(c in "0123456789abcdefABCDEF" for c in rid):
        raise ValueError("v2 报文里 RID 不合法")
    if not hmac.compare_digest(got, token):
        raise ValueError("口令不符（PSK 认证失败）")
    return rid, cmd


def parse_incoming(raw, token, static_sk, skew, allow_v2):
    """先按 v3 解，不行再按 v2 明文解。返回 (proto, rid, cmd, 会话密钥或 None)。"""
    try:
        rid, cmd, k = seal.open_cmd(token, static_sk, raw, max_skew=skew)
        return "v3", rid, cmd, k
    except ValueError as e3:
        if not allow_v2:
            raise
        try:
            rid, cmd = parse_v2(raw, token)
        except ValueError:
            raise e3          # 报 v3 的错更有信息量（通常是"不是 v3 命令封装"）
        return "v2", rid, cmd, None


def main():
    cfg, cfg_path = chancfg.load("pad")
    if "--setup" in sys.argv:
        return

    strict = "--strict" in sys.argv
    # 默认只认 v3 加密。要收 v2 明文必须显式开：--compat 或 COMPAT_V2=1
    compat = ("--compat" in sys.argv) or (cfg.get("COMPAT_V2", "0") == "1")
    allow_v2 = compat and not strict

    try:
        static_sk = bytes.fromhex(cfg["STATIC_SK"])
    except (KeyError, ValueError):
        raise SystemExit("配置里的 STATIC_SK 缺失或损坏，跑一次 python3 server.py --setup 修复")

    host, port = cfg["HOST"], int(cfg["PORT"])
    use_tls = cfg["TLS"] == "1"
    t_in, t_out, token = cfg["TOPIC_IN"], cfg["TOPIC_OUT"], cfg["TOKEN"]
    cmd_timeout, max_out = int(cfg["CMD_TIMEOUT"]), int(cfg["MAX_OUT"])
    skew = int(os.environ.get("RC_SKEW") or 300)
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
    log("本机指纹 %s" % seal.fingerprint(seal.x25519_base(static_sk)))
    log("启动 pid=%d %s:%d tls=%d auth=%s in=%s 超时=%ds 回传上限=%d 时间窗=%ds"
        % (os.getpid(), host, port, use_tls, "on" if user else "off",
           t_in, cmd_timeout, max_out, skew))
    if allow_v2:
        log("警告：兼容模式已开（--compat / COMPAT_V2=1），会收 v2 明文命令")
        log("  ↑ v2 那条路是明文，命令正文和 TOKEN 对 broker 可见；只在旧控制端还没升级时临时开")
    else:
        log("只接受 v3 加密命令（要临时兼容旧控制端：--compat 或 COMPAT_V2=1）")
    if not use_tls:
        log("提示：TLS=0，正文已加密，但话题名和收发时间在网络上仍可见")

    client_id = "rc-%s" % hashlib.sha1(t_out.encode()).hexdigest()[:8]
    bad_token = bad_format = stale = 0
    n_v2 = 0
    seen = {}                      # rid -> ts，挡重放

    state = {"worker": None, "rid": ""}

    while True:
        c = None
        try:
            c = MQTT(host, port, use_tls, client_id=client_id, keepalive=60,
                     username=user, password=passwd, clean=True).connect(12)
            c.subscribe(t_in, qos=1)
            try:
                c.publish(t_out, "@@relay")
            except Exception as e:
                log("上线通告失败", repr(e))
            log("已连上，等待命令")

            outq = queue.Queue()
            worker = None
            rid = ""
            k = None
            proto = "v3"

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
                        body = seal.seal_reply(token, k, text) if proto == "v3" else text
                        c.publish(t_out, "@%s %s" % (rid, body), qos=1)
                    except Exception as e:
                        log("回传失败", repr(e))
                        raise
                    log("已回传 rid=%s %d 字符（%s）" % (rid, len(text), proto))

                # 有命令在跑时用短超时轮询：既能马上回“忙”，又能维持心跳
                m = c.poll(0.3 if worker else 5.0)
                if not m:
                    continue
                topic, payload = m
                if topic != t_in:
                    continue

                raw = payload.decode("ascii", "replace").strip()
                try:
                    got_proto, got_rid, cmd, k_new = parse_incoming(
                        raw, token, static_sk, skew, allow_v2)
                except ValueError as e:
                    msg = str(e)
                    if "口令不符" in msg:
                        bad_token += 1
                        log("拒收（认证失败）累计 %d：%s" % (bad_token, msg))
                    elif "时间戳" in msg:
                        stale += 1
                        log("拒收（时间戳越界）累计 %d —— 检查两端时钟" % stale)
                    else:
                        bad_format += 1
                        log("拒收（格式/解密失败）累计 %d：%s" % (bad_format, msg))
                    continue        # 一律不回任何东西：不给探测者反馈

                now = time.time()
                if got_rid in seen:
                    log("拒收（重放）rid=%s" % got_rid)
                    continue
                seen[got_rid] = now
                if len(seen) > SEEN_MAX:
                    for r in [r for r, t in seen.items() if now - t > skew * 2]:
                        seen.pop(r, None)
                    while len(seen) > SEEN_MAX:
                        seen.pop(next(iter(seen)))

                if got_proto == "v2":
                    n_v2 += 1
                    if n_v2 == 1:
                        log("收到 v2 明文命令 —— 这条链路是明文的，建议尽快升级控制端")

                if not cmd.strip():
                    log("忽略空命令 rid=%s" % got_rid)
                elif worker is not None:
                    body = seal.seal_reply(token, k_new, BUSY) if got_proto == "v3" else BUSY
                    c.publish(t_out, "@%s %s" % (got_rid, body), qos=1)
                    log("忙，回绝 rid=%s" % got_rid)
                else:
                    rid, k, proto = got_rid, k_new, got_proto
                    worker = threading.Thread(target=_runner,
                                              args=(cmd, cmd_timeout, outq), daemon=True)
                    worker.start()
                    state["worker"], state["rid"] = worker, rid
                    log("执行 rid=%s %s proto=%s" % (rid, _cmd_tag(cmd), proto))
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
