#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""node.py —— 双向节点：既能被控，也能控制对方

server.py 只会挨命令，ctl.py 只会发命令。node.py 两头都干：
同一个配置里既有「我收命令的话题」，也有「对方收命令的话题」，
所以 A 能在 B 上跑命令，B 也能在 A 上跑命令，不用换脚本。

    python3 node.py --setup                  # 配置向导（问 9 项，含对方两个话题 + 配对码）
    python3 node.py --serve                  # 常驻，只负责被控（前台）
    setsid -f nohup python3 node.py --serve >> node.log 2>&1 </dev/null
    python3 node.py "uname -a"               # 在对方机器上执行（另开一个终端）
    python3 node.py "cmd" 120                # 第二个参数是最多等几秒
    python3 node.py --probe                  # 探活：在对方执行 true
    python3 node.py --show                   # 看配置（口令/私钥打码）
    python3 node.py --trust <52 位配对码>    # 钉住对方公钥（双向都用它）

四个话题，必须两两不同（启动时会校验，配错直接拒绝启动）：
    TOPIC_IN    我收命令（对方往这里发）
    TOPIC_OUT   我发结果（对方从这里收）
    PEER_IN     对方收命令（我往这里发）
    PEER_OUT    对方发结果（我从这里收）

    A 的 TOPIC_IN  = B 的 PEER_IN
    A 的 TOPIC_OUT = B 的 PEER_OUT
    反之亦然。两端各填自己的两个 + 对方的两个，就是一套。

加密：和 v3 完全一样 —— 每条命令现生成临时 X25519，协商会话密钥，
ChaCha20-Poly1305 加密正文，HMAC-SHA256(TOKEN) 认证。TOKEN 不上线。
反中间人：两端互钉公钥（各拿对方的 52 位配对码）。所以 A 冒充不了 B，
broker 也换不了钥匙。

默认只走加密：发令探不到 v3 就报错退出（退出码 2），一个明文字节都不发；
收令只认 v3 密文，收到明文直接拒收、零回传。要兼容旧版必须显式 --compat，
那条链路是明文的，两端都会打警告。

退出码（发令时）：0 成功且 RC=0｜1 收到回传但 RC≠0｜2 超时｜3 对方忙｜4 连接/协议/未配对
"""
import fcntl
import hashlib
import hmac
import os
import queue
import secrets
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
    raise SystemExit("缺文件：%s —— node.py / mqtt_min.py / chancfg.py / seal.py 必须同目录" % e)

BUSY = "RC=busy 上一条命令还没跑完，本条未执行"
SEEN_MAX = 512
DETECT_WAIT = 6.0
TOPIC_KEYS = ("TOPIC_IN", "TOPIC_OUT", "PEER_IN", "PEER_OUT")


def log(*a):
    print(time.strftime("%F %T"), "[node]", *a, flush=True)


def _cmd_tag(cmd):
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
    if len(text) <= max_out:
        return text
    mark = "...[输出已截断：共 %d 字符，仅保留末尾 %d 字符]\n" % (len(text), max_out)
    return mark + text[-max_out:]


def parse_v2(raw, token):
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
    try:
        rid, cmd, k = seal.open_cmd(token, static_sk, raw, max_skew=skew)
        return "v3", rid, cmd, k
    except ValueError as e3:
        if not allow_v2:
            raise
        try:
            rid, cmd = parse_v2(raw, token)
        except ValueError:
            raise e3
        return "v2", rid, cmd, None


def _peer_pub(cfg):
    try:
        p = bytes.fromhex(cfg.get("PEER_PUB", ""))
        return p if len(p) == 32 else None
    except ValueError:
        return None


def check_topics(cfg, need_peer=True):
    """话题必须齐全且两两不同，否则会自己给自己发命令。
    只当被控端（--serve）时可以暂时不填对方那对。"""
    keys = ("TOPIC_IN", "TOPIC_OUT") + (("PEER_IN", "PEER_OUT") if need_peer else ())
    miss = [k for k in keys if not cfg.get(k)]
    if miss:
        raise SystemExit("配置缺话题：%s —— 跑 python3 node.py --setup 补齐（双向节点要四个话题）" % ", ".join(miss))
    seen = {}
    for k in keys:
        t = cfg[k]
        if t in seen:
            raise SystemExit(
                "话题配错了：%s 和 %s 是同一个（%s）。话题必须两两不同，\n"
                "否则你的机器会收到自己发的命令（或把自己的结果当命令）。" % (seen[t], k, t))
        seen[t] = k
    return True


def wizard():
    """双向节点的配置向导。不改 chancfg.py，自带一套问题。"""
    p = chancfg.path()
    cur = chancfg.read(p)
    print("\n=== 通道配置 · 双向节点（两台机器都要跑这个，互填对方话题）===")
    print("方括号里是当前值，直接回车＝沿用。保存到 %s。\n" % p)

    host = chancfg._ask("broker 域名", cur.get("HOST"))
    port = chancfg._ask("端口", cur.get("PORT") or "1883")
    tls = chancfg._ask("是否 TLS（0 否 / 1 是）", cur.get("TLS") or "0")

    print("\n我的两个话题（对端要填成它的「对方话题」）：")
    while True:
        t_in = chancfg._ask("我收命令的话题", cur.get("TOPIC_IN"))
        t_out = chancfg._ask("我发结果的话题", cur.get("TOPIC_OUT"))
        if t_in == t_out:
            print("  ↑ 这两个不能相同")
            continue
        if not chancfg.topic_ok(t_in) or not chancfg.topic_ok(t_out):
            print("  ↑ 话题太短或太常见，请含一段 ≥8 位随机串")
            continue
        break

    print("\n对方的两个话题（填对端 --show 里它自己的那两个）：")
    print("  （现在没有可以先回车跳过，之后再来一次 --setup 补）")
    while True:
        p_in = chancfg._ask("对方收命令的话题", cur.get("PEER_IN"), allow_empty=True)
        p_out = chancfg._ask("对方发结果的话题", cur.get("PEER_OUT"), allow_empty=True)
        if not p_in and not p_out:
            break
        if not (p_in and p_out):
            print("  ↑ 两个都要填，或者都留空")
            continue
        if p_in == p_out:
            print("  ↑ 这两个不能相同")
            continue
        if p_in in (t_in, t_out) or p_out in (t_in, t_out):
            print("  ↑ 对方话题不能和你自己的重复（会自问自答）")
            continue
        break

    if cur.get("TOKEN"):
        print("\n预共享口令（≥16 位；回车＝沿用；输入 = 重设。两端必须一致）")
        token = input("口令 [%s]：" % chancfg._mask(cur["TOKEN"])).strip() or cur["TOKEN"]
    else:
        print("\n预共享口令（≥16 位；回车＝随机生成 32 位。两端必须一致）")
        token = input("口令：").strip() or chancfg._gen_token()
    while len(token) < 16:
        print("  ↑ 少于 16 位，重输（回车=随机生成）")
        token = input("口令：").strip() or chancfg._gen_token()

    print("\nbroker 要认证才填，不要就回车跳过。")
    user = chancfg._ask("broker 用户名（回车＝不需要）", cur.get("MQTT_USER"), allow_empty=True)
    passwd = cur.get("MQTT_PASS", "")
    if user:
        passwd = input("broker 密码 [%s]：" % (chancfg._mask(passwd) if passwd else "空")).strip() or passwd
    else:
        passwd = ""

    cfg = {"HOST": host, "PORT": port, "TLS": "1" if tls.strip() == "1" else "0",
           "TOPIC_IN": t_in, "TOPIC_OUT": t_out, "TOKEN": token,
           "CMD_TIMEOUT": cur.get("CMD_TIMEOUT") or "1800",
           "MAX_OUT": cur.get("MAX_OUT") or "3300"}
    if p_in:
        cfg["PEER_IN"] = p_in
        cfg["PEER_OUT"] = p_out
    if user:
        cfg["MQTT_USER"], cfg["MQTT_PASS"] = user, passwd
    if cur.get("STATIC_SK"):
        cfg["STATIC_SK"] = cur["STATIC_SK"]
    if cur.get("PEER_PUB"):
        cfg["PEER_PUB"] = cur["PEER_PUB"]
    if cur.get("PROTO"):
        cfg["PROTO"] = cur["PROTO"]

    cfg, sk = chancfg.ensure_keypair(p, cfg)
    own_pub = seal.x25519_base(sk)

    print("\n是否兼容旧版 v2 明文？（默认 0）")
    print("  0 = 只认 v3 加密（推荐）：收明文拒收，发令探不到加密就报错")
    print("  1 = 允许明文：只在对面还是 v2 时必须通一下时开，那条链路是明文的")
    v = chancfg._ask("兼容 v2 明文（1/0）", cur.get("COMPAT_V2", "0"))
    if v.strip() == "1":
        cfg["COMPAT_V2"] = "1"

    print("\n钉住对方公钥（反中间人：防止有人冒充对方）。对方 --setup 末尾会打印 52 位配对码。")
    got = chancfg._ask("粘贴对方配对码（回车＝先跳过，之后 --trust 补）",
                       cur.get("PEER_PUB") and seal.pairing_code(bytes.fromhex(cur["PEER_PUB"])),
                       allow_empty=True)
    if got:
        try:
            cfg["PEER_PUB"] = seal.parse_pairing_code(got).hex()
            print("  已钉住对方指纹 %s" % seal.fingerprint(bytes.fromhex(cfg["PEER_PUB"])))
        except ValueError as e:
            print("  ! %s —— 这次先不钉" % e)

    chancfg.save(p, cfg)
    print("\n已写入 %s（权限 600）" % p)
    print("broker=%s:%s tls=%s auth=%s" % (cfg["HOST"], cfg["PORT"], cfg["TLS"],
                                           "on" if user else "off"))
    for k in TOPIC_KEYS:
        print("%-9s %s" % (k, cfg.get(k, "(未填)")))
    print("token=%s" % chancfg._mask(token))
    print("我的指纹   %s（对方要钉这个）" % seal.fingerprint(own_pub))
    if cfg.get("PEER_PUB"):
        print("对方指纹   %s（已钉住）" % seal.fingerprint(bytes.fromhex(cfg["PEER_PUB"])))
    else:
        print("对方指纹   未钉住（发令会被拒绝，用 --trust <配对码> 补）")
    print("\n把下面这串给对方（公钥，可以截图发消息）：\n")
    print("    " + seal.pairing_code(own_pub) + "\n")
    print("两台机器各自跑 --setup，互相填对方的话题和配对码，就能互控了。")
    if cfg["TLS"] == "0":
        print("\n提醒：TLS=0 时话题名和收发时间仍是明文（正文已加密），公网 broker 建议 1。")
    return cfg


# ---------------------------------------------------------------- 收令（服务侧）

def serve(cfg, compat):
    static_sk = bytes.fromhex(cfg["STATIC_SK"])
    host, port, use_tls = cfg["HOST"], int(cfg["PORT"]), cfg["TLS"] == "1"
    t_in, t_out, token = cfg["TOPIC_IN"], cfg["TOPIC_OUT"], cfg["TOKEN"]
    cmd_timeout, max_out = int(cfg["CMD_TIMEOUT"]), int(cfg["MAX_OUT"])
    skew = int(os.environ.get("RC_SKEW") or 300)

    lock_path = "/tmp/remote-cmd-node-%s.lock" % hashlib.sha1(t_in.encode()).hexdigest()[:8]
    fh = open(lock_path, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("已有实例在监听 %s（锁 %s），退出" % (t_in, lock_path))
        return
    _LOCK_FH.append(fh)

    bad_token = bad_format = stale = 0
    n_v2 = 0
    seen = {}
    client_id = "rcnode-%s" % hashlib.sha1(t_in.encode()).hexdigest()[:8]

    while True:
        c = None
        try:
            c = MQTT(host, port, use_tls, client_id=client_id, keepalive=60,
                     username=cfg.get("MQTT_USER") or None,
                     password=cfg.get("MQTT_PASS") or None, clean=True).connect(12)
            c.subscribe(t_in, qos=1)
            try:
                c.publish(t_out, "@@node")
            except Exception as e:
                log("上线通告失败", repr(e))
            log("已连上，监听 %s" % t_in)

            outq = queue.Queue()
            worker = None
            rid = ""
            k = None
            proto = "v3"

            while True:
                if worker is not None and not worker.is_alive():
                    try:
                        text = outq.get_nowait()
                    except queue.Empty:
                        text = "RC=err 执行线程无返回"
                    worker = None
                    text = _clip(text, max_out)
                    try:
                        body = seal.seal_reply(token, k, text) if proto == "v3" else text
                        c.publish(t_out, "@%s %s" % (rid, body), qos=1)
                    except Exception as e:
                        log("回传失败", repr(e))
                        raise
                    log("已回传 rid=%s %d 字符（%s）" % (rid, len(text), proto))

                m = c.poll(0.3 if worker else 5.0)
                if not m:
                    continue
                topic, payload = m
                if topic != t_in:
                    continue

                raw = payload.decode("ascii", "replace").strip()
                try:
                    got_proto, got_rid, cmd, k_new = parse_incoming(
                        raw, token, static_sk, skew, compat)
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
                    continue                     # 一律不回：不给探测者反馈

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
                        log("收到 v2 明文命令 —— 这条链路是明文的，建议尽快升级对方")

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
                    log("执行 rid=%s %s proto=%s" % (rid, _cmd_tag(cmd), proto))
        except Exception as e:
            log("连接异常", repr(e), "3 秒后重连")
            try:
                if c:
                    c.close()
            except Exception:
                pass
            time.sleep(3)


_LOCK_FH = []


# ---------------------------------------------------------------- 发令（控制侧）

def _progress(t0, wait, last):
    if not sys.stderr.isatty():
        return last
    now = time.time() - t0
    if now - last >= 5:
        sys.stderr.write("\r[node] 已等 %.0fs / %.0fs ..." % (now, wait))
        sys.stderr.flush()
        return now
    return last


def send_and_wait(c, proto, token, peer_pub, t_in, t_out, cmd, wait):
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
            if txt in ("@@relay", "@@node"):
                continue
            if not txt.startswith(prefix):
                continue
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


def detect(c, token, peer_pub, t_in, t_out, allow_v2):
    if peer_pub:
        if sys.stderr.isatty():
            sys.stderr.write("[node] 试 v3 加密（对方指纹 %s）...\n" % seal.fingerprint(peer_pub))
        got, el, _b = send_and_wait(c, "v3", token, peer_pub, t_in, t_out, "true", DETECT_WAIT)
        if got is not None:
            return "v3", el
    if not allow_v2:
        return None, 0.0
    if sys.stderr.isatty():
        sys.stderr.write("[node] 试 v2 明文（对方可能是旧版）...\n")
    got, el, _b = send_and_wait(c, "v2", token, None, t_in, t_out, "true", DETECT_WAIT)
    if got is not None:
        return "v2", el
    return None, 0.0


def _positionals(args):
    pos, i = [], 0
    while i < len(args):
        a = args[i]
        if a in ("--proto", "--trust"):
            i += 2
            continue
        if a.startswith("--"):
            i += 1
            continue
        pos.append(a)
        i += 1
    return pos


def main():
    args = sys.argv[1:]
    if "--show" in args:
        chancfg.show()
        return 0
    if "--trust" in args:
        i = args.index("--trust")
        if i + 1 >= len(args):
            raise SystemExit("用法: python3 node.py --trust <52 位配对码>")
        try:
            chancfg.trust(args[i + 1])
        except ValueError as e:
            raise SystemExit("配对码不对：%s" % e)
        return 0
    if "--setup" in args or "--reconfig" in args:
        wizard()
        return 0

    cfg_path = chancfg.path()
    cfg = chancfg.read(cfg_path)
    if not chancfg.complete(cfg):
        if not sys.stdin.isatty():
            raise SystemExit("没有找到完整配置：%s\n先跑一次：python3 node.py --setup" % cfg_path)
        print("没有找到完整配置：%s" % cfg_path)
        cfg = wizard()
    for _k, _v in chancfg.DEFAULTS.items():
        cfg.setdefault(_k, _v)
    if not cfg.get("STATIC_SK"):
        cfg, _sk = chancfg.ensure_keypair(cfg_path, cfg)
    pos = _positionals(args)
    probe_only = "--probe" in args
    serve_only = ("--serve" in args) or (not pos and not probe_only)

    try:
        check_topics(cfg, need_peer=not serve_only)
    except SystemExit as e:
        print(str(e), file=sys.stderr)
        print("（只想被控：用 --serve，只填自己两个话题就行；只想发令：用 ctl.py）", file=sys.stderr)
        return 4

    token = cfg["TOKEN"]
    if len(token) < 16:
        raise SystemExit("口令少于 16 位，拒绝启动")
    peer_pub = _peer_pub(cfg)
    static_sk = bytes.fromhex(cfg["STATIC_SK"])
    compat = ("--compat" in args) or (cfg.get("COMPAT_V2", "0") == "1")
    allow_v2 = compat and ("--strict" not in args)
    quiet = not serve_only

    def say(*a):
        if not quiet:
            log(*a)

    if not quiet:
        log("配置 %s" % cfg_path)
        log("本机指纹 %s  对方指纹 %s" % (
            seal.fingerprint(seal.x25519_base(static_sk)),
            seal.fingerprint(peer_pub) if peer_pub else "未钉住"))
        log("我收 %s ｜ 我发 %s ｜ 对方收 %s ｜ 对方发 %s"
            % (cfg["TOPIC_IN"], cfg["TOPIC_OUT"],
               cfg.get("PEER_IN", "(未填)"), cfg.get("PEER_OUT", "(未填)")))
        if compat:
            log("警告：兼容模式已开（--compat / COMPAT_V2=1），会收发明文")
        else:
            log("只走 v3 加密（收明文拒收；发令探不到加密就报错，不降级）")

    if serve_only:
        if sys.stderr.isatty():
            sys.stderr.write("[node] 后台监听中，Ctrl-C 停（常驻写法见 --serve 说明）\n")
        try:
            serve(cfg, allow_v2)          # 前台阻塞在这一层
        except KeyboardInterrupt:
            say("收到 Ctrl-C，退出")
        return 0

    want = None
    if "--proto" in args:
        i = args.index("--proto")
        v = args[i + 1] if i + 1 < len(args) else ""
        if v not in ("v3", "v2", "auto"):
            raise SystemExit("用法: python3 node.py --proto v3|v2|auto \"cmd\"")
        want = None if v == "auto" else v

    if probe_only:
        cmd, wait = "true", DETECT_WAIT
    else:
        if not pos:
            raise SystemExit('用法: python3 node.py "<命令>" [秒] | --probe | --serve | --setup | --show | --trust <码>')
        cmd = pos[0]
        wait = float(pos[1]) if len(pos) > 1 else float(cfg.get("CMD_TIMEOUT", "1800"))

    proto = want or cfg.get("PROTO") or None
    if proto == "v3" and not peer_pub:
        print("[node] 要发 v3 加密，但还没钉住对方公钥。", file=sys.stderr)
        print("[node] 去对方 --setup 拿 52 位配对码，再 python3 node.py --trust <配对码>", file=sys.stderr)
        return 4
    if proto is None and not peer_pub and not compat:
        print("[node] 还没钉住对方公钥，没法发加密命令。", file=sys.stderr)
        print("[node] 先拿对方配对码：python3 node.py --trust <配对码>", file=sys.stderr)
        print("[node] （只有对方还是旧版 v2、且你接受明文时，才用 --compat）", file=sys.stderr)
        return 4

    try:
        c = MQTT(cfg["HOST"], int(cfg["PORT"]), cfg["TLS"] == "1",
                 client_id="rcna%s" % secrets.token_hex(4),
                 username=cfg.get("MQTT_USER") or None,
                 password=cfg.get("MQTT_PASS") or None).connect(8)
        c.subscribe(cfg["PEER_OUT"], qos=1)
    except Exception as e:
        print("[node] 连不上或订阅失败：%r" % (e,), file=sys.stderr)
        print("[node] 检查 broker 地址/端口/TLS、用户名密码、以及对方话题是否填对", file=sys.stderr)
        return 4

    detected = False
    if proto is None:
        proto, el = detect(c, token, peer_pub, cfg["PEER_IN"], cfg["PEER_OUT"], allow_v2)
        detected = True
        if proto is None:
            c.close()
            print("对方没有响应加密探测（v3）。", file=sys.stderr)
            print("\n两种可能：\n"
                  "  1. 链路不通 —— 看对方 node.log 有没有「执行 rid=...」；\n"
                  "     再对一遍 TOKEN / 四个话题（我的对方话题 = 对方的我的话题）/ broker / 两端时钟（±300s）\n"
                  "  2. 对方还是旧版 v2（只会明文）—— 升级它；实在要临时通，两端都加 --compat，\n"
                  "     但那条路是明文的，命令和 TOKEN 都会被 broker 看到", file=sys.stderr)
            return 2
        chancfg.set_proto(cfg_path, proto)
        if sys.stderr.isatty():
            sys.stderr.write("[node] 对方是 %s（往返 %.2fs），已记住；以后 --proto auto 重探\n" % (proto, el))
    elif "--proto" in args:
        chancfg.set_proto(cfg_path, proto)

    if proto == "v2":
        print("[node] 注意：对方是 v2，这条链路是明文（口令和命令都可见），升完建议 --proto auto 重探",
              file=sys.stderr)
    elif sys.stderr.isatty():
        sys.stderr.write("[node] v3 加密，对方指纹 %s\n" % seal.fingerprint(peer_pub))

    if probe_only and detected:
        c.close()
        print("对方在线（%s，往返 %.2fs）" % (proto, el))
        return 0

    if probe_only:
        got, el, _b = send_and_wait(c, proto, token, peer_pub, cfg["PEER_IN"], cfg["PEER_OUT"], "true", wait)
        c.close()
        print(("对方在线（%s，往返 %.2fs）" % (proto, el)) if got is not None else "对方无应答")
        return 0 if got is not None else 2

    got, elapsed, bounce = send_and_wait(c, proto, token, peer_pub,
                                        cfg["PEER_IN"], cfg["PEER_OUT"], cmd, wait)
    c.close()

    if got is None:
        if bounce:
            print("(收到 %d 条回传但认证/解密失败：%s)" % (len(bounce), bounce[-1]))
            print("\n这不像是对方发的，或者途中被改过。先 --show 对一下双方指纹。")
        else:
            print("(超时，%.0fs 内未收到可解密回传)" % wait)
            print("\n按顺序查：\n"
                  "  1. 对方 --serve 还在不在（tail node.log 最后一行）\n"
                  "  2. 四个话题有没有填反（我的 PEER_IN 必须等于对方的 TOPIC_IN）\n"
                  "  3. TOKEN / broker / 端口 / TLS 是否一致\n"
                  "  4. 对方日志有没有「拒收（认证失败）」或「拒收（时间戳越界）」\n"
                  "  5. 是不是换了对方机器？--proto auto 重探，或 --trust 重新配对")
        print("\n[node] 往返 %.2fs（%s）" % (elapsed, proto))
        return 2

    print(got)
    print("\n[node] 往返 %.2fs（%s）" % (elapsed, proto))
    if got.startswith("RC=busy"):
        return 3
    if got.startswith("RC=0"):
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
