"""console.py —— 启动选择 + 常驻控制台

两件事：

1) 启动前问两轮（可跳过）
   - 怎么跑：1 后台（daemon，命令行还给你）  2 前台常驻（看着它跑）
   - exec 三档：a 全放  b 命中危险先问  c 命中危险直接拒  0 不开
   没有终端时等 30 秒，超时按「后台 + 不开 exec」继续，绝不卡死自启。

2) 前台常驻时的控制台
   显示控制端发来的每条命令原文、执行输出、被拒记录；
   能三级暂停：
     pause 1  断掉当前会话（对端看到连接断开），仍接受新连接
     pause 2  全面冻结：不接新连接 + 断当前会话，直到 resume
     pause 3  只冻结输入和画面，连接保留，对端界面卡住
"""
import queue
import sys
import threading
import time

TTY_WAIT = 30.0


def is_tty():
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        return False


def _ask(prompt, options, default, timeout=TTY_WAIT, out=print):
    """给编号选一个。无终端或超时返回 default。options: {"1": "说明"}"""
    out(prompt)
    for k, v in options.items():
        out("  %s) %s" % (k, v))
    if not is_tty():
        out("[console] 当前没有终端，%d 秒后自动按默认「%s」继续（自启场景不会卡住）"
            % (int(timeout), options.get(default, default)))
        time.sleep(timeout)
        return default
    out("  （%d 秒内不选，自动按「%s」继续）" % (int(timeout), options.get(default, default)))
    end = time.time() + timeout
    tick = 0
    while time.time() < end:
        try:
            import select
            r, _, _ = select.select([sys.stdin], [], [], 0.5)
        except Exception:
            time.sleep(0.5)
            r = [sys.stdin]
        if r:
            line = sys.stdin.readline()
            if line == "":
                break
            s = line.strip().lower()
            if s in options:
                return s
            if s == "":
                return default
            out("  只认上面的编号（%s），再试一次" % "/".join(options))
        tick += 1
        if tick % 10 == 0:
            out("  …还剩 %d 秒" % int(end - time.time()))
    out("  超时，按「%s」继续" % options.get(default, default))
    return default


def ask_run_mode(port, timeout=TTY_WAIT, out=print):
    """返回 'daemon' 或 'console'。"""
    k = _ask(
        "[remote-cmd] 端口 %d 已就绪，怎么跑？" % port,
        {"1": "后台跑（daemon）：终端还给你，可以接着敲别的命令",
         "2": "前台常驻：在这里看着它跑，能看到控制端发来的命令和输出，也能随时暂停"},
        default="1", timeout=timeout, out=out)
    return "daemon" if k == "1" else "console"


def ask_exec_policy(timeout=TTY_WAIT, out=print):
    """返回 'off' / 'allow' / 'ask' / 'deny'。"""
    k = _ask(
        "[remote-cmd] 远程命令（exec 通道）怎么管？",
        {"a": "全放：任何命令都执行",
         "b": "打断：命中危险清单先挂住，等你在这里点头",
         "c": "全禁：命中危险清单直接拒",
         "0": "不开 exec 通道（只能看屏幕、用键鼠）"},
        default="0", timeout=timeout, out=out)
    return {"a": "allow", "b": "ask", "c": "deny"}.get(k, "off")


class Console:
    """常驻控制台。rdlink 的主循环每轮调一次 pump()。"""

    HELP = ("命令：\n"
            "  status          看当前状态\n"
            "  pause [1|2|3]   暂停：1 断当前会话 / 2 全面冻结 / 3 只冻结输入画面（默认 3）\n"
            "  resume          恢复\n"
            "  peers           看已授权设备\n"
            "  revoke <指纹>    当场撤销一台设备\n"
            "  audit [n]       看最近 n 条审计事件（默认 15）\n"
            "  exec <命令>     在这台机器上直接跑一条（同样过危险判定）\n"
            "  help            再看一遍\n"
            "  quit            停掉服务退出")

    def __init__(self, srv, out=print):
        self.srv = srv
        self.out = out
        self.inbox = queue.Queue()
        self._stop = False
        self._t = threading.Thread(target=self._reader, daemon=True)
        self._t.start()

    def _reader(self):
        while not self._stop:
            try:
                line = sys.stdin.readline()
            except Exception:
                return
            if line == "":
                return
            self.inbox.put(line.rstrip("\n"))

    def show(self, tag, text, indent="  "):
        lines = str(text).rstrip("\n").splitlines() or [""]
        self.out("%s%s %s" % ("", tag, lines[0]))
        for l in lines[1:]:
            self.out("%s%s" % (indent, l))

    def cmd(self, text, verdict=""):
        mark = {"run": "▶", "ask": "?", "deny": "✕", "off": "-"}.get(verdict, "▶")
        self.out("[%s] %s" % (mark, text))

    def out_of(self, text):
        self.show("[输出]", text)

    def err(self, text):
        self.show("[错误]", text)

    def denied(self, text, why):
        self.out("[✕] 拒绝：%s" % text)
        self.out("    %s" % why)

    def note(self, text):
        self.out("[·] %s" % text)

    # ---------------- 主循环每轮调一次
    def pump(self):
        while True:
            try:
                line = self.inbox.get_nowait()
            except queue.Empty:
                return
            self.handle(line)

    def handle(self, line):
        s = line.strip()
        low = s.lower()
        if not s or low in ("status", "s"):
            self.status()
            return
        if low.startswith("pause"):
            arg = s[5:].strip() or "3"
            if arg not in ("1", "2", "3"):
                self.out("  pause 只认 1 / 2 / 3")
                return
            self.srv.pause_level = int(arg)
            self.out("[‖] 已暂停到 %s 级：%s"
                     % (arg, {"1": "断当前会话，仍接新连接",
                              "2": "全面冻结，不接新连接",
                              "3": "只冻结输入和画面，连接保留"}[arg]))
            return
        if low.startswith("resume") or low in ("r",):
            self.srv.pause_level = 0
            self.out("[▶] 已恢复")
            return
        if low.startswith("peers"):
            self._peers()
            return
        if low.startswith("revoke"):
            self._revoke(s[6:].strip())
            return
        if low.startswith("audit"):
            n = s[5:].strip()
            self._audit(int(n) if n.isdigit() else 15)
            return
        if low.startswith("exec "):
            self._local_exec(s[5:].strip())
            return
        if low in ("help", "?", "h"):
            self.out(self.HELP)
            return
        if low in ("quit", "exit", "q"):
            self.out("[×] 收到 quit，停服务")
            self.srv.request_stop()
            return
        self.out("  不认识的命令：%s（help 看列表）" % s)

    def status(self):
        s = self.srv
        lv = getattr(s, "pause_level", 0)
        self.out("[状态] 端口 %d  暂停 %d 级%s  帧 %d  事件 %d  被拒 %d"
                 % (s.port, lv,
                    {0: "（正常）", 1: "（已断会话）", 2: "（全面冻结）",
                     3: "（只冻结输入画面）"}.get(lv, ""),
                    s.stats.get("frames", 0), s.stats.get("events", 0),
                    s.stats.get("denied", 0)))
        ep = getattr(s, "exec_policy", "off")
        self.out("  exec 档位 %s%s" % (ep, "" if ep != "off" else "（通道关闭）"))

    def _peers(self):
        try:
            import pairing
        except Exception as e:
            self.err("读不到 pairing：%r" % (e,))
            return
        rows = pairing.listing()
        self.out("[设备] %d 台" % len(rows))
        for it in rows:
            pub = it.get("pub") or it.get("id") or "?"
            self.out("  %-16s  %s" % (pub[:16], it.get("note") or ""))

    def _revoke(self, fp):
        if not fp:
            self.out("  用法：revoke <指纹前几位 或 设备 id>")
            return
        try:
            import pairing
            n = pairing.remove(fp)
        except Exception as e:
            self.err("撤销失败：%r" % (e,))
            return
        self.out("[设备] 撤销 %d 台（%s）" % (n, fp) if n else "  没找到匹配的：%s" % fp)

    def _audit(self, n):
        try:
            import audit
            rows = audit.read(n)
        except Exception as e:
            self.err("读审计失败：%r" % (e,))
            return
        self.out("[审计] 最近 %d 条" % len(rows))
        for r in rows:
            self.out("  %s  %-14s %-22s %s" % (
                time.strftime("%m-%d %H:%M:%S", time.localtime(r.get("ts") or 0)),
                r.get("event", ""), r.get("remote", ""),
                str(r.get("detail", ""))[:40]))

    def _local_exec(self, cmd):
        if not cmd:
            self.out("  用法：exec <命令>")
            return
        import execgate
        verdict, why = execgate.decide(cmd, getattr(self.srv, "exec_policy", "off"))
        self.cmd(cmd + "   （本机直接跑）", "run" if verdict in ("run", "ask") else verdict)
        if verdict == "deny":
            self.denied(cmd, why)
            return
        if verdict == "ask":
            ok = _ask("  这条命中危险模式（%s），真要在这台机器上跑？" % why,
                      {"y": "跑", "n": "不跑"}, default="n", timeout=20, out=self.out)
            if ok != "y":
                self.out("  已取消")
                return
        rc, out, errout = self.srv.run_local(cmd)
        self.out("  [退出码] %d" % rc)
        if out:
            self.out_of(out)
        if errout:
            self.err(errout)

    def stop(self):
        self._stop = True


def banner(port, policy):
    print("[remote-cmd] 前台常驻。按 help 看命令，Ctrl+C 或 quit 退出。")
    print("[remote-cmd] exec 档位：%s     危险清单：execgate 配置文件" % policy)


def run_simple(port, policy, out=print):
    """只用来自检/演示：给个最小可用的 Console 骨架，不接真服务。"""
    class _S:
        stats = {"frames": 0, "events": 0, "denied": 0}
        pause_level = 0
        exec_policy = policy

        def request_stop(self):
            self.stopped = True

    return Console(_S(), out=out)
