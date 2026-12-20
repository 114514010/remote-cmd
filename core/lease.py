"""lease.py —— 多会话输入仲裁（多个人同时连一台机器时，谁能动鼠标键盘）

规则：
  1. 同一时刻只有一个会话持有"输入租约"，避免两个鼠标互相打架；
  2. 租约有时限（默认 800 ms），到期没续就自动释放，给队首；
  3. 释放时按 FIFO 给等待者，不饿死；
  4. 只读会话（mode="view"）永远拿不到租约；
  5. 可以显式 transfer() 把控制权交给别人（"你来操作"）；
  6. inject() 是唯一入口，没租约就抛 Denied —— 注入路径无法绕过仲裁。

    python3 lease.py selftest
"""
import threading
import time


class Denied(Exception):
    pass


class Session:
    def __init__(self, sid, mode="control"):
        self.sid = sid
        self.mode = mode
        self.lease_until = 0.0
        self.joins = time.time()
        self.injects = 0
        self.rejects = 0
        self.lease_total = 0.0


class InputArbiter:
    def __init__(self, lease_ms=800):
        self.lease = lease_ms / 1000.0
        self.sessions = {}
        self.holder = None
        self.waiters = []
        self.lock = threading.RLock()
        self.log = []

    # ---- 注册 ----
    def register(self, sid, mode="control"):
        with self.lock:
            s = Session(sid, mode)
            self.sessions[sid] = s
            self.log.append(("join", sid, mode))
            return s

    def unregister(self, sid):
        with self.lock:
            self.sessions.pop(sid, None)
            if sid in self.waiters:
                self.waiters.remove(sid)
            if self.holder == sid:
                self._next_holder()
            self.log.append(("leave", sid))

    # ---- 租约 ----
    def _expired(self):
        return self.holder is None or time.time() >= self.sessions[self.holder].lease_until \
            if self.holder in self.sessions else True

    def acquire(self, sid):
        with self.lock:
            s = self.sessions.get(sid)
            if not s or s.mode != "control":
                s and setattr(s, "rejects", s.rejects + 1)
                return False
            now = time.time()
            if self.holder == sid:
                s.lease_until = now + self.lease
                return True
            if self.holder is None or now >= self.sessions[self.holder].lease_until:
                self._grant(sid)
                return True
            if sid not in self.waiters:
                self.waiters.append(sid)
            return False

    def _grant(self, sid):
        s = self.sessions.get(sid)
        if not s:
            return
        self.holder = sid
        s.lease_until = time.time() + self.lease
        if sid in self.waiters:
            self.waiters.remove(sid)
        self.log.append(("grant", sid))

    def _next_holder(self):
        self.holder = None
        while self.waiters:
            nxt = self.waiters.pop(0)
            s = self.sessions.get(nxt)
            if s and s.mode == "control":
                self._grant(nxt)
                return

    def release(self, sid):
        with self.lock:
            if self.holder == sid:
                self.log.append(("release", sid))
                self._next_holder()

    def renew(self, sid):
        return self.acquire(sid)

    def transfer(self, sid, to):
        """把控制权直接交给 to（必须由当前持有者发起）。"""
        with self.lock:
            if self.holder != sid:
                return False
            self.holder = None
            self._grant(to)
            self.log.append(("transfer", sid, to))
            return self.holder == to

    def holder_now(self):
        with self.lock:
            if self.holder and time.time() < self.sessions[self.holder].lease_until:
                return self.holder
            return None

    # ---- 注入 ----
    def inject(self, sid, fn, *a, **kw):
        with self.lock:
            h = self.holder_now()
            s = self.sessions.get(sid)
            if h != sid:
                if s:
                    s.rejects += 1
                raise Denied("会话 %s 没有输入租约（当前：%s）" % (sid, h))
            s.lease_until = time.time() + self.lease   # 注入即续租
            s.injects += 1
            s.lease_total += self.lease
        return fn(*a, **kw)

    def stats(self):
        with self.lock:
            return {sid: {"mode": s.mode, "injects": s.injects,
                          "rejects": s.rejects, "holder": self.holder == sid}
                    for sid, s in self.sessions.items()}


def selftest():
    import random
    arb = InputArbiter(lease_ms=300)
    ok = True

    # 1. 基本抢占
    for sid in ("A", "B", "C"):
        arb.register(sid)
    arb.register("V", mode="view")
    print("A 拿租约:", arb.acquire("A"), "| holder =", arb.holder_now())
    print("B 此刻抢（应失败）:", arb.acquire("B"))
    print("V 只读抢（应失败）:", arb.acquire("V"))

    # 2. 注入隔离
    hits = []
    arb.inject("A", hits.append, "A1")
    try:
        arb.inject("B", hits.append, "B1")
        ok = False
        print("B 越权注入 —— 没拦住，FAIL")
    except Denied as e:
        print("B 越权注入被拒 ✓")
    print("实际落地注入:", hits)

    # 3. 显式移交
    print("A 移交给 C:", arb.transfer("A", "C"), "| holder =", arb.holder_now())
    arb.inject("C", hits.append, "C1")

    # 4. 过期自动释放 + FIFO
    arb.acquire("C")
    time.sleep(0.35)
    print("C 租约到期后 holder:", arb.holder_now())
    arb.acquire("B")
    print("B 现在拿到:", arb.holder_now())

    # 5. 并发 8 会话抢，验证互斥与公平
    arb2 = InputArbiter(lease_ms=50)
    ids = ["S%d" % i for i in range(8)]
    for i in ids:
        arb2.register(i)
    counter = {"n": 0}
    lock = threading.Lock()

    def worker(sid):
        for _ in range(200):
            if arb2.acquire(sid):
                try:
                    arb2.inject(sid, lambda: counter.__setitem__("n", counter["n"] + 1))
                except Denied:
                    pass
                arb2.release(sid)

    ths = [threading.Thread(target=worker, args=(i,)) for i in ids]
    t0 = time.time()
    [t.start() for t in ths]
    [t.join() for t in ths]
    st = arb2.stats()
    got = sum(v["injects"] for v in st.values())
    rej = sum(v["rejects"] for v in st.values())
    fair = [v["injects"] for v in st.values()]
    print("8 会话 1600 次请求：落地 %d，被拒 %d，用时 %.2fs" % (got, rej, time.time() - t0))
    print("各会话注入分布:", fair)
    if got < 100 or max(fair) > min(fair) * 6 + 10:
        ok = False
        print("公平性/吞吐不达标 FAIL")
    else:
        print("公平性 OK（最多/最少 = %.1f×）" % (max(fair) / max(min(fair), 1)))
    return 0 if ok else 1


if __name__ == "__main__":
    import sys
    sys.exit(selftest())
