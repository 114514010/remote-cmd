"""mqttlink.py —— 把现有 TCP 链路原样架到 MQTT 上

为什么是这个做法，而不是「重写一套 MQTT 版协议」：

core/rdlink.py 里握手、SPAKE2、ML-KEM、换钥、计数器 nonce、填桶、帧流、
输入事件——几千行，全建立在「一个能 recv/sendall 的双向字节流」上。
MQTT 是消息级的，两者模型不同。但我们不需要它相同：用一个 socketpair
当接缝，MQTT 收到的字节写进一端，rdlink 从另一端当普通 socket 读。
rdlink 一行都不用改，加密链路、握手、帧流全部原样复用。

    控制端                                   被控端
      MqttPipe                                 MqttPipe
       ├ 收: 订阅 s2c topic ──┐        ┌── 收: 订阅 c2s/<sid> topic
       ├ 发: 发布 c2s topic ──┤ broker ├── 发: 发布 s2c/<sid> topic
       └ socketpair.b ← 当 conn 用      └ socketpair.b ← 当 conn 用

topic 由口令派生，不同口令落在不同命名空间；派生用 HMAC 而不是直接
sha256(psk)，免得 topic 本身泄漏口令哈希、给离线爆破省事。

QoS 用 1（至少一次）而不是 0：丢一条 MQTT 消息 = 丢一整个带长度前缀的
AEAD 帧，虽然 FrameReader 能重新对齐，但握手包丢了就是连不上。
QoS1 会重复投递，所以这里按 pid 做滑动窗口去重——重复的帧喂进去
会被计数器 nonce 当序号错乱直接断链。
"""
import collections
import hashlib
import hmac
import json
import os
import socket
import threading
import time

import mqtt_min


class MqttLinkError(RuntimeError):
    """mqttlink 自己的错误类型。

    不 import rdlink 的 LinkError：rdlink 反过来 import mqttlink，会成环。
    rdlink 那边捕获时按 RuntimeError 处理（LinkError 也是它的子类）。
    """


DEFAULT_KEEPALIVE = 60
MAX_PAYLOAD = 200 * 1024        # 单条 MQTT 消息上限，超了拆包（帧最大 64KB，够用）


def room_of(psk, label=""):
    """由口令派生命名空间。topic 里出现的是这个，不是口令本身。

    取 16 字节（128 bit）不是 8 字节。room 会出现在 rc/<room>/knock 这个
    topic 上，而任何能 subscribe 的人都能看到它——也就是说 room 是公开的。
    8 字节等于把 HMAC(口令) 的前 64 bit 贴出去，弱口令在离线字典下可以直接
    拿它当 oracle 逐条比。128 bit 让这条路不可行，代价只是 topic 长 16 个字符。
    """
    d = hmac.new(psk.encode("utf-8"), b"rc4-mqtt-room" + label.encode(),
                 hashlib.sha256).digest()
    return d[:16].hex()


KNOCK_SKEW = 120          # 敲门时间戳允许的偏差（秒）
KNOCK_REUSE = 300         # 同一个 sid 多久之内不许重复敲门
KNOCK_BAD_MAX = 60        # 一个窗口内最多容忍多少条坏敲门
KNOCK_BAD_WINDOW = 60.0


def knock_mac(psk, sid, ts):
    """敲门凭证：证明敲门的人知道口令，而不是只知道 topic 名。

    没有它，任何人 subscribe 一下 rc/+/knock 就能拿到 room，然后每条假敲门
    都逼被控端去 broker 新开一条 TLS 连接。实测 21 条假敲门 = 21 条新连接，
    而且全在 accept 循环里串行做——合法控制端在这段时间连门都敲不进来。
    带的是 HMAC 不是口令本身，broker 上看到的只是 32 字节十六进制。
    """
    body = b"rc4-knock|" + sid.encode("utf-8", "replace") + b"|" + str(int(ts)).encode()
    return hmac.new(psk.encode("utf-8"), body, hashlib.sha256).hexdigest()


class MqttPipe:
    """长得像 socket 的东西，底下走 MQTT。直接丢给 rdlink 当 conn 用。"""

    def __init__(self, mqtt, sub_topic, pub_topic, qos=1, verbose=False):
        self.m = mqtt
        self.sub_topic = sub_topic
        self.pub_topic = pub_topic
        self.qos = qos
        self.verbose = verbose
        self.alive = True
        self._seen = collections.deque(maxlen=512)     # QoS1 去重窗口
        self._send_lock = threading.Lock()
        self._closed = threading.Event()
        self.a, self.b = socket.socketpair()
        self.a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
        self.b.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.m.subscribe(sub_topic, qos)
        self._rx = threading.Thread(target=self._recv_loop, daemon=True)
        self._rx.start()

    # ---------- 接收：MQTT → socketpair ----------
    def _recv_loop(self):
        while self.alive:
            try:
                msg = self.m.poll(2.0, want_pid=True)
            except Exception as e:
                # 自己是主动关的就不算异常，别在正常退出的路径上打噪音
                if self.alive and self.verbose:
                    print("[mqtt-pipe] 收停：%r" % (e,), flush=True)
                break
            if not msg:
                continue
            _topic, payload, pid = msg
            if pid is not None:
                if pid in self._seen:
                    continue            # broker 重传，丢掉
                self._seen.append(pid)
            if not payload:
                continue
            try:
                self.a.sendall(payload)
            except OSError:
                break
        self._shutdown()

    def _shutdown(self):
        self.alive = False
        self._closed.set()
        for s in (self.a, self.b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

    # ---------- 发送：socketpair 那头由 rdlink 写？不，rdlink 直接调 sendall ----------
    def sendall(self, data):
        """rdlink 每一帧调一次。一次 sendall = 一条 MQTT 消息。"""
        if not self.alive:
            raise OSError("MQTT 管道已关闭")
        with self._send_lock:
            self.m.publish(self.pub_topic, data, self.qos)

    # ---------- socket 兼容 ----------
    def recv(self, n):
        return self.b.recv(n)

    def fileno(self):
        return self.b.fileno()

    def settimeout(self, t):
        self.b.settimeout(t)

    def gettimeout(self):
        return self.b.gettimeout()

    def shutdown(self, how=socket.SHUT_RDWR):
        self._shutdown()
        try:
            self.b.shutdown(how)
        except Exception:
            pass

    def close(self):
        self.alive = False
        self._closed.set()
        for s in (self.a, self.b):
            try:
                s.close()
            except Exception:
                pass
        try:
            self.m.close()
        except Exception:
            pass


def make_mqtt(host, port=8883, use_tls=True, user=None, pwd=None,
              client_id=None, keepalive=DEFAULT_KEEPALIVE, timeout=15,
              pin=None, ca_file=None):
    return mqtt_min.MQTT(host, port, use_tls=use_tls, client_id=client_id,
                         keepalive=keepalive, username=user,
                         password=pwd, clean=True,
                         pin=pin, ca_file=ca_file).connect(timeout)


class MqttListener:
    """服务端用：不用 listen 端口，改成等控制端在 MQTT 上「敲门」。

    敲门 = 控制端往 <room>/knock 发一条 {"sid": 随机串}。
    收到就为这个 sid 建一条 Pipe，把它当 accept() 出来的连接交回去。
    """

    def __init__(self, mqtt, room, verbose=True, broker_cfg=None, psk=None):
        """broker_cfg=(host, port, tls, user, pwd, pin, ca)：每条管道新开一条连接。

        为什么必须新开：mqtt_min 的 MQTT 对象是单 socket 单读者。同一个对象
        上如果有两个线程各自 poll，PUBLISH 会被随机一方吃掉——敲门线程
        抢走握手包、管道线程抢走敲门，两边都超时。所以监听一条连接，
        每条管道一条自己的连接。

        psk：敲门凭证的密钥，必填。psk=None 直接报错——这个口子以前是
        「不给就不校验」，等于任何人在 broker 上都能敲开你的门，而且一声
        不响。要跑无认证的测试请显式传一个哨兵口令（比如 "test-only"）。
        """
        if psk is None:
            raise MqttLinkError("MqttListener 需要 psk：敲门凭证靠它验，"
                                "psk=None 等于不设防")
        self.m = mqtt
        self.room = room
        self.verbose = verbose
        self.broker_cfg = broker_cfg
        self.psk = psk
        self._seen = {}          # sid -> 首次敲门时间
        self._bad = 0            # 当前窗口内的坏敲门数
        self._bad_t0 = time.time()
        self.knock_topic = "rc/%s/knock" % room
        self.m.subscribe(self.knock_topic, 1)

    def _log(self, *a):
        if self.verbose:
            print("[mqtt-listen]", *a, flush=True)

    def _bad_knock(self, why):
        """坏敲门。限速只针对「知道 topic 但敲门不对」的那一类——
        口令持有者不会走到这里，所以不会误伤正常用户。"""
        now = time.time()
        if now - self._bad_t0 > KNOCK_BAD_WINDOW:
            self._bad, self._bad_t0 = 0, now
        self._bad += 1
        if self._bad > KNOCK_BAD_MAX:
            time.sleep(0.5)          # 让出 CPU，别跟着空转
            self._bad, self._bad_t0 = 0, time.time()
        if self.verbose and self._bad <= 3:
            self._log("敲门被拒：%s" % why)
        return None

    def _check_knock(self, payload):
        """验一条敲门。通过返回 sid，不通过返回 None。

        顺序是有意的：先做零成本的格式检查，再把最贵的 HMAC 放最后。
        口令不对的人在这里被挡掉，一条 broker 连接都不会建。
        """
        try:
            j = json.loads(payload.decode("utf-8"))
            sid = j["sid"]
        except Exception:
            return self._bad_knock("不是合法 JSON 或缺 sid")
        if not isinstance(sid, str) or not (4 <= len(sid) <= 32):
            return self._bad_knock("sid 长度不对")
        if not any(ch in "0123456789abcdef" for ch in sid) or len(set(sid)) < 4:
            return self._bad_knock("sid 不像随机串")
        if self.psk is None:
            # 默认不安全的口子不能留。psk=None 意味着「不校验敲门」，
            # 任何新入口（脚本、别的平台前端）忘了传就裸奔，而且一声不响。
            # 要跑无认证的测试，显式传一个哨兵口令，别用 None 表达这个意思。
            raise MqttLinkError("MqttListener 需要 psk：敲门凭证靠它验，"
                                "psk=None 等于不设防")
        try:
            ts = int(j["t"])
            mac = str(j["h"])
        except Exception:
            return self._bad_knock("缺时间戳或凭证")
        now = time.time()
        if abs(now - ts) > KNOCK_SKEW:
            return self._bad_knock("时间戳超窗（%+.0fs）" % (now - ts))
        want = knock_mac(self.psk, sid, ts)
        if not hmac.compare_digest(mac, want):
            return self._bad_knock("凭证不符")
        # 到点回收，别让这张表无限长
        for k in [k for k, v in self._seen.items() if now - v > KNOCK_REUSE]:
            del self._seen[k]
        if sid in self._seen:
            return self._bad_knock("同一 sid 在 %d 秒内重复敲门" % KNOCK_REUSE)
        self._seen[sid] = now
        return sid

    def accept(self, timeout=None):
        """等一个敲门，返回 (pipe, ('mqtt', sid))。"""
        deadline = None if timeout is None else time.time() + timeout
        while True:
            if deadline is not None and time.time() >= deadline:
                return None, None
            msg = self.m.poll(2.0)
            if not msg:
                continue
            _t, payload = msg
            sid = self._check_knock(payload)
            if sid is None:
                continue
            self._log("控制端敲门 sid=%s，建管道" % sid)
            pm = self.m
            if self.broker_cfg:
                host, port, tls, user, pwd = self.broker_cfg[:5]
                pin = self.broker_cfg[5] if len(self.broker_cfg) > 5 else None
                ca = self.broker_cfg[6] if len(self.broker_cfg) > 6 else None
                pm = make_mqtt(host, port, use_tls=tls, user=user, pwd=pwd,
                               timeout=15, pin=pin, ca_file=ca)
            pipe = MqttPipe(pm,
                            "rc/%s/c2s/%s" % (self.room, sid),
                            "rc/%s/s2c/%s" % (self.room, sid),
                            qos=1, verbose=self.verbose)
            # 告诉控制端「我这边订阅好了」。控制端在发握手包之前必须等到
            # 这一条：它的握手包是在 connect() 里立刻发的，如果服务端的
            # subscribe 还没在 broker 落地，包就丢了，双方各等各的到超时。
            try:
                pm.publish("rc/%s/s2c/%s" % (self.room, sid), b"", 1)
            except Exception:
                pass
            return pipe, ("mqtt", sid)

    def close(self):
        try:
            self.m.close()
        except Exception:
            pass


class MqttConnector:
    """控制端用：敲门，然后拿到一条 Pipe。"""

    def __init__(self, mqtt, room, verbose=False, psk=None):
        self.m = mqtt
        self.room = room
        self.verbose = verbose
        self.psk = psk

    def connect(self, timeout=15):
        sid = os.urandom(8).hex()
        knock = "rc/%s/knock" % self.room
        # 先订阅自己的 s2c 再敲门：反过来的话，服务端可能在订阅生效前
        # 就把第一波字节发出来，那几帧就丢了。
        sub_topic = "rc/%s/s2c/%s" % (self.room, sid)
        pub_topic = "rc/%s/c2s/%s" % (self.room, sid)
        self.m.subscribe(sub_topic, 1)
        body = {"sid": sid}
        if self.psk:
            ts = int(time.time())
            body["t"] = ts
            body["h"] = knock_mac(self.psk, sid, ts)
        self.m.publish(knock, json.dumps(body), 1)
        if self.verbose:
            print("[mqtt-conn] 敲门 sid=%s topic=%s" % (sid, sub_topic), flush=True)
        # 等服务端回一条空的 ready 再交管。这一条之前不能用 MqttPipe 收，
        # 否则 ready 会被当成字节流写进 socketpair，污染握手。
        deadline = time.time() + timeout
        got = False
        while time.time() < deadline:
            msg = self.m.poll(2.0)
            if msg is not None:
                got = True
                break
        if not got:
            raise TimeoutError("等服务端 ready 超时（broker 上没收到回执）")
        if self.verbose:
            print("[mqtt-conn] 收到 ready，接管管道", flush=True)
        return MqttPipe(self.m, sub_topic, pub_topic, qos=1, verbose=self.verbose)
