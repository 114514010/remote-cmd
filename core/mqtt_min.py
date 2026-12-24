#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mqtt_min.py —— 极简 MQTT 3.1.1 客户端（纯标准库，支持 TLS 与用户名密码）

只做我们要用的几件事：CONNECT / SUBSCRIBE / PUBLISH / PUBACK / PINGREQ。
"""
import hashlib
import hmac
import socket
import ssl
import struct
import time

MAX_REMAINING = 268435455  # MQTT 剩余长度上限（4 字节 varint）


def _utf8(s):
    b = s.encode("utf-8")
    return struct.pack("!H", len(b)) + b


def _varint(n):
    out = bytearray()
    while True:
        d = n % 128
        n //= 128
        if n:
            out.append(d | 0x80)
        else:
            out.append(d)
            break
    return bytes(out)


class MQTT:
    def __init__(self, host, port=8883, use_tls=True, client_id=None, keepalive=60,
                 username=None, password=None, clean=True, pin=None, ca_file=None):
        self.host = host
        self.port = port
        self.use_tls = use_tls
        self.client_id = client_id or ("rc-" + str(int(time.time() * 1000))[-8:])
        self.keepalive = keepalive
        self.username = username or None
        self.password = password or None
        self.clean = clean
        self.pin = (pin or "").replace(":", "").lower()   # 期望的证书 SHA256，空则只做常规校验
        self.ca_file = ca_file
        self.sock = None
        self.last_ping = 0
        self._pid = 0
        self._pending = []

    # ---------- 底层 ----------
    def connect(self, timeout=10):
        s = socket.create_connection((self.host, self.port), timeout)
        if self.use_tls:
            if self.ca_file:
                ctx = ssl.create_default_context(cafile=self.ca_file)
            else:
                ctx = ssl.create_default_context()
            # 默认就是 CERT_REQUIRED + 主机名校验。pin 是再加一道：
            # 系统 CA 被误签、或者企业中间设备塞了自签根，常规校验都会放行，
            # 而 pin 只认那一张证书。给了 pin 就一定验，验不过就断。
            s = ctx.wrap_socket(s, server_hostname=self.host)
            if self.pin:
                der = s.getpeercert(binary_form=True) or b""
                got = hashlib.sha256(der).hexdigest()
                if not hmac.compare_digest(got, self.pin):
                    try:
                        s.close()
                    except Exception:
                        pass
                    raise RuntimeError("broker 证书指纹不符：期望 %s，实际 %s"
                                       % (self.pin[:16] + "…", got[:16] + "…"))
        s.settimeout(timeout)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = s

        flags = 0x02 if self.clean else 0x00          # bit1 = clean session
        if self.username:
            flags |= 0x80                            # bit7 = username
        if self.password:
            flags |= 0x40                            # bit6 = password

        payload = _utf8(self.client_id)
        if self.username:
            payload += _utf8(self.username)
        if self.password:
            payload += _utf8(self.password)
        vh = _utf8("MQTT") + bytes([4, flags]) + struct.pack("!H", self.keepalive)
        body = vh + payload
        s.sendall(b"\x10" + _varint(len(body)) + body)

        t, data = self._recv_packet()
        if t != 0x20:
            raise RuntimeError("CONNACK 异常 0x%02x" % t)
        rc = data[1] if len(data) > 1 else 255
        if rc != 0:
            raise RuntimeError("CONNACK rc=%d" % rc)
        self.last_ping = time.time()
        return self

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("连接被关闭")
            buf += chunk
        return buf

    def _recv_packet(self):
        h = self._recv_exact(1)[0]
        mult, val, n = 1, 0, 0
        while True:
            b = self._recv_exact(1)[0]
            n += 1
            if n > 4:
                raise RuntimeError("剩余长度字段超过 4 字节，协议异常")
            val += (b & 0x7F) * mult
            if not (b & 0x80):
                break
            mult *= 128
        if val > MAX_REMAINING:
            raise RuntimeError("剩余长度越界：%d" % val)
        body = self._recv_exact(val) if val else b""
        return h, body

    def subscribe(self, topic, qos=0):
        self._pid += 1
        body = struct.pack("!H", self._pid) + _utf8(topic) + bytes([qos])
        self.sock.sendall(b"\x82" + _varint(len(body)) + body)
        deadline = time.time() + 15
        while time.time() < deadline:
            t, data = self._recv_packet()
            if t == 0x90:                 # SUBACK
                if len(data) >= 2 and data[-1] == 0x80:
                    raise RuntimeError("SUBSCRIBE 被 broker 拒绝：%s" % topic)
                return True
            if (t & 0xF0) == 0x30:        # 期间到达的 PUBLISH，先缓冲不丢
                self._pending.append((t, data))
        raise RuntimeError("等 SUBACK 超时")

    def publish(self, topic, payload, qos=0, retain=False):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        base = 0x30 | (0x01 if retain else 0x00) | ((qos & 0x03) << 1)
        if qos == 1:
            self._pid += 1
            body = _utf8(topic) + struct.pack("!H", self._pid) + payload
            self.sock.sendall(bytes([base]) + _varint(len(body)) + body)
            return self._pid
        body = _utf8(topic) + payload
        self.sock.sendall(bytes([base]) + _varint(len(body)) + body)
        return None

    def ping(self):
        if self.sock is None:
            raise ConnectionError("未连接")
        self.sock.sendall(b"\xc0\x00")
        self.last_ping = time.time()

    def maybe_ping(self):
        """到点就发 PINGREQ。执行长命令期间也要靠它保活。"""
        if time.time() - self.last_ping > max(20, self.keepalive // 2):
            self.ping()

    def poll(self, timeout=2.0, want_pid=False):
        """等一条消息，返回 (topic, payload[, pid]) 或 None。到点顺手发心跳。

        want_pid=True 时多返回一个 QoS1 的报文标识——QoS1 是「至少一次」，
        broker 重传会给同一个 pid，上层拿它去重，不然重复的 AEAD 帧会被
        当成序号错乱直接断链。
        """
        self.maybe_ping()
        if self._pending:
            t, data = self._pending.pop(0)
            return self._decode_publish(t, data, want_pid)
        self.sock.settimeout(timeout)
        try:
            t, data = self._recv_packet()
        except socket.timeout:
            return None
        if (t & 0xF0) == 0x30:
            return self._decode_publish(t, data, want_pid)
        return None

    def _decode_publish(self, t, data, want_pid=False):
        if len(data) < 2:
            return None
        tl = struct.unpack("!H", data[:2])[0]
        topic = data[2:2 + tl].decode("utf-8", "replace")
        rest = data[2 + tl:]
        qos = (t >> 1) & 0x03
        pid = None
        if qos == 1:
            if len(rest) < 2:
                return None
            pid = struct.unpack("!H", rest[:2])[0]
            rest = rest[2:]
            try:
                self.sock.sendall(b"\x40\x02" + struct.pack("!H", pid))  # PUBACK
            except Exception:
                pass
        return (topic, rest, pid) if want_pid else (topic, rest)

    def close(self):
        try:
            if self.sock:
                self.sock.sendall(b"\xe0\x00")
        except Exception:
            pass
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass
        self.sock = None
