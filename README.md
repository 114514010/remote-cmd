# remote-cmd

**在 NAT 后面的机器上跑命令，不用公网 IP、不用端口映射、不用装依赖。**

两端各跑一个小程序，都主动往外连同一个 MQTT broker。设备端订阅「命令话题」，收到口令正确的一条就 `bash -c` 跑掉，把结果发到「回传话题」；控制端发一条、按 RID 认领回传、打印往返耗时。

纯标准库，Python 3.7+，不装任何第三方包。

```
控制端 --publish----> [ broker: 命令话题 ] --subscribe----> 设备端
控制端 <--subscribe-- [ broker: 回传话题 ] <--publish---- 设备端
```

因为两端都是**往外连**，所以设备在 NAT 后面、没有公网 IP、公司防火墙只放行出站，都能用。

---

## 适合什么场景

| 场景 | 为什么合适 |
|---|---|
| 家里的树莓派 / NAS / 软路由，人在外面 | 没有公网 IP，也不值得为偶尔一条命令开 VPN |
| 手机 Termux、开发板 | 装不了也跑不动 sshd，但能跑 Python |
| 客户内网的一台机器，只放行出站 | 不需要任何入站端口 |
| 想给同事临时开个「跑一条命令」的口子 | 话题随机串 + 口令，用完删配置就断 |

不适合：长期运维、要传文件、要交互式 shell、要多人多权限。那些用 SSH / Tailscale。

---

## 包里有什么

```
pad-side/            设备端：谁听命令
  server.py          主程序：订阅 → 校验口令 → bash -c → 回传
  chancfg.py         通道配置：问一遍、存本地、以后直接读
  mqtt_min.py        极简 MQTT 客户端（纯标准库，支持 TLS 与用户名密码）
  使用说明.txt

ctl-side/            控制端：谁发命令
  ctl.py             主程序：发一条、等回传、打印往返耗时
  chancfg.py         与设备端字节完全相同
  mqtt_min.py        与设备端字节完全相同
  使用说明.txt
```

两端共用 `chancfg.py` 和 `mqtt_min.py`，改一处要同步另一处（仓库里两份始终一致）。

---

## 五分钟上手

### 第 0 步：准备一个 broker

MQTT broker 就是个转发消息的邮局，两端都连它，谁也不直接连谁。三种选择：

**A. 自建 mosquitto（推荐，最可控）**

```bash
docker run -d --name mqtt -p 1883:1883 eclipse-mosquitto:2 \
  sh -c 'echo "listener 1883\nallow_anonymous true" > /mosquitto/config/mosquitto.conf && mosquitto -c /mosquitto/config/mosquitto.conf'
```

公网暴露的话把 `1883` 换成 TLS 端口（`8883` + 证书），并在配置里关掉匿名：

```conf
listener 8883
allow_anonymous false
password_file /mosquitto/config/passwd
cafile   /mosquitto/config/ca.crt
certfile /mosquitto/config/server.crt
keyfile  /mosquitto/config/server.key
```

然后在向导里填 `TLS=1` 加上 `MQTT_USER` / `MQTT_PASS`。

**B. 公共测试 broker（只适合试水）**

`broker.emqx.io:1883`、`test.mosquitto.org:1883`，不用注册。缺点全世界都能连，**话题名必须带随机串**，而且明文传输，别拿来跑真东西。

**C. 云厂商 IoT 平台**：需要用户名密码，填进 `MQTT_USER` / `MQTT_PASS` 即可。

### 第 1 步：拿代码

```bash
git clone https://github.com/114514010/remote-cmd.git
cd remote-cmd
```

或者直接下载两个 zip（`pad-side` 给设备、`ctl-side` 给自己）。

### 第 2 步：配通道（两端各做一次）

设备端：

```bash
python3 pad-side/server.py --setup
```

控制端：

```bash
python3 ctl-side/ctl.py --setup
```

它会依次问：

| 项 | 怎么填 |
|---|---|
| broker 域名 | 第 0 步那个地址，或自建域名 |
| 端口 | 明文 1883，TLS 8883 |
| 是否 TLS | 公网一律 1；内网可以 0 |
| 命令话题 | 必须含一段 ≥8 位的随机串，例如 `rc/a3f19c7d2b/cmd` |
| 回传话题 | 再换一段随机串，例如 `rc/a3f19c7d2b/out` |
| 口令 | ≥16 位；直接回车会随机生成 32 位 |
| broker 用户名/密码 | 可选，匿名 broker 直接回车跳过 |

随机串生成：

```bash
python3 -c "import secrets;print(secrets.token_hex(6))"
```

**两端这八项必须完全一致**，否则发出去没人应答（而且因为「口令错不回话」，你看不到任何报错，只会超时）。

配好会写到 `~/.config/remote-cmd/chan.cfg`，权限 600：

```
HOST=mqtt.example.com
PORT=8883
TLS=1
TOPIC_IN=rc/a3f19c7d2b/cmd
TOPIC_OUT=rc/a3f19c7d2b/out
TOKEN=<32 位十六进制>
CMD_TIMEOUT=1800
MAX_OUT=3300
```

想换配置再跑一次 `--setup`：方括号里是当前值，**回车＝沿用**，只改要改的那项。看当前值（口令打码）用 `--show`。

### 第 3 步：把设备端跑起来

```bash
cd pad-side
setsid -f nohup python3 server.py >> server.log 2>&1 </dev/null
tail -f server.log
```

看到这行就成了：

```
[relay] 已连上，等待命令
```

后台跑时 stdin 是 `/dev/null`，所以**必须先 `--setup` 配好**，没配好会立刻退出并说明原因。

### 第 4 步：发命令

```bash
cd ctl-side
python3 ctl.py --probe                      # 先探活，8 秒内有回就在线
python3 ctl.py "uname -a"
python3 ctl.py "tail -50 /var/log/app.log" 120
```

输出长这样：

```
RC=0  0.42s
Linux raspberrypi 6.1.21-v8+ aarch64 GNU/Linux

[ctl] 往返 0.51s
```

第二个参数是等多少秒，不填就等到服务端的 `CMD_TIMEOUT`（默认 1800 秒）。

---

## 命令格式

| 方向 | 格式 | 说明 |
|---|---|---|
| 控制端 → 设备端 | `<TOKEN> <RID> <命令>` | RID 是 8 字节随机串，用来认领回传 |
| 设备端 → 控制端 | `@<RID> RC=... 输出` | `RC=` 后是退出码和耗时 |
| 设备端上线通告 | `@@relay 上线 <时间> pid=<pid>` | 不带 RID，控制端自动忽略 |

`ctl.py` 的退出码方便写脚本：

| 码 | 含义 |
|---|---|
| 0 | 收到回传且 RC=0 |
| 1 | 收到回传但 RC≠0（远端命令失败） |
| 2 | 超时 |
| 3 | 设备端忙（上一条还没跑完） |
| 4 | 连不上 broker / 订阅失败 |

---

## 安全模型：能防什么，不能防什么

三道门：

1. **话题随机串**：公共 broker 上任何人都能订阅，但猜不到 `rc/a3f19c7d2b/cmd`。
2. **口令校验**：每条命令带 32 位口令，用 `hmac.compare_digest` 常数时间比对，不对就丢、**一个字节都不回**。
3. **自建 broker + TLS**：到这一步，链路上没有第三方了。

**能防**：公共 broker 上的扫描者、碰巧连到同一个 broker 的陌生人。

**不能防**：

- broker 管理员——他能看到全部流量（TLS 能挡住）。
- 拿到 `chan.cfg` 的人——等于拿到这台机器的 shell。别提交、别截图、别贴聊天记录。
- `TLS=0` 时的链路窃听——口令和命令全是明文。
- 设备端那台机器上的其他本地用户——`chan.cfg` 是 600，但同账号下就是开放的。

**结论**：把它当「临时运维通道」，别当堡垒。真要用，自建 broker + `TLS=1` + 32 位随机口令 + 随机话题，三样都占上。

---

## 已知边界

- **单条独占**：设备端同一时刻只跑一条，第二条立刻收到 `RC=busy`，不排队不堆积。
- **离线不补发**：用的是 clean session，设备掉线期间的命令直接丢。这是故意的——持久会话会把旧命令在重连后重放执行，比丢一条危险得多。用 `--probe` 先确认在线。
- **回传上限 3300 字符**：超了会在开头标「输出已截断：共 N 字符，仅保留末尾 M 字符」，不静默砍。大文件不适合走这条路。
- **超时 1800 秒**：到点杀掉整个进程组（`start_new_session` + `killpg`），不会留孤儿进程。
- **没有权限隔离**：跑 `server.py` 的用户就是命令的执行者，`bash -c` 拿到就是整台机器的 shell。要隔离就单独开个低权限账号跑它。
- **没有命令白名单**：不做任何过滤，这是设计选择——有白名单就会有人以为它安全了。

---

## 排错

| 现象 | 原因 | 处理 |
|---|---|---|
| 一直「超时，未收到回传」 | 两端配置不一致 / 设备端没起 / 口令不同 | 按 `ctl.py` 打印的五条顺序查 |
| 设备端日志有「拒收（口令不符）」 | `TOKEN` 两端不一样 | 重跑 `--setup` 对齐 |
| 设备端日志有「拒收（缺 RID / 格式不对）」 | 用了旧版控制端（协议已变） | 两端一起换成同版本 |
| `已有实例在跑（锁 ...），退出` | 已经有一个 server.py 在跑 | 先停掉旧的；锁是 flock，进程死了自动释放 |
| `没有找到完整配置` | 后台启动但还没 `--setup` | 先前台跑一次 `--setup` |
| 跑了几分钟的命令回传丢了 | 老版本的已知问题（执行期间不发心跳，broker 90 秒踢人） | 用本仓库当前版本，已修 |
| `CONNACK rc=5` | broker 要认证 | 填 `MQTT_USER` / `MQTT_PASS` |

---

## 常见问题

**为什么不用 SSH？**
设备没有公网 IP 时，SSH 要么做端口映射、要么架跳板、要么装 Tailscale。这个工具只要求「能往外连一个 TCP 端口」，别的都不要。反过来，如果两端网络可控，SSH 更成熟，用 SSH。

**能传文件吗？**
不推荐。3300 字符上限，`base64` 分块也能凑合，但很难受。要传文件用 `scp`、`rclone` 或对象存储。

**多台设备怎么办？**
每台一套话题 + 口令，各自一份 `chan.cfg`（可用 `RC_CFG` 指定不同路径）。控制端想做多设备管理，把 `chan.cfg` 换着指过去就行。

**为什么用 MQTT 而不是 HTTP 轮询？**
轮询有延迟，长轮询要维护连接；MQTT 本身就是「一直连着、来了就推」，几十行就能实现，而且天然支持 TLS 和用户名密码。

**会不会被别人扫到？**
公共 broker 上话题名是可见的，所以随机串必须够长（≥8 位，建议 12 位十六进制）。口令不对时设备端不吐任何东西，扫描者除了「这个话题有人用」之外拿不到别的信息。真在意就用自建 broker。

---

## 版本说明

当前版本修掉了早期实现的几个坑，其中最关键的一个：**长命令执行期间不发心跳，broker 90 秒就断连，结果全丢**。现在命令跑在后台线程，主循环持续发 `PINGREQ`。

实测（公共 broker，同一台机器）：

| | 95 秒的命令 |
|---|---|
| 旧版 | 第 90 秒被踢，日志 `连接异常 ConnectionError('连接被关闭')`，回传丢失 |
| 当前版 | 往返 95.96 s，完整回传 |

其余修复：输出截断留痕、RID 对号（不再靠前缀猜）、并发回 `RC=busy`、`--setup` 可原地改、配置 0600 原子落盘、`--probe` 探活、退出码、broker 用户名密码、日志默认不记命令原文。

---

## License

MIT。见 [LICENSE](LICENSE)。

**再说一遍**：这东西给的是 shell，配错了就是把 shell 给全世界。自建 broker + TLS + 长口令，别省。
