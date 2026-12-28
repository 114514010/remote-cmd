# remote-cmd v3 通道部署手册（给 AI 执行用）

> 目的：在一台**新的 Linux** 上部署一个**全新的被控端**，与旧设备互不相干。
> 本手册所有命令、链接、字段均在 Ubuntu 22.04 x86_64 实测通过（探活 0.87–2.03 s，实发命令回传正常）。
> 代码来源：GitHub `114514010/remote-cmd` 提交 **`8018059`** 的 `pad-side/` 与 `ctl-side/`。v4.5 起这两目录被删除，只能在历史提交里取。

---

## 0. 一页速览（照这个顺序做就行）

被控端（新机器）：

```sh
mkdir -p ~/rcpad && cd ~/rcpad
for f in chancfg.py mqtt_min.py seal.py server.py; do curl -fsSL -o "$f" "https://cdn.jsdelivr.net/gh/114514010/remote-cmd@8018059/pad-side/$f"; done
RC_CFG=$PWD/chan.cfg python3 server.py --setup      # 8 个提问，答案见 §4.2
RC_CFG=$PWD/chan.cfg setsid nohup python3 server.py > server.log 2>&1 < /dev/null &
tail -n 3 server.log                                 # 出现「已连上，等待命令」即就绪
```

控制端（另一台机器）：

```sh
mkdir -p ~/rcctl && cd ~/rcctl
for f in chancfg.py ctl.py mqtt_min.py seal.py; do curl -fsSL -o "$f" "https://cdn.jsdelivr.net/gh/114514010/remote-cmd@8018059/ctl-side/$f"; done
RC_CFG=$PWD/chan.cfg python3 ctl.py --setup         # 8 个提问，最后一个贴被控端 52 位配对码
RC_CFG=$PWD/chan.cfg python3 ctl.py --probe 20      # 期望：设备端在线（v3，往返 x.xxs）
RC_CFG=$PWD/chan.cfg python3 ctl.py 'uname -a' 30   # 拿被控端 stdout
```

---

## 1. 事实与约束（实测，不要按直觉改）

| 项 | 值 |
|---|---|
| 代码依赖 | **纯标准库**（base64/fcntl/hashlib/hmac/socket/ssl/subprocess…），无 pip 依赖，无 Python 版本要求（3.8+ 均可） |
| 传输 | 公共 MQTT。默认 `broker.emqx.io:1883`，`TLS=0`；正文 ChaCha20-Poly1305 加密，topic 与元数据明文 |
| 认证 | 两端共享同一 **32 位 hex 口令（TOKEN）** + 各自 X25519 静态密钥对；配对 = 交换 52 位配对码（即对方公钥） |
| 钉住（pin） | **只写在控制端**。被控端 `server.py --trust <码>` 不接受参数（实测会直接进服务模式，exit=124，配置不落盘），不需要钉 |
| 并发 | **单槽串行**：被控端在跑长任务时不回话，控制端表现为超时（exit=2），不是断线 |
| 回传上限 | `MAX_OUT=3300` 字节，超出截断。要拿长输出，自己先 `| tail -n` 或写文件再 `head` |
| 文件传输 | **无**。传文件靠 base64 分片拼接 |
| 命令超时 | `CMD_TIMEOUT=1800`（秒），时间窗 300 s（两端时钟差 >5 分钟会拒收） |
| 话题要求 | 必须含一段 **≥8 位随机串**，否则 setup 拒绝保存 |

---

## 2. 组件与角色

```
控制端 (ctl)  --publish-->  TOPIC_IN   -->  被控端 (server) 订阅、执行命令
控制端 (ctl)  <--subscribe-- TOPIC_OUT  <--  被控端 把 stdout 加密回传
            中转：MQTT broker（两端都主动出网，故都在 NAT 后面也能通）
```

- 控制端文件：`ctl.py` `chancfg.py` `mqtt_min.py` `seal.py` `chan.cfg`
- 被控端文件：`server.py` `chancfg.py` `mqtt_min.py` `seal.py` `chan.cfg`
- 三个公共文件两端完全相同（哈希一致）：`chancfg.py` `mqtt_min.py` `seal.py`

---

## 3. 全部下载链接（附尺寸与 sha256）

仓库：`114514010/remote-cmd`，提交 `8018059`。
把 `<M>` 换成下面任一镜像前缀，`<SIDE>` 换成 `pad-side` 或 `ctl-side`，`<FILE>` 换成文件名。

| 优先级 | 镜像前缀 `<M>` | 实测 |
|---|---|---|
| 1 | `https://cdn.jsdelivr.net/gh/114514010/remote-cmd@8018059` | 200，0.79 s |
| 2 | `https://fastly.jsdelivr.net/gh/114514010/remote-cmd@8018059` | 200，1.65 s |
| 3 | `https://gcore.jsdelivr.net/gh/114514010/remote-cmd@8018059` | 200，1.65 s |
| 4 | `https://raw.githubusercontent.com/114514010/remote-cmd/8018059` | 200，0.76 s（**部分国内网络会 `Recv failure: Connection reset`，故排最后**） |

拼装格式：`<M>/<SIDE>/<FILE>`

### 被控端（`pad-side/`）

| 文件 | 字节 | sha256 |
|---|---|---|
| `chancfg.py` | 13359 | `bd871daee3b5120568439ab758a8ac8083bb4c97f6f25fa106bc1b0b2582253b` |
| `mqtt_min.py` | 6419 | `8054b52f47f8f8f0f516f0557850122559ecad88df653cd0efe4c93235d7039c` |
| `seal.py` | 14235 | `4f50cf4e26a4b35b607a79cac06e6cfb86e284f042ee3c8c04c8a6b75ab664d5` |
| `server.py` | 12177 | `0f09ba10510774de26f82c953a56cf7e883384cad5d5b79679e8f7288c818f73` |

### 控制端（`ctl-side/`）

| 文件 | 字节 | sha256 |
|---|---|---|
| `chancfg.py` | 13359 | `bd871daee3b5120568439ab758a8ac8083bb4c97f6f25fa106bc1b0b2582253b` |
| `mqtt_min.py` | 6419 | `8054b52f47f8f8f0f516f0557850122559ecad88df653cd0efe4c93235d7039c` |
| `seal.py` | 14235 | `4f50cf4e26a4b35b607a79cac06e6cfb86e284f042ee3c8c04c8a6b75ab664d5` |
| `ctl.py` | 9860 | `2ff144100b05c466a95b6f682af67c428d4847c1f33fd5bc8fe20b8891a814b1` |

现成两条批量下载（镜像 1）：

```sh
# 被控端
for f in chancfg.py mqtt_min.py seal.py server.py; do curl -fsSL -o "$f" "https://cdn.jsdelivr.net/gh/114514010/remote-cmd@8018059/pad-side/$f"; done
# 控制端
for f in chancfg.py ctl.py mqtt_min.py seal.py; do curl -fsSL -o "$f" "https://cdn.jsdelivr.net/gh/114514010/remote-cmd@8018059/ctl-side/$f"; done
```

带镜像回退的写法（任一成功即跳出）：

```sh
for f in chancfg.py mqtt_min.py seal.py server.py; do
  for base in https://cdn.jsdelivr.net/gh/114514010/remote-cmd@8018059 \
              https://fastly.jsdelivr.net/gh/114514010/remote-cmd@8018059 \
              https://gcore.jsdelivr.net/gh/114514010/remote-cmd@8018059 \
              https://raw.githubusercontent.com/114514010/remote-cmd/8018059; do
    curl -fsSL --max-time 60 -o "$f" "$base/pad-side/$f" && { echo "ok $f <- $base"; break; }
  done
  [ -s "$f" ] || { echo "FAIL $f"; exit 1; }
done
```

下载后自检：`sha256sum *.py`，与上表逐行比对。

---

## 4. 被控端部署

### 4.1 手工版（4 步）

```sh
mkdir -p ~/rcpad && cd ~/rcpad
# 1) 放四个文件（见 §3）
# 2) 生成配置
RC_CFG=$PWD/chan.cfg python3 server.py --setup
# 3) 记下输出：本机指纹（8 位 hex）、配对码（52 位 A–Z/2–7，是公钥，可安全外发）
# 4) 起进程
RC_CFG=$PWD/chan.cfg setsid nohup python3 server.py > server.log 2>&1 < /dev/null &
```

### 4.2 setup 的 8 个提问（按此顺序，逐行喂）

| # | 提问关键字 | 填法 |
|---|---|---|
| 1 | `broker 域名` | **必填**，如 `broker.emqx.io`（本项留空会循环重问，最后报「输入中断，配置未保存」） |
| 2 | `端口 [1883]` | 回车 |
| 3 | `是否 TLS（0 否 / 1 是） [0]` | 回车（或 `1`，此时端口填 8883） |
| 4 | `命令话题` | `dev/<≥8 位随机串>/cmd`，例 `dev/a1b2c3d4e5f6/cmd` |
| 5 | `回传话题` | `dev/<同一随机串>/out` |
| 6 | `预共享口令（≥16 位；回车=随机 32 位）` | 回车（推荐自动生成） |
| 7 | `broker 用户名（回车＝不需要认证）` | 回车 |
| 8 | `兼容 v2 明文命令（1/0） [1]` | **填 `0`**（默认 1 会把命令正文暴露给 broker） |

非交互喂法（实测可用）：

```sh
printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
  "broker.emqx.io" "1883" "0" "dev/a1b2c3d4e5f6/cmd" "dev/a1b2c3d4e5f6/out" "" "" "0" \
  | RC_CFG=$PWD/chan.cfg python3 server.py --setup
```

### 4.3 配置字段（生成后的 `chan.cfg`，权限 600）

```
HOST=broker.emqx.io
PORT=1883
TLS=0
TOPIC_IN=dev/a1b2c3d4e5f6/cmd      # 被控端订阅它；控制端 publish
TOPIC_OUT=dev/a1b2c3d4e5f6/out     # 被控端 publish；控制端订阅
TOKEN=<32 位 hex>                  # 两端必须一字不差
STATIC_SK=<64 位 hex 私钥>          # 本机私钥，不外传、不进仓库
COMPAT_V2=0
CMD_TIMEOUT=1800
MAX_OUT=3300
```

注意：向导**不会**写 `PROTO=`；程序内部按 v3 处理，不必手加。

### 4.4 一键脚本

同目录 `pad-deploy.sh`：自动取四文件 → 生成全新独立身份（新话题、新口令、新密钥对）→ 打印指纹与配对码 → 可选 `--start` 起进程。
环境变量可覆盖：`BROKER PORT TLS BASE TOKEN COMPAT DIR CFG`。

```sh
sh pad-deploy.sh --start
```

**每台设备跑一次就是一套全新身份**，默认写 `~/remote-cmd-pad/chan.cfg`，绝不覆盖 `~/.config/remote-cmd/chan.cfg`（用 `RC_CFG` 指定路径）。

---

## 5. 控制端部署

### 5.1 setup 的 8 个提问

| # | 提问关键字 | 填法 |
|---|---|---|
| 1 | `broker 域名` | 与被控端**完全一致** |
| 2 | `端口` | 一致 |
| 3 | `是否 TLS` | 一致 |
| 4 | `命令话题` | 一致（`TOPIC_IN`） |
| 5 | `回传话题` | 一致（`TOPIC_OUT`） |
| 6 | `预共享口令` | **粘贴被控端那 32 位** |
| 7 | `broker 用户名` | 回车 |
| 8 | `粘贴设备端配对码` | 贴被控端 52 位码 → 输出 `对端指纹 xxxxxxxx（已钉住）`；回车则跳过，之后用 `--trust` 补 |

非交互喂法（实测可用）：

```sh
printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n' \
  "broker.emqx.io" "1883" "0" "dev/a1b2c3d4e5f6/cmd" "dev/a1b2c3d4e5f6/out" "<32位口令>" "" "<52位配对码>" \
  | RC_CFG=$PWD/chan.cfg python3 ctl.py --setup
```

补钉（跳过配对码时）：`RC_CFG=$PWD/chan.cfg python3 ctl.py --trust <52位码>`

### 5.2 常用命令

```sh
RC_CFG=$PWD/chan.cfg python3 ctl.py --show          # 看当前配置与两端指纹
RC_CFG=$PWD/chan.cfg python3 ctl.py --probe 20      # 探活：期望「设备端在线（v3，往返 x.xxs）」
RC_CFG=$PWD/chan.cfg python3 ctl.py 'uname -a; whoami' 30   # 执行命令，第二参是等待秒数
```

退出码：`0` 成功 ｜ `1` 远端返回非 0 ｜ `2` 超时（含被控端忙） ｜ `3` 忙 ｜ `4` 连接失败或未配对。

### 5.3 多台设备

一份 `chan.cfg` 只能对一台。管 N 台就准备 N 份 cfg（不同话题、不同口令、不同配对码），全用 `RC_CFG=<路径>` 切换。

---

## 6. 验收清单（三条命令，逐条过）

```sh
# 1 被控端就绪
tail -n 3 ~/rcpad/server.log        # 期望含「已连上，等待命令」
# 2 通道在线
RC_CFG=$PWD/chan.cfg python3 ctl.py --probe 20                    # 期望 exit 0、「设备端在线（v3…）」
# 3 命令往返
RC_CFG=$PWD/chan.cfg python3 ctl.py 'echo roundtrip-ok; date "+%F %T"' 25   # 期望 RC=0 且打印 roundtrip-ok
```

---

## 7. 故障对照表

| 现象 | 原因 | 修法 |
|---|---|---|
| 控制端 exit=2，反复超时，但 `--probe` 正常 | 被控端正在跑长任务（单槽串行） | 等它跑完；或缩短命令 |
| 控制端 exit=2 且 probe 也超时 | 被控端进程不在 / 已被杀 | `pgrep -f "server[.]py"`；重启进程 |
| 被控端日志 `拒收（无口令段）` | 控制端发的是旧 v4 帧 | 换回 `8018059` 的 `ctl-side/ctl.py` |
| 被控端日志 `拒收（认证失败）` | 两端 TOKEN 不同 | 使之一致 |
| 被控端日志 `拒收（时间戳越界）` | 两端时钟差 > 5 分钟 | 校时（ntp / `date -s`） |
| setup 说「话题必须含 ≥8 位随机串」 | 话题太规整 | 改 `dev/<12 位 hex>/cmd` |
| setup 说「输入中断，配置未保存」 | 首项 broker 被回车跳过 | 重跑，第 1 项填 broker 域名 |
| 输出被截断 | `MAX_OUT=3300` | 命令里先 `| tail -n 20`，或落盘再分段取 |
| 控制端 `--show` 显示对端未钉住 | setup 第 8 项回车跳过 | `ctl.py --trust <52 位码>` |

---

## 8. 安全红线

1. `COMPAT_V2=1` 时命令正文对 broker 明文可见 → **保持 0**。
2. `TLS=0` 时 topic 名、收发时间在公网可见（正文仍加密）→ 能开 TLS 就开（8883）。
3. `chan.cfg` 含 `STATIC_SK` 与 `TOKEN`：权限 600，**永不进仓库、永不截图、永不贴聊天**。
4. 52 位配对码是公钥，可公开传输。
5. 公共 broker 上，知道「口令 + 两个话题」的任何人都能发命令 → 口令别复用，话题随机串别用可猜的词。
6. 被控端等于把 shell 交出去：只部署在自己拥有、且能随时切断的机器上；生产机建议配系统级限制后再开。

---

## 9. 给 AI 的执行伪代码

```
输入：新被控端的 SSH/本地 shell 权限；控制端机器一份
1  选镜像：依次试 §3 四个前缀，取第一个 200 的
2  被控端：mkdir ~/rcpad → 下 4 文件 → sha256 比对 §3 表
3  生成 BASE=$(python3 -c 'import secrets;print(secrets.token_hex(6))')
   TOKEN=$(python3 -c 'import secrets;print(secrets.token_hex(16))')
4  按 §4.2 的 8 行喂 setup（COMPAT 固定 "0"）
5  从输出解析：本机指纹(8 hex)、配对码(52 位 [A-Z2-7])
6  起进程：setsid nohup python3 server.py，等日志出现「已连上，等待命令」
7  控制端：下 4 文件 → 按 §5.1 的 8 行喂 setup（第 6 行 TOKEN、第 8 行配对码）
8  验收：--probe 20 得 exit 0；再跑一条 echo，校验回传内容
9  失败按 §7 表逐条排；仍不通则记录：两端 cfg 的 HOST/PORT/TLS/TOPIC_IN/TOPIC_OUT/TOKEN
   是否逐字相同（口令不要打印明文，只比对长度与哈希）
```

---

## 10. 附：本手册验证记录

- 环境：Ubuntu 22.04.5 LTS x86_64，Python 3.x，纯标准库
- 下载：8 个文件全部 200，尺寸与 sha256 与 §3 一致；四个镜像均 200（raw 在部分国内网络会 reset，已排末位）
- 被控端 setup：8 行非交互喂法成功，生成 32 位口令、8 位指纹、52 位配对码
- 控制端 setup：同 8 行喂法成功，输出「对端指纹 xxxxxxxx（已钉住）」
- 端到端：`--probe` 0.87 s / 2.03 s；实发 `hostname; whoami; echo …` 与 `echo …; date` 均 RC=0 且回传正确
- 未验证：TLS=1（8883）路径、自建 broker、多设备并发压测
