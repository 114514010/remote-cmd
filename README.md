# remote-cmd v6.2

三端（Windows / Linux / Android）远程控制：命令行 + 远程桌面互控。
**只用于你本人拥有的设备之间互控。** 给别人的机器装不在授权范围内。
**每端一个包，包里只有自己的后端和共用内核。**

这一版动的是安全边界：新增**配对授权**（口令不再是控制权的充分条件）、
凭据按端隔离、VNC 层非本机绑定强制 TLS。
开机自启仍然**强制可见**，没有静默模式。

## 仓库结构（源码在这里，不在 zip 里）

```
core/        framed.py   帧线格式 + PNG 编解码（零平台依赖）
             seal.py      X25519 / ChaCha20-Poly1305 / HKDF / HMAC + ReplayGuard
             rdlink.py    加密桌面协议
             filex.py     加密文件传输      lease.py  多会话输入仲裁
             gui_pro.py   图形客户端（三端通用，Tk）
             pairing.py   配对授权（设备身份 + 授权表 + 6 位码）
             audit.py     审计日志（谁/何时/从哪/做了什么/多久）
             autostart.py 开机自启注册（三端统一）
             notice.py    “必须看得见”闸口（serve 入口都过它）
linux/       x11screen x11shm x11input x11monitors vnc_server vnc_client vnc_probe
             clip audio memo_core rdself gui_tk linux_tray
windows/     win_screen（GDI） win_input（SendInput） win_agent win_tray
android/     android_agent
docs/        SECURITY.txt  LINUX.txt  WINDOWS.txt  ANDROID.txt
tools/       pack.py       按端打 zip（CI 用同一份）
```

历史存档目录已经移出公开仓，全新 clone 里不存在能直接运行的旧通道入口。

## 打包

```bash
python3 tools/pack.py       # → dist/remote-cmd-{linux,windows,android}.zip + dist/run-*
sha256sum dist/*.zip        # → dist/SHA256SUMS
```

CI（`.github/workflows/build.yml`）在每次 push 时跑同一条命令，产物是 artifact `remote-cmd-packages`，
里面就是三个 zip 和 `SHA256SUMS`。**校验和请从 Actions artifact 或本地自己跑一遍取，别只信 README 里的数字。**

| 包 | 文件数 | 内容 |
|---|---|---|
| linux | 23 | core 9 + linux 14 |
| windows | 13 | core 9 + windows 4（不含 x11screen）|
| android | 10 | core 8 + android 1（不含 x11screen / gui_pro / 托盘）|

## 审计修复对照（v4.4）

| 编号 | 问题 | 处置 |
|---|---|---|
| R-1 | v4 实码只在 zip 里，md5 不构成凭据 | **源码全量入库**（本仓库 core/linux/windows/android），CI 出包 + SHA256SUMS |
| R-2 | 口令走 argv，ps 可见 | `--token-file` / `--token-stdin`；`--token` 保留但启动时告警。**三端已全部改完** |
| R-3 | `_mask` 露 12/32 位 | 只露前 4 位，另给 `sha256:` 8 位指纹 |
| R-4 | v3 三份文件两份副本 | 收进 `legacy/v3/` 单一副本 |
| R-5 | X25519 不查全零共享值 | `x25519()` 出参全零直接抛（RFC 7748 §6.1），三处引用同一份 |
| R-6 | TLS 默认 0 | 默认 `TLS=1`，端口跟到 8883 |
| R-7 | 旧通道单包曾达 256 MB | 降到 1 MB |
| R-8 | STATIC_SK 明文存 | 保持 0600（已声明），`show` 不再露任何私钥前缀 |
| R-9 | 重放表各调用方各管一份 | 下沉成 `seal.ReplayGuard`，server 改为 check/remember |
| R-10 | 纯 Python 椭圆曲线慢 | 未改（可选，见下） |
| R-11 | compat 只在首条告警 | **每条 v2 明文都告警**并带序号 |
| R-12 | 话题名 8 位就算强 | 提到 16 位 + 字符类熵判定，`a/12345678` 被拒 |
| R-13 | `_mask` 同源问题 | 一并改掉 |
| R-14 | `ctl.py` 模块级 `sys.exit` | 加 `if __name__ == "__main__":` |
| R-15 | 根目录 `node.py` 与 v4 结构不符 | 移进 `legacy/v3/` |
| R-16 | 两份 README 重叠 | 删掉 `v4/README.md`，只留根这一份 + `docs/` 三份分端说明 |
| R-17 | VNC 非本机绑定等于裸奔 | 非本机绑定**强制口令**（`--token-file`），本机绑定行为不变 |
| R-18 | 三个包各带一份旧通道，攻击面取并集 | 旧通道整体移出公开仓，包里不再包含 |
| RC-1 | 进程重启后 5 分钟内可原样重放 | **重放表落盘**（`~/.config/remote-cmd/seen-<topic>.jsonl`，0600，启动载入 2×skew 内），实测重启后仍拦得住 |
| RC-2 | `--compat` 下 v2 明文可执行 | 每条都告警；README 这里加粗：**兼容模式是临时的，用完立刻关** |
| RC-3 | `ctl` 守卫 / `_mask` / 示例配对码 | 三条都改；文档里那枚 52 位配对码已作废，统一写 `<你的配对码>` |

R-10（换 `cryptography`）没做：单次握手 ms 级够用，换库会引入第三方依赖，
和"不装任何 pip 包"的设计冲突。真要批量文件同步时再单独评估。

## 实测（1920×1080，Xvfb）

| 项 | 结果 |
|---|---|
| gui_pro 端到端（1:2 动画桌面） | 30 fps / 10.7 KB/s |
| 静止帧 | 11 B / 0.00 ms |
| 局部变化帧 | 517 B / 3.30 ms |
| 首帧全量（510 块） | 34,156 B / 60.23 ms |
| 加密握手 | 8–11 ms |
| 文件传输 | 720 KB/s，5 MB sha256 一致 |
| 输入仲裁 | 8 会话 1600 次，20 ms 全落地，均分 200/200 |
| v3 重放（重启后） | 拦住（RC-1 修复后实测） |
| X25519 低阶点公钥 | 拒绝（R-5 修复后实测） |
| 桌面通道回归 | 6.1 s / 98 帧 / 16.1 fps / 抽样 0 处不一致 |

## 快速开始

```bash
# 口令别写进 argv
printf '%s' '你的口令' > ~/.rc-token && chmod 600 ~/.rc-token

python3 rdlink.py serve --port 7950 --fps 30 --damage --token-file ~/.rc-token
python3 gui_pro.py --port 7950 --token-file ~/.rc-token
python3 vnc_server.py --port 5901                 # 只绑本机；要外网请套 SSH 隧道
```

各端细节见 `docs/LINUX.txt` / `docs/WINDOWS.txt` / `docs/ANDROID.txt`。

## 开机自启 + 强制可见（v4.5）

远程控制**不允许静默驻留**。自启动和"用户看得见"绑在一起，拆不开。

### 注册自启

```bash
python3 autostart.py install --script ./rdlink.py --port 7901 --token-file ~/.config/remote-cmd/token
python3 autostart.py status      # 看装没装、装在哪
python3 autostart.py show        # 打印将被执行的完整命令
python3 autostart.py remove      # 撤掉
```

落盘位置：

| 平台 | 位置 | 依赖 |
|---|---|---|
| Linux | `~/.config/autostart/remote-cmd.desktop` | XDG autostart，桌面环境原生支持 |
| Windows | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | 系统原生，不用管理员 |
| Android/Termux | `~/.termux/boot/remote-cmd.sh` | 需要装 Termux:Boot 插件 |

Windows 下会自动挑 `pythonw.exe`，开机不会闪黑框。

### 起不来就不许跑

`autostart.py` 生成的命令里**强制带 `--notice`**。想加 `--no-notice` 会被直接拒绝：

```
[拒绝] 不加 --notice 就是静默驻留。远程控制不能静默，去掉 --no-notice。
退出码 2
```

### 三档提示

| `--notice` | 没图形界面时 | 有图形界面但托盘起不来 |
|---|---|---|
| `on`（默认） | 打警告，继续跑 | **退出码 3，拒绝启动** |
| `off` | 打警告 + 留痕，继续跑 | 同上，静默 |
| `strict` | **退出码 3** | **退出码 3** |

### 看得见什么

- **Linux**：右下角 196×42 常驻小条（绿点 + `远程控制 已开启` + 地址端口），上方 3.5 秒淡出的 toast。点小条弹菜单：状态 / 对端地址 / 停止远程控制 / 只关提示条 / 退出但服务继续跑。
- **Windows**：托盘图标 + 立刻一个气泡（`远程控制已开启` + 端口 + 怎么停），右键菜单同上。
- **Android**：`termux-notification --ongoing --priority high` 常驻通知栏，下拉可见，能直接看端口。

不依赖 `notify-send` / dbus —— 容器和精简桌面上那些经常没有，弹不出就等于静默。Linux 端直接用 Tk 画在屏幕上，Windows 端直接 `Shell_NotifyIcon`，都不引第三方包。

### 实测

```
[notice] Linux 托盘已拉起（右下角提示条 + 3.5 秒 toast）
[desk-srv] 监听 127.0.0.1:7961  1280x800  fps=8.0 quality=light  抓屏=XShm
```

抓屏采样验证：托盘底 `(18,22,28)` = `#12161c`、文字 `(136,150,171)` = `#8896ab`、toast 底 `(27,34,48)` = `#1b2230`，全部按设计色值落在屏幕上，不是空窗口。

无 DISPLAY 时如实说：

```
[notice] 当前环境没有图形界面（无 DISPLAY / 无 termux-notification），弹不出提示，等于无人可见。
[notice] 这台机器弹不出提示，继续跑（无人可见）；要严格禁止静默请用 --notice strict
```

## 配对授权（v4.6 / M1）

口令只管「能不能连上来」。能不能操作这台机器，由配对决定：

1. 被控端起服务，控制端第一次连 —— 被控端本机打出 6 位配对码
2. 控制端输入这 6 位码
3. 通过后写进 `~/.config/remote-cmd/peers.json`，下次直接连

只持正确口令、没配对的控制端会被拒在配对阶段，本地日志与审计各留一条记录。
撤销一条配对：`python3 pairing.py remove <id>`，立刻生效，不用重启服务。
完整模型见 [docs/SECURITY.txt](docs/SECURITY.txt)。

## 抗量子（ML-KEM-768）

会话密钥 = HKDF(X25519 共享值 + ML-KEM-768 共享值 + SPAKE2 会话密钥)。

口令用 SPAKE2（`core/spake2.py`，基于 `core/edw.py` 的 Ed25519 点运算，
RFC 8032 向量全过）零知识地混进去：链路上没有任何口令的哈希，
抓到握手包也做不了离线字典攻击；口令错时被控端日志明确写「口令不对」。
攻击者要破必须同时破掉椭圆曲线离散对数和格问题，一条倒了另一条还在。
实现在 `core/mlkem.py`（纯 Python，零依赖，FIPS 203），正确性由
`tools/check_mlkem.py` 与 kyber_py 做 100 轮双向互操作验证。
换钥时也会重跑一次，抗量子覆盖整个会话而不是只有开头。

## 运行身份（不用 root）

`python3 svcmode.py install` 把被控端装成当前用户的 systemd 服务：
`NoNewPrivileges=yes` 内核层封死 sudo/su/pkexec（exec 通道同进程树，一并失效），
`ProtectSystem=strict` + `ProtectHome=read-only` 只放行 `~/.config/remote-cmd`，
`CapabilityBoundingSet=` 清空。root 下会拒绝安装。细节见 `docs/SECURITY.txt` 第九节。

## 协议版本（v5.0 起不兼容旧版）

密钥协商升级为「随机盐(32) + 口令 SHA256 混合 + 双向密钥分离」，握手包从 68 字节变 100 字节。
**三端必须同版本**，混版本连不上——服务端日志会写「握手包长 x，只认 100」。
细节见 `docs/SECURITY.txt` 第八节。

## 远程命令 + 常驻控制台

`serve` 起来先问你怎么跑（没有终端就等 30 秒，自动按后台走，绝不卡住自启）：

```
1) 后台跑（daemon）—— 转后台，终端还给你，可以接着敲别的命令
2) 前台常驻 —— 在这里看着它跑，能看到控制端发来的每条命令和输出，也能随时掐住它
```

选 2 之后是常驻控制台：

| 命令 | 作用 |
|---|---|
| `status` | 端口 / 暂停级别 / 帧数 / 被拒数 |
| `pause [1\|2\|3]` | 1 断当前会话；2 全面冻结（连新连接也不接）；3 只冻结输入画面，连接保留 |
| `resume` | 恢复 |
| `peers` | 已授权设备 |
| `revoke <指纹>` | 当场撤销一台 |
| `audit [n]` | 最近 n 条审计事件 |
| `exec <命令>` | 在本机直接跑一条（同样过危险判定） |
| `quit` | 停服务退出 |

远程命令（exec 通道）**默认关**，要显式开：

```
--exec deny    命中危险清单直接拒（建议从这个开始）
--exec ask     命中危险清单先问，15 秒没人答就拒
--exec allow   全放
```

危险清单在 `~/.config/remote-cmd/deny.txt`（Windows 走 `%APPDATA%\remote-cmd\`），
一行一个正则，首次启动自动生成。加、删、注释都行，改完不用重启。

控制端：

```bash
python3 rdlink.py client --host 1.2.3.4 --port 7901 --token-stdin \
    --exec "systemctl status nginx"
```

退出码、stdout、stderr 会分开回显；被拒时打印拒绝原因，退出码 4。

## 走 MQTT（TCP 直连不通的时候）

家用宽带、公司 NAT、只有出站 443 能动的地方，TCP 直连是打不通的。
加 `--broker` 就不开端口了，两端都主动连 broker，在它上面汇合：

```bash
# 被控端
python3 rdlink.py serve --broker broker.emqx.io --broker-port 1883 --no-broker-tls \
    --fps 20 --token-file ~/.rc-token

# 控制端（填同一个 broker、同一个口令）
python3 rdlink.py client --broker broker.emqx.io --broker-port 1883 --no-broker-tls \
    --token-stdin --exec "systemctl status nginx"
```

默认 `--broker-port 8883` 且走 TLS；明文 1883 要显式写 `--no-broker-tls`。
broker 要账号就给 `--mqtt-user`，密码走 `--mqtt-pass-file`（别用 `--mqtt-pass`，
它会进 `ps`）。

**这不是另一套协议。** MQTT 上面跑的仍然是完整的加密链路：SPAKE2 口令协商、
ML-KEM-768 抗量子、双向密钥分离、计数器 nonce、填桶、换钥、帧流、输入事件、
exec 通道，一行没改。做法是在两端各架一个 `socketpair` 当接缝，MQTT 收到的
字节写进一端，`rdlink` 从另一端当普通 socket 读（`core/mqttlink.py`）。

```
控制端                                    被控端
  MqttPipe                                  MqttPipe
   ├ 订阅 rc/<room>/s2c/<sid>    ┌─ broker ─┐  订阅 rc/<room>/c2s/<sid>
   ├ 发布 rc/<room>/c2s/<sid>    └──────────┘  发布 rc/<room>/s2c/<sid>
   └ socketpair.b ← 当 conn 用                └ socketpair.b ← 当 conn 用
```

`<room>` 不是口令本身，是 `HMAC-SHA256(口令, "rc4-mqtt-room")[:8]` 的十六进制。
不同口令落在不同命名空间，topic 泄漏也推不出口令。控制端先往
`rc/<room>/knock` 发一条 `{"sid": ...}` 敲门，被控端收到才为这个 sid 建管道，
建好后回一条空的 ready，控制端等到 ready 才发握手包——顺序反了就会两边
各等各的到超时。

三条要注意的：

1. **QoS 用 1，不是 0。** 丢一条 MQTT 消息 = 丢一整个带长度前缀的 AEAD 帧。
   画面帧丢了下一帧能补，握手包丢了就是连不上。QoS 1 是「至少一次」，
   会重复投递，所以按报文标识做了滑动窗口去重——重复的帧喂进去会被
   计数器 nonce 当序号错乱直接断链。
2. **MQTT 模式下没有按来源 IP 的口令锁。** 隧道里所有控制端都是从 broker
   那一个连接进来的，对端地址一律是 broker。按 IP 分桶会把所有人捆成
   一个桶，一个人错 10 次全网锁 30 秒——那是给攻击者递刀。这一层只剩下
   全局软降速，真正的第一道闸是 topic 派生：不知道口令算不出 room，
   连敲门都敲不到。
3. **一条管道一条 MQTT 连接。** `mqtt_min` 是单 socket 单读者，监听和管道
   共用一条连接会让两个线程抢 PUBLISH，敲门线程抢走握手包、管道线程抢走
   敲门。所以监听一条，每条管道自己再开一条。

带宽：一帧 1920×1080 轻量档约 6–9 KB，20 fps 约 150 KB/s；broker 单条消息
上限一般 256 KB 以上，单帧远低于这个数，不用拆包。

broker 证书可以钉死：`--broker-fp <SHA256>` 只认那一张证书，`--broker-ca <文件>`
指定自签 CA。注意公共 broker 走负载均衡，每次连接拿到的证书不一样
（实测 `broker.emqx.io` 三次分别是 10b6829a / 30f2aadc / 9d1bc644），
这类不能钉；要钉就用自己架的单节点。

## 加密层（v5.7）

线上跑的是一条完整链路，从上到下：

| 层 | 做什么 |
|---|---|
| SPAKE2 | 口令零知识协商，口令不以任何形式出现在链路上 |
| ML-KEM-768 | 抗量子封装，纯 Python 实现，和 kyber_py 互操作 100 轮 |
| X25519 | 经典 DH，和 ML-KEM 的结果一起进 HKDF |
| 双向密钥分离 | c2s / s2c 各一把，AAD 绑方向，反射攻击进不来 |
| 消息密钥链 | **每条消息一个密钥**，HKDF 从前一条推，推过去就丢 |
| 计数器 nonce | 单调递增，重放和乱序直接拒 |
| 填桶 | 256/1K/8K/64K 四档，线上长度只暴露「大概多大」 |
| 定期换钥 | 600 秒一次 X25519 + ML-KEM-768，换完旧密钥作废 |
| 审计 HMAC 链 | 每条审计记录串 HMAC，改一行就断链 |

「每条消息一个密钥」是 v5.7 加的。之前是一个会话密钥不变，拿到它就能解
整段会话；现在某一条泄漏只影响那一条，历史解不开也往前推不动。实测用
第 3 条的密钥去解第 0、1、3 条全部失败。开销 0.0025 ms/帧，占一条 6KB
AEAD 的 0.03%。

本机侧还有 `core/harden.py`：关 core dump（崩了不把整个堆写盘）、关
ptrace（同 uid 也 attach 不上）、设 no_new_privs。装成 systemd 用户服务
时再加系统调用过滤、私有设备、IPC 清理。要 gdb 查现场用 `--no-harden`。

## 校验下载包（S4）

每个 Release 附 `SHA256SUMS`，一条命令验完三个包：

```
sha256sum -c SHA256SUMS                 # Linux / macOS
certutil -hashfile remote-cmd-windows.zip SHA256    # Windows 只有一个包时手对
```

三个哈希全对上再解压。任何一个不符，别用。

## 验收记录（2026-12-22，Linux 1920×1080 Xvfb 实测）

| 编号 | 验收项 | 实测结果 |
|---|---|---|
| M1① | 口令正确但未配对 | 被拒：`配对被拒：本机没有完成确认，控制权不成立` |
| M1② | 撤销配对后 | 同一控制端立即进不来，服务未重启 |
| M1③ | 没有本机确认 | 3 次错码/超时即拒，配对永不成立 |
| M2 | 三端凭据互换 | 缺配对私钥即无法生成 proof，建不起会话 |
| M3 | 全新 clone | 根目录无可运行旧通道入口，`.py` 里无相关引用 |
| M5 | 非本机绑定无证书 | 拒绝启动，退出码 2 |
| M5 | TLS 通路 | 客户端 `--tls` 连上 1920×1080，抓帧 PNG 23273 字节 |
| S2 | 审计日志 | 一次完整会话：start → pair.recheck → end（12.6 s） |

Windows / Android 只有代码层正确，未上真机；这两端的真机验证仍是缺口（S1）。

## 已知限制（不粉饰）

- **Windows / Android 未在真机运行**。`win_agent.py selfcheck` 用 FakeWinScreen 在 Linux 上验了
  BGRA 顺序、后端注入、协议互通；GDI 抓屏 / SendInput / `screencap` 提权 / `Shell_NotifyIcon` 托盘
  只在代码层面正确。
- **Wayland 抓不了**：纯 Wayland 需 portal ScreenCast + PipeWire，本仓库没实现；有 XWayland 走 X11。
- **VNC 无认证**：标准 RFB 的 None 认证等于没有，所以默认只绑 127.0.0.1；非本机绑定强制口令，
  但那层口令是明文前置的，**只能挡误连和瞎扫，防不了嗅探**。
- **音频**：容器里没有 PulseAudio 服务，链路用 WAV 验过，缺硬件回放。
- **无头环境提示弹不出来**：这是物理限制，不予静默启动只能靠 `--notice strict` 自己卡。

## 许可

MIT。

## v5.9：槽位与自检（第二轮复测处置）

上一轮 8 条里，第 2、3 条是同一处代码，且确实没修——8 条哑连接（只
`connect()`、一个字节不发）就能把 8 个会话槽全占死，合法客户端 3/3 被拒。
实测复现，然后改成两层：

| 层 | 配额 | 什么时候发 | 什么时候还 |
|---|---|---|---|
| `_pre`（认证前） | 全局 32 | accept 到连上 | 会话线程 finally |
| `_slots`（会话） | 8 | **握手成功之后** | 同上 |

配套两条：

- **首字节超时 1.5 秒**（`RC_FIRST_BYTE_TIMEOUT`）：哑连接只能占 1.5 秒，
  不再占满整个 6 秒握手窗。
- **单来源配额默认不限**（`RC_PRE_IP_MAX=0`）。第一版设 2，实测同一出口
  的合法客户端被自己人拦掉——NAT 后面一整个办公室共用一个 IP。要限就显式设。

实测：8 / 24 / 32 / 40 条哑连接，合法客户端 3/3 全部进得去，会话槽 7/8。

另修两条：

- **自检的 headless 判据**：原来只看 `DISPLAY` 有没有值。容器里常带着一个
  连不上的 `:99`，「有 DISPLAY」和「X 能用」是两回事。现在真去开一次后端，
  开不起来才退 `NullScreen`。实测 `DISPLAY=:99.0`（连不上）下自检跑通 52 帧。
- **`MqttListener(psk=None)`**：原来是静默 fail-open（不校验敲门、不报错）。
  改成构造即抛 `MqttLinkError`。测试要绕过就显式传哨兵口令。

**注意**：`_pre` 和首字节超时是防「空连接占位」，不是防「真攻击者拿正确
口令连进来」。后者只有配对码 + 口令节流那几层管。

## v6.0：动态试验四条处置

第三轮是对**已发布代码的动态压测**，四条全部复现，全部修掉。其中两条是我
v5.9 自己引入或没覆盖的。

### F1　审计写入 O(n²)

`_write_head()` 每次写一条日志就把整个 `audit.log` 数一遍行，用来记「一共
多少条」。每写一条数一遍 = O(n²)。

| 预填 | 修前单条 | 修后单条 |
|---|---|---|
| 0 行 | 0.13 ms | 0.10 ms |
| 1 万行 | 0.96 ms | 0.12 ms |
| 5 万行 | 4.48 ms | 0.14 ms |

端到端（真会话 200 条 exec）：14.6 万行日志下 **修前 38 次/秒、修后 31 次/秒
且与空日志完全相同**——31 是 v6.0 新加的令牌桶上限，不是日志拖的。

改法：条数缓存在内存（`_n_state`），只在首次或 `PATH` 变化时扫一遍。

**顺带修了一个真问题**：`audit.record()` 原来**完全没有锁**。多线程同时写时，
读上一条 mac 和追加之间有竞态，两条可能拿到同一个 prev，链直接分叉。现在
整段串行化，实测 20 线程 × 20 条 = 400 条链完好。

### F2　单来源可独占认证前配额

**这条是我 v5.9 引入的**：为了修 NAT 误伤，我把 `RC_PRE_IP_MAX` 默认改成 0
（不限），等于拆了抗 DoS。

复现方式（不需要口令）：本地生成合法的 ML-KEM ek 和曲线点，拼成 1284 字节
握手包，一条连接发完就挂住等 6 秒超时。32 条这样的连接占满 `_pre`，合法
客户端被拒。

**中途试错**：我先做了「认证过的 IP 豁免单来源限制」，结果**反向优化**——那个
IP 一旦认证过一次，它的 32 条攻击连接就再也不受限，直接把全局占满（实测
合法客户端从「进得去」变成「被拒」）。撤回。

最终改成 **LRU 踢最老的**：全局 32、单来源 4，满了不硬拒，把最老的连接
`shutdown` 掉腾位。攻击者要持续占位就得一直补连接，正常用户随时能挤进来。

| 场景 | 修前 | 修后 |
|---|---|---|
| 同 IP 32 条攻击包 | 合法客户端被拒 | **进得去** |
| 该 IP 先认证过一次，再 32 条 | 合法客户端被拒 | **进得去** |
| 16 个源 IP × 2 条（分布式） | — | **进得去** |

### F3　exec 通道无速率限制

实测 600 条 exec 3.12 秒（192 次/秒）、零拒绝。每条命令 fork 一个 shell 还要
fsync 审计，是唯一能用已配对会话把被控端 CPU + 磁盘吃满的入口。

加**会话级令牌桶**：默认 20 条/秒、突发 60，可在 `RC_EXEC_RATE` /
`RC_EXEC_BURST` 调。超了回 `T_EXEC_DENY`「命令太快了」，不排队（排队等于
给内存喂数据）。

实测 600 条：执行 219、拒绝 381，实际执行速率从 192 次/秒降到约 26 次/秒。

### F4　配对提示可无限触发

**报告先纠了一个错**：原话说「换新 X25519 密钥即绕开按设备分桶的 5 次锁」，
实测不成立——每对新钥连错 5 次照样锁 300 秒。锁是有效的。

真问题两处：

- **提示刷屏**：每换一对新密钥就是一台「新设备」，重新弹一次配对码。攻击者
  不用猜对码，生成密钥对就能让屏幕不断跳提示。加节流：60 秒内最多 3 次，
  超了直接回 `T_PAIR_DENY`「本机提示太频繁」，别让人干等 60 秒超时。
  实测 6 对密钥：弹窗从 6 次降到 3 次，后 3 台被拒。
- **桶表写放大**：每次失败尝试整表重写，满 1000 键时单次 2.07 ms、写 107 KB。
  改成落盘节流到每秒一次（内存计数立即生效）。实测 2.07 → 0.05 ms。

### 顺带两条

- **文案与常数不同步**：`rdlink.py` 三处注释/审计文案还写着「全局 16、单 IP
  默认 2」，实际默认是 32 / 4。运维照文案调参会调错。已同步。
- **占位连接存活 3.5 秒**（不是 6 秒）：首字节超时 1.5 秒和握手超时 6 秒是
  两段独立计时。报告的估算「约 5 连接/秒」按 3.5 秒应是 **约 9 连接/秒**。

## v6.1：口令节流回归与配对配额（第四轮）

### T1　口令在线猜零节流（v6.0 引入的回归）

v6.0 为了修「不开口令也能把某个 IP 锁死」，把记账条件收窄成只认 `PassFail`，
而 `PassFail` 只在**服务端亲自比出确认码不匹配**时才抛。

但一个按协议实现的爆破客户端猜错口令时，**它自己就能算出确认不匹配**，然后
直接挂电话。服务端根本收不到那个错误的确认包，看到的是「对端在确认口令前
断开」——`LinkError`，不是 `PassFail`，于是不计账。

实测 v6.0：14 次错误口令 0.29 秒（48 次/秒），节流桶 0 条，`auth_locked` 恒为 0。

**界线本来就不该画在「服务器有没有亲自比出不对」，该画在「有没有走到确认
这一步」**：

| 阶段 | 失败原因 | 记账 |
|---|---|---|
| 确认之前 | MAGIC 不对、长度不对、SPAKE2 份额非法、ML-KEM 公钥非法 | 不记（免费噪声，谁都能造） |
| 确认之后 | 等确认超时、对端在确认前断开、确认不匹配 | **记** |

修后实测：第 1–10 次返回 LinkError，第 11 次起被 RST，`auth_locked = 30.0`。

### R1　配对提示配额被用来锁死配对（v6.0 引入）

v6.0 的配额是「全局 60 秒最多 3 次」，两个毛病：

1. **计时只在 `on_pair` 存在时累加**——没配提示钩子就永远不耗尽，闸成了摆设。
2. **不分是谁在请求**——持口令的人连发 3 次，就让所有合法新设备在接下来
   60 秒内一律被拒（连交对码的也拒）。把「防刷屏」变成了「锁死配对」。

改成**按设备分桶**：同一设备 60 秒最多 1 次，全局 60 秒最多 10 次。

实测：攻击者同一台设备连发 3 次 → 第 1 次弹码、第 2/3 次被拒；
3 台合法新设备（各一对全新密钥）→ 全部弹码。

### 一个测试方法上的坑（写给会复跑的人）

`pairing.identity()` 返回的是**持久化的同一份设备密钥**。想造「多台新设备」，
必须用 `seal.gen_keypair()`，否则所有请求的 peer 哈希都一样，看起来像「分桶
没生效」。我第一版测试就是这么被自己骗了一轮。

## v6.2：第五轮全量审计处置（7 条）

### 严重：认证后会话槽只借不还（F1，我 v5.9 引入）

槽在握手成功后由 `_slot_ready()` 拿走，但归还写在 `_serve_one` 里、条件是
`_session()` 正常返回。配对阶段的任何异常——猜错码三次、提示配额满、对端
拿到码就挂断、换钥超时、暂停中连入——都会抛 `LinkError`，于是 `got_slot`
永远不置位，槽永远不还。

实测：8 次「拿到配对码就挂断」后 `_slots` 从 8 降到 0，之后已配对设备也被拒，
只能重启进程。持口令者不需要触发配额、不需要猜码，挂断 8 次就能打死服务。

修法：`_session()` 自己管槽，`slot_ready()` 成功后整段包进 `try/finally`，
`_slot_give()` 无条件归还；`_serve_one` 不再判断 `got_slot`。

```
修前：8 次挂断 → 空位 8→0，held=8，已配对设备被拒
修后：8 次挂断 → 空位回满 8，held=0，已配对设备正常连上
```

### 审计链跨进程写会假报篡改（F2）

`_n_state` 是进程内缓存，`_write_head` 用缓存值。两个进程写同一份 `audit.log`
时，后写的那个用的还是自己缓存的条数，锚点写小，`verify()` 就报「条数比锚点
多：锚点文件被改过或被回滚」。正常运维动作被记成篡改，取证时这条假警报会把
真篡改的可信度一起冲掉。

修法：`record()` 对日志文件加 `fcntl.flock` 排他；条数缓存之外再记一个
「上次见到的字节数」，字节数变了说明别的进程写过，强制重扫。

```
修前：父 5 → 子 1 → 父 1  →  verify (7, "条数比锚点多（7 > 6）")
修后：同一序列           →  verify (7, None)
```

### filex 空口令 = 完全没有认证（F3）

`_resolve_token` 三个分支都只 `.strip()` 就返回，不校验非空。`--token-file`
指向空文件或只剩换行时，`_psk("")` 是个固定常数，任何人算得出来。

实测：空 token 文件 → 服务端照常启动 → 空口令连上 → `ls` 读到沙箱里的文件。

修法：三个分支都加非空校验，与 `rdlink` 的 `if not t: ap.error(...)` 同口径。

### 配对提示的全局上限改成降速而不是拒绝（F4）

v6.1 把配额按设备分桶了，但「全局 10 次」还是个共享闸门：一个人用不同密钥
连发 10 次，60 秒内所有新设备一律被拒，包括真正拿着码的那台。

修法：单设备维度仍然拒绝（那明确指向一个人在刷）；全局维度只用来降速——
超限后每条延后 `min(5s, 1s + (超出次数) × 0.5s)` 再弹，代价落在刷的人身上。

```
修前：12 次挂断 → 合法新设备被拒「本机提示太频繁」
修后：12 次挂断 → 合法新设备延迟 2.04s 后正常取码
```

### filex 其余四处（F5）

**握手换成 SPAKE2**，这是 F5 里唯一「根治」性质的改动。原来是
`HMAC(psk, MAGIC_C ‖ pub)` 一步挑战应答，没有 nonce、没有 PAKE——被动抓一次
包，那段 HMAC 就是个现成的验证 oracle，可以离线拿字典撞口令。

```
旧：C→S  MAGIC_C ‖ cpub ‖ HMAC(psk, ...)                      68 B
    S→C  MAGIC_S ‖ spub ‖ HMAC(psk, ...)                      68 B

新：C→S  MAGIC_C ‖ cpub ‖ X_spake                             68 B
    S→C  MAGIC_S ‖ spub ‖ Y_spake ‖ tag(SPAKE2 确认)          100 B
    密钥 = HKDF(K_spake ‖ X25519(csk,spub), 全程转录)
```

**注意：filex 双端协议不兼容旧版**，两端要一起升级。

另外三处：

- **失败计数**：原来握手失败只 `print` 一句就 `close`，在线猜口令无限速。
  现在复用 `pairing` 的同一套计数器（10 次 / 锁 30 秒）。位置有个坑：SPAKE2
  的特点是**错口令也能把手握走完**——两边各自算出不同的密钥，谁都不会在中途
  失败，真正的分水岭是第一次 AEAD 解密。所以记账只能放在解密失败那一刻，
  而且只有「刚握手完第一条就解不开」才算口令错。
- **单条消息上限**：`recv()` 的 `n` 直接来自对端那 4 个字节，写 `0xFFFFFFFF`
  服务端就照着分配。加 `MAX_MSG = 1 MB`（分块才 32 KB）。
- **put 配额**：`req["size"]` 原来完全不看，`off` 也不校验，一次会话能把磁盘
  写满。加 `MAX_PUT`（默认 512 MB）和 `statvfs` 剩余空间检查。
- **路径复核**：`_safe` 是「先 realpath 检查、再 open」，两步之间另一个进程
  能把路径换成指向外面的 symlink。加 `_open_checked`：open 之后拿 fd 反查
  `/proc/self/fd/N` 的真实路径，确认仍落在沙箱里。

### 拒绝原因被 RST 吞掉（F6）

`_serve_one` 的 `finally` 里 `shutdown(SHUT_RDWR)` 紧接着 `close`：对端还有
没读走的入站数据时内核回 RST，排在发送队列里的 DENY 全被丢掉。「本机提示太
频繁」「并发会话已满」「配对已临时锁定」三种完全不同的原因，客户端看到的都是
同一句「对端断开」。

修法：异常路径改成先 `shutdown(SHUT_WR)` 半关，再 `recv` 到 EOF，最后
`close`（0.5 秒超时兜底）。

另外补了一处：会话槽满时原来连 DENY 都没发（槽是握手之后才要的，那时候
失败路径直接抛异常），现在发一条「本机并发会话已满」再抛。

```
修前：客户端收到「配对阶段对端断开」（三种原因混成一句）
修后：客户端收到「被控端拒绝配对：本机提示太频繁」/「……本机并发会话已满」
```

### 零碎（F7）

| 项 | 报告说 | 实际 |
|---|---|---|
| `_slots_held` 只加不减 | 死计数器 | **成立**，已改：`__init__` 初始化，`_slot_give` 里减 1 |
| x25519 不查全零 | RFC 7748 §6.1 建议拒 | **不成立**：v4.4（`b95528d`）就有，`seal.py:79` |
| CSV 单元格含换行会拆行 | — | **成立**，已改：`_cell` 对 `\n`/`\r` 也加引号 |
| `_META` 漏了 `<` | 和注释「重定向一律不许」不一致 | **成立**，已改 |
| MQTT 敲门包 120 秒内可重放 | 只能造成一次多余建连 | **成立但影响极小**，不改：要动 knock 协议换服务端 nonce，收益是少一次多余建连，不划算。`_seen` 已挡重复 sid |

## v6.2.1：清掉旧分发副本，补上三端取词

完整性问题，不是安全漏洞。

### `dist/` 删掉

`dist/run-linux|windows|android/` 是 v4.5–v5.0 时期的分发副本，最后一次改动是
`2d04646`（v5.1），之后再没同步过。里面的 `rdlink.py` 1211 行，比现在的 1883 行
少 672 行；`filex.py` 也还是旧握手。`git clone` 下来会看到四份 `rdlink.py`——
点进 `dist/run-linux` 直接跑，拿到的是 v4.9 协议，跟 v6.2 连不上，而且没有任何
提示说这是旧货。

删掉 1.1 MB、64 个 `.py`、3 个旧 zip。历史还在，需要时
`git show 2d04646:dist/run-linux/rdlink.py`。

### 补上 `memo_win.py` / `memo_droid.py`

`linux/memo_core.py` 的 `grab_words()` 按平台分支 import 这两个模块，但仓库里
从来没有过这两个文件，调用点也没有 try 兜底——Windows 或 Termux 上跑
`memo_core.py grab` 直接 `ModuleNotFoundError`。

补的是真实现，不是返回空串的桩：

- `windows/memo_win.py` —— `ctypes` 调 `user32` 的 `OpenClipboard` /
  `GetClipboardData(CF_UNICODETEXT)` / `GlobalLock`。`argtypes`/`restype` 都设了，
  否则 64 位下 `HANDLE` 按 int 截断。剪贴板被别的程序占住是常态（输入法、剪贴板
  管理器都抢），所以重试 5 次、每次隔 20ms 再报错。
- `android/memo_droid.py` —— `subprocess` 调 `termux-clipboard-get`，超时 5 秒。
  只削末尾那一个换行，不用 `rstrip`（那会把文本里本来有的空行一起吃掉）。

```
android 分支实测（Linux 上造了个假的 termux-clipboard-get）：
  有 termux-api  → grab_words() 返回 'hello from termux'
  没有           → RuntimeError「找不到 termux-clipboard-get —— 要先 pkg install termux-api」

windows 分支：未实机验证。ctypes.WinDLL 在 Linux 上不存在，代码只过了
  语法编译 + wintypes 七个符号存在性核对（HWND/BOOL/UINT/HANDLE/HGLOBAL/LPVOID/DWORD）。
```

`memo_core.py` 留在 `linux/`，没挪进 `core/`：它依赖 `x11screen`（`XClip`），
而 windows / android 包里本来就不带它。

### 回归

```
memo_core selftest        通过
rdlink selftest 有 X      52 帧
rdlink selftest 无 X      52 帧
三端依赖闭合              无硬缺口
```

## v6.2.2：后台模式下日志不再被丢进 /dev/null

`_daemonize()` 把 fd 0/1/2 全部 `dup2` 到 `/dev/null`。于是 `--daemon` 起来之后
`_log()` 打的每一个字都进了黑洞——连入、握手、配对、exec 请求、拒绝原因，一条不留。

外面再 `nohup ... > server.log` 也没用：shell 先把 stdout 接到文件，进程随后自己
又把 fd 换成 `/dev/null`，把你设的重定向盖掉。

改法三处，都在 `core/rdlink.py`：

1. `_daemonize(log_path=None)` —— 给了路径就把 stdout/stderr 追加到它（`0o600`），
   stdin 仍指 `/dev/null`（指日志文件的话，任何读 stdin 都会读回自己的输出）。
2. `--log-file PATH` —— 新参数；不传时 daemon 模式默认写
   `~/.config/remote-cmd/server.log`（跟 `audit.log` 同目录）。
3. `_log()` 每行前面加 `[HH:MM:SS]`。

启动时会直接把路径打出来：

```
[remote-cmd] 日志写 /home/user/.config/remote-cmd/server.log
[remote-cmd]   跟日志：tail -f /home/user/.config/remote-cmd/server.log
```

实测，`--daemon --exec allow` 起来连一次、发两条命令，日志文件里是这样：

```
[20:32:20] [desk-srv] 监听 127.0.0.1:7913  1920x1080  fps=8.0 quality=light  抓屏=XShm
[20:32:23] [desk-srv] 连入 127.0.0.1:34836，开始握手
[20:32:23] [desk-srv] 握手完成，会话密钥已协商（SRC 盐 + 口令混合 + 双向密钥）
[20:32:23] [desk-srv] 配对复核通过：已授权设备 8b0985a01d6aa587…
[20:32:24] [desk-srv] 换钥完成：会话密钥已绑定双方设备长期密钥
[20:32:24] [desk-srv] exec 请求 'ls /tmp' → run
[20:32:24] [desk-srv] exec 请求 'rm -rf /tmp/x' → run
[20:32:24] [desk-srv] 对端关闭
```

前台 `--foreground` 没动：没经过 `dup2`，终端照常能看到，shell 重定向也有效。
