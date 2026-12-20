# remote-cmd v4.2

三端（Windows / Linux / Android）互相远程控制 —— **命令行 + 远程桌面都能控**，
Windows / Linux / Android 之间可远程桌面互控，Linux 同时支持图形界面与纯命令行两条路。

当前状态：**Linux 端全功能实测；Windows / Android 端协议与后端代码完整、可注入，未在真机跑过**
（下面每处都标了是「实测」还是「仅代码」）。

## 一、能力矩阵

| 能力 | Linux | Windows | Android |
|---|---|---|---|
| 命令行互控（加密） | ✅ 实测 | ✅ 代码（selfcheck 在 Linux 上过） | ✅ 代码 |
| 远程桌面（自有协议） | ✅ 实测 30 fps | ✅ 代码 | ✅ 代码（需 root） |
| 远程桌面（标准 VNC 服务端） | ✅ 实测 | ⬜ | ⬜ |
| 远程桌面（标准 VNC 客户端） | ✅ 实测 20 fps | ⬜ | ⬜ |
| 多显示器 | ✅ 枚举 | ✅ 枚举（EnumDisplayMonitors） | ⬜ |
| 剪贴板双向 | ✅ 实测 | ⬜ | ⬜ |
| 文件传输 | ✅ 实测 720 KB/s | ✅ 同一实现 | ✅ 同一实现 |
| 音频 | ✅ 链路通，缺硬件服务 | — | — |
| 多人并发 + 输入仲裁 | ✅ 实测 | ✅ 同一实现 | ✅ 同一实现 |
| XShm 抓屏 | ✅ 实测 | — | — |
| Wayland 探测 | ✅ 三态判定 | — | — |

`—` 表示该平台没有这个概念，`⬜` 表示还没做。

## 二、快速开始

需要：Python 3.8+。Linux 要 X11（`libX11`），改分辨率/多屏要 `libXrandr`，提速要 `libXdamage`。
**不需要 PIL / numpy / xclip / 任何 pip 安装。**

```bash
# 1. 桌面：服务端抓屏，客户端看图
python3 rdlink.py serve --port 7950 --token 你的口令 --fps 30 --damage
python3 gui_pro.py  --port 7950 --token 你的口令        # 深色图形客户端（推荐）
python3 gui_tk.py   --port 7950 --token 你的口令        # 旧版图形客户端
python3 rdlink.py client --port 7950 --token 你的口令   # 命令行客户端

# gui_pro 的常用开关
#   --scale 1   原尺寸显示（默认按屏幕自动选 1 / 1:2 / 1:3）
#   --seconds 9 --png shot.png   跑 9 秒后自动截整窗存图
#   界面里：F5 重画、F11 全屏、Esc 松开所有按键、画面区拖拽 = 远端点击

# 2. 标准 VNC：拿 RealVNC / Remmina / TigerVNC 直接连
python3 vnc_server.py --port 5901                      # 只绑 127.0.0.1
python3 vnc_client.py --host 1.2.3.4 --port 5900 --seconds 5

# 3. 文件
python3 filex.py serve --port 7801 --token 你的口令 --root /tmp/share
python3 filex.py put --local a.bin --remote a.bin --token 你的口令
python3 filex.py get --remote a.bin --local out.bin --token 你的口令
python3 filex.py ls  --token 你的口令

# 4. 剪贴板
python3 clip.py get
python3 clip.py set "要同步的文本"      # 进程常驻持有 selection

# 5. 音频
python3 audio.py devs                          # 先看有没有 PulseAudio
python3 audio.py wavtest 你的.wav              # 不碰硬件验链路

# 6. 多会话仲裁
python3 lease.py                              # 自检：抢占 / 越权 / 移交 / 公平性
```

Windows 端：

```bat
python win_agent.py selfcheck                  :: 在 Linux 上也能跑，验证协议链路
python win_agent.py serve --port 7950 --token 你的口令 --fps 30
```

Android 端（需 root，`screencap` / `input` 提权）：

```bash
python3 android_agent.py check
python3 android_agent.py serve --port 7950 --token 你的口令 --fps 30
```

## 三、实测数字（本机 1920×1080，Xvfb）

| 项 | 结果 |
|---|---|
| **gui_pro 端到端（1:1）** | **30 fps / 8.8 KB/s** |
| **gui_pro 端到端（1:2，动画桌面）** | **29 fps / 10.9 KB/s** |
| 静止帧 | **11 B / 0.00 ms**（整屏相等直接返回） |
| 局部变化帧 | **517 B / 3.30 ms** |
| 首帧全量（510 块） | 34,156 B / 60.23 ms |
| 客户端差分解码（局部） | 1.67 ms |
| 旧路径 gui_tk（整屏 PNG 重编码） | 天花板 ≈12 fps（编码 36 ms + Tk 解码 47 ms） |
| rdlink 命令行客户端 | 23.7 fps / 43.0 KB/s |
| VNC 服务端整屏 | 36 KB（8.3 MB 原始像素，压缩 230×） |
| VNC 客户端 | 20.2 fps / 90.4 KB/s |
| 文件传输 | 720 KB/s，5 MB 文件 sha256 一致 |
| 加密握手 | 9–10 ms |
| 输入仲裁 | 8 会话 1600 次请求，20 ms 内全部落地，均分 200/200 |

## 四、v4.2 做了什么：延迟和界面

### 1. 三端共用一处优化

`x11screen.encode_frame()` 是**三端共用的编码内核** —— Windows 的 `win_screen.frame()`、
Android 的 `AndroidScreen.frame()` 都调它。所以改这里，三端同时受益：

```python
if not full and rgb == prev:
    return HDR.pack(1, w, h, tile, 0)      # 整屏没变：11 字节，不压缩
```

第二级是**横带预筛**：按「tile 高 × 整宽」整条横带比，相等就跳过这一整行 tile，
不用进到块循环。所以静止时从 58.57 ms 掉到 **0.00 ms**，局部变化只压变化的块。

### 2. TCP_NODELAY

`rdlink.py` 里服务端监听 socket 和客户端连接都补了 `TCP_NODELAY`（原来一个都没有，
Nagle 会把小帧攒起来，交互类流量最吃这个亏）。

### 3. gui_pro.py：客户端改成块级增量

旧 `gui_tk.py` 每帧把整屏 6 MB 转 PNG（36 ms）再让 Tk 解码（47 ms），12 fps 就到顶了。
`gui_pro.py` 反过来：**本地做 64×64 块差分**，只把变化的块各自编码成小 PNG，
再用 `itemconfigure` 换图。静止时一块都不编，画面动一个方块也就几块。

界面部分：深色主题（`#0a0c0f` / `#12151a` / `#5b8cff`），顶栏是呼吸状态点 + 品牌 + 地址 +
加密方式，右侧三个指标（FPS / KB/S / SCREEN 含缩放比），底栏是快捷键和帧数块数时钟。
全部 Canvas 自绘（圆角用 polygon + smooth），没用 ttk，所以不依赖主题引擎。

## 五、安全模型

1. **口令 → HMAC 身份校验**：握手包带 HMAC，口令不对直接断，不泄漏任何信息。
2. **X25519 临时密钥交换**：每次连接新密钥，前向保密；HKDF 派生会话密钥。
3. **ChaCha20-Poly1305 逐帧加密**：每个方向独立 AAD（`c2s` / `s2c`），密文不能跨方向重放。
4. **VNC 兼容模式例外**：标准 RFB 的 None 认证是明文口令都没有的，所以默认只绑 `127.0.0.1`，
   要绑 `0.0.0.0` 必须显式 `--allow-nonlocal`，且启动时打印告警。要走公网请套 SSH 隧道。

## 六、已知限制

- **Windows / Android 没有真机验证**：`win_screen` / `win_input` / `android_agent` 的代码是
  按平台 API 直写的，`win_agent.py selfcheck` 用 `FakeWinScreen` 在 Linux 上跑通了整条链路，
  但 GDI 抓屏、SendInput 注入、Android `screencap` 提权这几段只在代码层面正确。
- **音频**：容器里没有 PulseAudio 服务，`audio.py devs` 会如实报错；链路（分片/序号/抖动缓冲/
  丢帧补偿）已用 WAV 验证，150 帧、丢 15 帧补 15 帧静音、总长不差分毫。
- **Wayland**：协议层面拿不到屏幕内容，唯一官方途径是 portal ScreenCast + PipeWire（要用户点授权），
  本仓库没实现；`wayland.py` 只负责三态判定并告诉你 XWayland 下能不能凑合用。
- **VNC 服务端无认证**：标准库没有 DES，做不了 VNC 密码认证，只能靠绑定地址 + 隧道。
- 文件名/路径做过沙箱校验，`../` 越界会被拒绝。

## 七、文件说明

| 文件 | 作用 |
|---|---|
| `seal.py` | X25519 / ChaCha20-Poly1305 / HKDF / HMAC，纯标准库手写，带 RFC 向量自检 |
| `rdlink.py` | 自有加密桌面协议：抓屏 → 差分 → 加密 → 注入（含 TCP_NODELAY、后端注入） |
| `gui_pro.py` | 深色图形客户端：本地块差分 + tile 级增量渲染 + 自动缩放 |
| `gui_tk.py` | 旧版图形客户端（整屏 PNG，保留做对照） |
| `x11screen.py` | X11 抓屏、脏块差分、XDamage、PNG 编码（**三端共用的编码内核**） |
| `x11shm.py` | XShm 共享内存抓屏 |
| `x11input.py` | XTEST 鼠标/键盘注入 |
| `x11monitors.py` | RandR 多屏枚举 |
| `wayland.py` | Wayland / XWayland 三态探测 |
| `win_screen.py` / `win_input.py` / `win_agent.py` | Windows 抓屏（GDI）、注入（SendInput）、入口 |
| `android_agent.py` / `android/README.md` | Android 被控/控制、嵌薄 APK 壳说明 |
| `vnc_server.py` | 标准 RFB 3.8 服务端（Raw/Zlib） |
| `vnc_client.py` | 标准 RFB 3.8 客户端（Raw/Zlib/CopyRect） |
| `filex.py` | 加密文件传输，断点续传 + sha256 + 沙箱 |
| `clip.py` | X11 剪贴板双向同步（ctypes，不依赖 xclip） |
| `audio.py` | PulseAudio 采集/回放 + 抖动缓冲 |
| `lease.py` | 多会话输入仲裁（租约 / FIFO / 移交） |
| `memo_core.py` | 随时取词备忘：JSONL 存储、搜索、PBKDF2 + ChaCha20 加密导出/导入、OCR |
| `chancfg.py` / `mqtt_min.py` | v3 的命令行通道（MQTT + 话题分离），未改动 |

## 八、许可

MIT。
