# remote-cmd v4.2

三端（Windows / Linux / Android）远程控制：命令行 + 远程桌面互控。
Linux 同时支持图形界面与纯命令行两条路，Windows / Android 允许远程桌面互控。

**v4.2**：Linux 全功能实测；Windows / Android 代码完整、协议链路已验证，未在真机跑过（下表逐项标注）。

## 下载

```
https://aka.doubaocdn.com/s/6mnbaXgImn   remote-cmd-v4.2.zip   90,115 B   29 文件
md5  a207e9e6902556515ad63e9625ce2fd0
```

```bash
curl -sSL -o rc4.zip https://aka.doubaocdn.com/s/6mnbaXgImn && unzip rc4.zip && cd src
```

> 仓库里只放文档和说明，可执行源码在 zip 里（约 5000 行，不适合逐个文件贴进仓库）。

## 一、能力矩阵

| 能力 | Linux | Windows | Android |
|---|---|---|---|
| 命令行互控（加密） | 实测 | 代码·selfcheck 通过 | 代码 |
| 远程桌面（自有协议） | **实测 30 fps** | 代码·未真机 | 代码·需 root |
| 远程桌面（标准 VNC 服务端） | 实测 | — | — |
| 远程桌面（标准 VNC 客户端） | 实测 20.2 fps | — | Termux 可用 |
| 多显示器 | RandR 枚举 | EnumDisplayMonitors | 单屏 |
| 剪贴板双向 | 实测 | — | — |
| 文件传输 | 实测 720 KB/s | 同协议 | 同协议 |
| 音频 | 链路通·无硬件服务 | — | — |
| 多人并发 + 输入仲裁 | 实测 | 同协议 | 同协议 |
| XShm 抓屏 | 实测 | — | — |
| Wayland | 探测 + 降级 | — | — |

## 二、实测数字（1920×1080，Xvfb）

| 项 | 结果 |
|---|---|
| **gui_pro 端到端（1:1）** | **30 fps / 8.8 KB/s** |
| **gui_pro 端到端（1:2 动画桌面）** | **29 fps / 10.9 KB/s** |
| 静止帧 | **11 B / 0.00 ms**（整屏相等直接返回） |
| 局部变化帧 | **517 B / 3.30 ms** |
| 首帧全量（510 块） | 34,156 B / 60.23 ms |
| 旧路径 gui_tk（整屏 PNG） | 天花板 ≈12 fps |
| XShm 抓屏 | 10.92 ms/帧（XGetImage 13.63） |
| rdlink 命令行客户端 | 23.7 fps / 43.0 KB/s |
| VNC 服务端整屏 | 36 KB（8.3 MB 原始像素） |
| VNC 客户端 | 20.2 fps / 90.4 KB/s |
| 文件传输 | 720 KB/s，5 MB sha256 一致 |
| 加密握手 | 9-10 ms |
| 输入仲裁 | 8 会话 1600 次，20 ms 全落地，均分 200/200 |
| 剪贴板 | 中文+emoji 一致，与 xclip 互通 |
| 音频抖动缓冲 | 150 帧，丢 15 补 15，总长不差 |

## 三、v4.2 改了什么

### 1. 三端共用一处优化

`x11screen.encode_frame()` 是三端共用的编码内核（Windows 的 `win_screen.frame()`、Android 的
`AndroidScreen.frame()` 都调它），所以改这一处，三端同时受益：

```python
if not full and rgb == prev:
    return HDR.pack(1, w, h, tile, 0)      # 整屏没变：11 字节，不压缩
```

第二级是横带预筛：按「tile 高 × 整宽」整条比，相等就跳过这一整行 tile。
静止 58.57 ms → **0.00 ms**，局部变化只压变化的块。

### 2. TCP_NODELAY

`rdlink.py` 的服务端监听 socket 与客户端连接都补了 `TCP_NODELAY`（原来一个都没有，
Nagle 会把小帧攒住，交互最吃亏）。

### 3. gui_pro.py：客户端改成块级增量 + 深色界面

旧 `gui_tk.py` 每帧把整屏 6 MB 转 PNG（36 ms）再让 Tk 解码（47 ms），12 fps 就是天花板。
`gui_pro.py` 反过来：本地做 64×64 块差分，只把变化的块各自编码成小 PNG，再 `itemconfigure` 换图。
静止一块都不编，动一个方块也就几块。

界面全 Canvas 自绘（圆角用 polygon + smooth）：顶栏呼吸状态点 + 品牌 + 地址 + 加密方式 +
三个指标（FPS / KB/S / SCREEN 含缩放比），底栏快捷键与帧数块数时钟，1:1 或自动 1:2 / 1:3。

## 四、快速开始

只要 Python 3.8+ 和 X11，**不装任何 pip 包**。

```bash
# 桌面
python3 rdlink.py serve --port 7950 --token 口令 --fps 30 --damage --shm
python3 gui_pro.py  --port 7950 --token 口令          # 深色新版（推荐）
python3 gui_tk.py   --port 7950 --token 口令          # 旧版

# 标准 VNC
python3 vnc_server.py --port 5901
python3 vnc_client.py --host 1.2.3.4 --port 5900 --seconds 5

# 文件 / 剪贴板 / 音频 / 仲裁
python3 filex.py serve --port 7801 --token 口令 --root /tmp/share
python3 clip.py get
python3 audio.py devs
python3 lease.py

# Windows（代码已备）
python win_agent.py check
python win_agent.py serve --port 7950 --token 口令

# Android（需 root）
python3 android_agent.py check
python3 android_agent.py serve --port 7950 --token 口令

# 环境结论
python3 wayland.py
```

## 五、安全模型

1. 口令 → HMAC 身份校验，错口令直接断。
2. X25519 临时密钥，每次连接新密钥（前向保密），HKDF 派生会话密钥。
3. ChaCha20-Poly1305 逐帧加密，两个方向独立 AAD，密文不能跨方向重放。
4. VNC 兼容模式是明文（标准 RFB None 认证），默认只绑 127.0.0.1，绑 0.0.0.0 必须 `--allow-nonlocal` 并打告警。公网请套 SSH 隧道。

## 六、已知限制（不粉饰）

- **Windows / Android 未在真机运行**。代码按 Win32/GDI/SendInput 和 Android screencap/input 写的；`win_agent.py selfcheck` 在 Linux 上验证了 BGRA 通道顺序、后端注入、协议互通，真机可能有 DPI、UIPI、su 权限问题。
- **Wayland 抓不了**：纯 Wayland 必须走 xdg-desktop-portal 的 ScreenCast + PipeWire，本仓库没实现。有 XWayland 时自动走 X11 路径。
- **音频**：容器里没有 PulseAudio 服务，`audio.py devs` 如实报错；链路用 WAV 验过。
- **VNC 服务端无密码**（标准库没 DES），靠绑定地址 + 隧道。

## 七、文件

| 文件 | 作用 |
|---|---|
| seal.py | X25519 / ChaCha20-Poly1305 / HKDF / HMAC，纯标准库 + RFC 向量自检 |
| rdlink.py | 自有加密桌面协议（NODELAY + 可注入后端） |
| gui_pro.py | 深色客户端：块级差分 + tile 增量 + 自动缩放 |
| gui_tk.py | 旧版图形客户端（整屏 PNG，留作对照） |
| x11screen.py / x11shm.py | 抓屏、差分、XDamage、XShm、PNG（三端共用编码内核） |
| x11input.py / x11monitors.py | XTEST 注入 / RandR 多屏 |
| vnc_server.py / vnc_client.py | RFB 3.8 服务端 / 客户端 |
| filex.py | 加密文件传输（续传 + sha256 + 沙箱） |
| clip.py | 剪贴板双向（ctypes） |
| audio.py | PulseAudio 采集/回放 + 抖动缓冲 |
| lease.py | 多会话输入仲裁 |
| wayland.py | Wayland 探测与结论 |
| win_screen.py / win_input.py / win_agent.py | Windows 后端 + 入口 |
| android_agent.py / android/README.md | Android 后端 + 壳说明 |
| memo_core.py | 随时取词备忘（存储 / 搜索 / 加密导出 / OCR） |
| chancfg.py / mqtt_min.py | v3 命令行通道（MQTT），未改 |

v3.1（MQTT 单向/双向命令行）的完整说明在 commit `2e237ed` 的 README 里。

## 八、许可

MIT。
