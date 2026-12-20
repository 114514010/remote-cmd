# remote-cmd v4

四端（Windows / Linux / macOS / Android）远程控制：命令行 + 远程桌面都要。

**v4.1**：Linux 全功能已实测；Windows / Android 代码已写但未在真机跑（详见下表）；macOS 未开工。

## 下载

```
https://aka.doubaocdn.com/s/aN1bICENej   remote-cmd-v4.zip   79,168 B   28 文件
md5  f141bfb701bdc00c4dbf774ade6c34aa
```

```bash
curl -sSL -o rc4.zip https://aka.doubaocdn.com/s/aN1bICENej && unzip rc4.zip && cd src
```

> 仓库里只放文档和说明，可执行源码在 zip 里（约 5000 行，不适合逐个文件贴进仓库）。

## 一、能力矩阵

| 能力 | Linux | Windows | macOS | Android |
|---|---|---|---|---|
| 命令行互控（加密） | 实测 | - | - | - |
| 远程桌面（自有协议） | 实测 7 fps | 代码完整·未运行 | - | 需 root·未真机 |
| 远程桌面（标准 VNC 服务端） | 实测 | - | - | - |
| 远程桌面（标准 VNC 客户端） | 实测 20.2 fps | - | - | Termux 可用 |
| 多显示器 | RandR 枚举 | EnumDisplayMonitors | - | 单屏 |
| 剪贴板双向 | 实测 | - | - | - |
| 文件传输 | 实测 720 KB/s | 同协议 | - | 同协议 |
| 音频 | 链路通·无硬件服务 | - | - | - |
| 多人并发 + 输入仲裁 | 实测 | 同协议 | - | 同协议 |
| XShm 抓屏 | 实测 | - | - | - |
| Wayland | 探测 + 降级 | - | - | - |

## 二、实测数字（1920×1080，Xvfb）

| 项 | 结果 |
|---|---|
| 全屏差分抓屏 | 9.0 fps / 22.7 KB/s |
| XDamage 增量 | 23.0 fps / 44.3 KB/s |
| **XShm 抓屏** | **10.92 ms/帧**（XGetImage 13.63），端到端 **24.3 fps** |
| 静止帧 | 11 B |
| 自有协议图形客户端 | 7 fps / 静止 0.3 KB/s |
| VNC 服务端整屏 | 36 KB（8.3 MB 原始像素） |
| VNC 客户端 | 20.2 fps / 90.4 KB/s |
| 文件传输 | 720 KB/s，5 MB sha256 一致 |
| 加密握手 | 9-10 ms |
| 输入仲裁 | 8 会话 1600 次，20 ms 全落地，均分 200/200 |
| 剪贴板 | 中文+emoji 一致，与 xclip 互通 |
| 音频抖动缓冲 | 150 帧，丢 15 补 15，总长不差 |

## 三、快速开始

只要 Python 3.8+ 和 X11，**不装任何 pip 包**。

```bash
# 桌面
python3 rdlink.py serve --port 7950 --token 口令 --fps 30 --damage --shm
python3 gui_tk.py   --port 7950 --token 口令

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

# Android
python3 android_agent.py check

# 环境结论
python3 wayland.py
```

## 四、安全模型

1. 口令 → HMAC 身份校验，错口令直接断。
2. X25519 临时密钥，每次连接新密钥（前向保密），HKDF 派生会话密钥。
3. ChaCha20-Poly1305 逐帧加密，两个方向独立 AAD，密文不能跨方向重放。
4. VNC 兼容模式是明文（标准 RFB None 认证），默认只绑 127.0.0.1，绑 0.0.0.0 必须 `--allow-nonlocal` 并打告警。公网请套 SSH 隧道。

## 五、已知限制（不粉饰）

- **Windows / Android 未在真机运行**。代码是按 Win32/GDI/SendInput 和 Android screencap/input 写的；`win_agent.py selfcheck` 在 Linux 上验证了 BGRA 通道顺序、后端注入、协议互通，但真机上可能有 DPI、UIPI、su 权限问题。
- **Wayland 抓不了**：纯 Wayland 必须走 xdg-desktop-portal 的 ScreenCast + PipeWire，本仓库没实现。有 XWayland 时自动走 X11 路径。
- **音频**：容器里没有 PulseAudio 服务，`audio.py devs` 如实报错；链路用 WAV 验过。
- **VNC 服务端无密码**（标准库没 DES），靠绑定地址 + 隧道。
- **macOS 未开工**。

## 六、文件

| 文件 | 作用 |
|---|---|
| seal.py | X25519 / ChaCha20-Poly1305 / HKDF / HMAC，纯标准库 + RFC 向量自检 |
| rdlink.py | 自有加密桌面协议（可注入后端） |
| gui_tk.py | 图形客户端（Canvas 自绘） |
| x11screen.py / x11shm.py | 抓屏、差分、XDamage、XShm、PNG |
| x11input.py / x11monitors.py | XTEST 注入 / RandR 多屏 |
| vnc_server.py / vnc_client.py | RFB 3.8 服务端 / 客户端 |
| filex.py | 加密文件传输（续传 + sha256 + 沙箱） |
| clip.py | 剪贴板双向（ctypes） |
| audio.py | PulseAudio 采集/回放 + 抖动缓冲 |
| lease.py | 多会话输入仲裁 |
| wayland.py | Wayland 探测与结论 |
| win_screen.py / win_input.py / win_agent.py | Windows 后端 + 入口 |
| android_agent.py / android/README.md | Android 后端 + 壳说明 |
| chancfg.py / mqtt_min.py / node.py | v3 命令行通道（MQTT），未改 |

v3.1（MQTT 单向/双向命令行）的完整说明在 commit `2e237ed` 的 README 里。

## 七、许可

MIT。
