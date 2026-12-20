# remote-cmd v4 — Linux 端全功能

四端（Windows / Linux / macOS / Android）互相远程控制，命令行 + 远程桌面都要。

当前状态：**Linux 端已全功能打通并实测**，其余三端在路线图上，协议层与平台无关。

## 下载

```
源码包  https://aka.doubaocdn.com/s/516hTxAA9w   remote-cmd-v4-linux.zip  59 KB  20 文件
md5     c0d27443d71989462107dee83d7d7c18
```

```bash
curl -sSL -o remote-cmd-v4-linux.zip https://aka.doubaocdn.com/s/516hTxAA9w
unzip remote-cmd-v4-linux.zip && cd src
```

## 能力矩阵

| 能力 | Linux | Windows | macOS | Android |
|---|---|---|---|---|
| 命令行互控（加密） | 实测 | - | - | - |
| 远程桌面（自有协议） | 实测 7 fps | - | - | - |
| 远程桌面（标准 VNC 服务端） | 实测 | - | - | - |
| 远程桌面（标准 VNC 客户端） | 实测 20 fps | - | - | - |
| 多显示器 | 枚举 | - | - | - |
| 剪贴板双向 | 实测 | - | - | - |
| 文件传输 | 实测 720 KB/s | - | - | - |
| 音频 | 链路通，缺硬件服务 | - | - | - |
| 多人并发 + 输入仲裁 | 实测 | - | - | - |
| Wayland 后端 | 未做 | - | - | - |
| XShm 抓屏 | 未做 | - | - | - |

## 快速开始

需要 Python 3.8+ 和 X11。**不需要 pip 装任何东西**（不用 PIL / numpy / xclip）。

```bash
# 桌面
python3 rdlink.py serve --port 7950 --token 你的口令 --fps 30 --damage
python3 gui_tk.py   --port 7950 --token 你的口令

# 标准 VNC（RealVNC / Remmina / TigerVNC 直接连）
python3 vnc_server.py --port 5901
python3 vnc_client.py --host 1.2.3.4 --port 5900 --seconds 5

# 文件
python3 filex.py serve --port 7801 --token 你的口令 --root /tmp/share
python3 filex.py put --local a.bin --remote a.bin --token 你的口令

# 剪贴板 / 音频 / 多会话
python3 clip.py get
python3 audio.py devs
python3 lease.py
```

## 实测数字（1920x1080，Xvfb）

| 项 | 结果 |
|---|---|
| 全屏差分抓屏 | 9.0 fps / 22.7 KB/s |
| XDamage 增量抓屏 | 23.0 fps / 44.3 KB/s（提速 2.6x） |
| 静止帧 | 11 B |
| 自有协议图形客户端 | 7 fps / 静止 0.3 KB/s |
| VNC 服务端整屏 | 36 KB（8.3 MB 原始像素） |
| VNC 客户端 | 20.2 fps / 90.4 KB/s |
| 文件传输 | 720 KB/s，5 MB sha256 一致 |
| 加密握手 | 9-10 ms |
| 输入仲裁 | 8 会话 1600 次请求，20 ms 内全部落地，均分 200/200 |
| 剪贴板 | 中文 + emoji 一致，与 xclip 互通 |

## 安全模型

1. 口令 - HMAC 身份校验，错口令直接断。
2. X25519 临时密钥，每次连接新密钥，前向保密，HKDF 派生会话密钥。
3. ChaCha20-Poly1305 逐帧加密，两个方向独立 AAD，密文不能跨方向重放。
4. VNC 兼容模式是明文（标准 RFB None 认证），所以默认只绑 127.0.0.1，绑 0.0.0.0 必须 --allow-nonlocal 并打告警。公网请套 SSH 隧道。

## 已知限制

- 音频：本机容器没有 PulseAudio 服务，`audio.py devs` 如实报错；链路已用 WAV 验证（150 帧、丢 15 帧补 15 帧静音、总长不差分毫）。
- Wayland 未实现，需要 portal + PipeWire。
- Windows / macOS / Android 未实现。
- VNC 服务端无密码（标准库没有 DES），只能靠绑定地址 + 隧道。
- 文件路径有沙箱，../ 越界会被拒绝。

## 文件

| 文件 | 作用 |
|---|---|
| seal.py | X25519 / ChaCha20-Poly1305 / HKDF / HMAC，纯标准库，带 RFC 向量自检 |
| rdlink.py | 自有加密桌面协议 |
| gui_tk.py | 图形客户端（Canvas 全自绘） |
| x11screen.py | 抓屏、脏块差分、XDamage、PNG 编码 |
| x11input.py | XTEST 注入 |
| x11monitors.py | RandR 多屏枚举 |
| vnc_server.py | RFB 3.8 服务端（Raw/Zlib） |
| vnc_client.py | RFB 3.8 客户端（Raw/Zlib/CopyRect） |
| filex.py | 加密文件传输，断点续传 + sha256 + 沙箱 |
| clip.py | 剪贴板双向同步（ctypes） |
| audio.py | PulseAudio 采集/回放 + 抖动缓冲 |
| lease.py | 多会话输入仲裁 |

MIT
