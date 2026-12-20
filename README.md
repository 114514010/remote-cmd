# remote-cmd v4.3

三端（Windows / Linux / Android）远程控制：命令行 + 远程桌面互控。
**每端一个包，包里只有自己的后端和共用内核，没有别的端的代码。**

## 下载

| 包 | 大小 | 文件数 | md5 |
|---|---|---|---|
| [remote-cmd-linux.zip](https://aka.doubaocdn.com/s/hEuAlob20K) | 68,340 B | 22 | `fe5a41ff6eb68683e509c3b1329fcdb6` |
| [remote-cmd-windows.zip](https://aka.doubaocdn.com/s/CRc19fIryk) | 41,313 B | 12 | `de5aab6a957bbe31adab83779d164232` |
| [remote-cmd-android.zip](https://aka.doubaocdn.com/s/WOnz2FnIRI) | 33,738 B | 10 | `31348b519a42220ff2978e0cfee7508f` |

```bash
curl -sSL -o rc-linux.zip https://aka.doubaocdn.com/s/hEuAlob20K && unzip rc-linux.zip && cd rc-linux
python3 rdlink.py serve --port 7950 --token 口令 --fps 30 --damage
```

包内是平铺的，所有 `.py` 同一层，`python3 rdlink.py serve` 这类命令不用改。
`README-LINUX.txt` / `README-WINDOWS.txt` / `README-ANDROID.txt` 各端单独一份。

## 包结构

```
core/       framed.py   帧线格式 + PNG 编解码（不依赖任何平台）
            seal.py      X25519 / ChaCha20-Poly1305 / HKDF / HMAC
            rdlink.py    加密桌面协议
            filex.py     加密文件传输
            lease.py     多会话输入仲裁
            gui_pro.py   图形客户端（三端通用，Tk）
            chancfg.py / mqtt_min.py   v3 命令通道
linux/      x11screen x11shm x11input x11monitors
            vnc_server vnc_client vnc_probe  clip audio memo_core rdself gui_tk
windows/    win_screen（GDI）  win_input（SendInput）  win_agent
android/    android_agent
```

| 包 | 内容 |
|---|---|
| linux | core 8 + linux 14 |
| windows | core 9 + windows 3（**不含 x11screen**）|
| android | core 8 + android 2（**不含 x11screen / gui_pro**，Termux 没有 Tk）|

## 为什么拆

v4.2 之前是一个包：`win_agent.py` 和 `android_agent.py` 跟 `x11screen.py` 并排躺着，
而且 `win_screen.frame()` 里写着 `import x11screen` —— **一个 Windows 文件 import X11 模块，
只是为了拿一个 `encode_frame`**。改协议要动三处，发包要带全部代码。

现在把帧格式抽成 `core/framed.py`：

```python
# 之前：win_screen.py
import x11screen                       # ← Windows 端 import X11
pkt = x11screen.encode_frame(...)

# 现在：win_screen.py
import framed                          # ← 平台无关
pkt = framed.encode_frame(...)
```

`rdlink.py` 里的 X11 后端也改成可选导入：`except Exception: x11screen = None`，
没注入后端时直接抛「这一端请用 screen= 注入本平台后端」，不再假装能用。

## 验证记录（每包解压后直接跑）

| 包 | 跑什么 | 结果 |
|---|---|---|
| linux | `rdlink.py selftest` | 握手 11 ms，XShm 抓屏，后端注入正常 |
| linux | `gui_pro.py` 连服务端 | **30 fps / 11.9 KB/s**，画面完整 |
| windows | `win_agent.py selfcheck` | BGRA→RGB 对；注入回读 `move / button` 全对；2 秒 16 帧 |
| windows | `python -c "import gui_pro, framed, rdlink, win_agent"` | 干净，**没有 x11screen 也能跑** |
| android | `android_agent.py check` | 如实报 Termux / su / screencap / input 全无，判「只能当控制端」 |
| android | import 链 | 干净，无 x11screen |

## 实测数字（1920×1080，Xvfb）

| 项 | 结果 |
|---|---|
| gui_pro 端到端（1:1） | 30 fps / 8.8 KB/s |
| gui_pro 端到端（1:2 动画桌面） | 29–30 fps / 10.9–12 KB/s |
| 静止帧 | 11 B / 0.00 ms |
| 局部变化帧 | 517 B / 3.30 ms |
| 首帧全量（510 块） | 34,156 B / 60.23 ms |
| 旧路径 gui_tk（整屏 PNG） | 天花板 ≈12 fps |
| VNC 服务端整屏 | 36 KB（8.3 MB 原始像素） |
| VNC 客户端 | 20.2 fps / 90.4 KB/s |
| 文件传输 | 720 KB/s，5 MB sha256 一致 |
| 加密握手 | 9–11 ms |
| 输入仲裁 | 8 会话 1600 次，20 ms 全落地，均分 200/200 |

## 能力矩阵

| 能力 | Linux | Windows | Android |
|---|---|---|---|
| 命令行互控（加密） | 实测 | 代码·selfcheck 通过 | 代码 |
| 远程桌面（自有协议） | 实测 30 fps | 代码·未真机 | 代码·需 root |
| 远程桌面（标准 VNC 服务端） | 实测 | — | — |
| 远程桌面（标准 VNC 客户端） | 实测 20.2 fps | — | Termux 可用 |
| 多显示器 | RandR 枚举 | EnumDisplayMonitors | 单屏 |
| 文件传输 | 实测 720 KB/s | 同实现 | 同实现 |
| 多人并发 + 输入仲裁 | 实测 | 同实现 | 同实现 |
| 图形客户端 gui_pro | 实测 | 有（Tk，未真机） | 无 Tk |

## 安全模型

1. 口令 → HMAC 身份校验，错口令直接断，不泄漏信息。
2. X25519 临时密钥，每次连接新密钥（前向保密），HKDF 派生会话密钥。
3. ChaCha20-Poly1305 逐帧加密，两个方向独立 AAD，密文不能跨方向重放。
4. VNC 兼容模式是明文（标准 RFB None 认证），默认只绑 127.0.0.1，绑 0.0.0.0 必须 `--allow-nonlocal` 并打告警。公网请套 SSH 隧道。

## 已知限制（不粉饰）

- **Windows / Android 未在真机运行**。GDI 抓屏、SendInput 注入、`screencap` 提权都只在代码层面正确；`win_agent.py selfcheck` 在 Linux 上用 FakeWinScreen 跑通了整条链路（BGRA 顺序、后端注入、协议互通）。
- **Wayland 抓不了**：纯 Wayland 必须走 xdg-desktop-portal ScreenCast + PipeWire，本仓库没实现；有 XWayland 时自动走 X11 路径。
- **音频**：容器里没有 PulseAudio 服务，`audio.py devs` 如实报错；链路用 WAV 验过。
- **VNC 服务端无密码**（标准库没 DES），靠绑定地址 + 隧道。

## 许可

MIT。
