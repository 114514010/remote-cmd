# v4

这个目录是 v4 的增量说明，主文档看仓库根 [README.md](../README.md)。

## 下载

```
https://aka.doubaocdn.com/s/aN1bICENej   remote-cmd-v4.zip   79,168 B   28 文件
md5  f141bfb701bdc00c4dbf774ade6c34aa
```

## v4.1 新增（相对 v4.0）

| 新增 | 文件 | 状态 |
|---|---|---|
| XShm 共享内存抓屏 | `x11shm.py` | 实测 13.63 → 10.92 ms/帧，端到端 24.3 fps |
| Wayland 探测 | `wayland.py` | 实测三态判定：x11 / xwayland / wayland-pure |
| Windows 抓屏（GDI+DIBSection） | `win_screen.py` | 代码完整，未在 Windows 运行 |
| Windows 注入（SendInput） | `win_input.py` | 代码完整，未在 Windows 运行 |
| Windows 入口 | `win_agent.py` | `selfcheck` 在 Linux 实测通过 |
| Android 被控/控制 | `android_agent.py` | 需 root，未在真机运行 |
| 嵌薄 APK 壳 | `src/android/README.md` | 只有 Java 片段 + 说明，未构建 |

后端可注入：`rdlink.DeskServer(screen=..., inp=...)`。
`win_agent.py selfcheck` 用 `FakeWinScreen` 在 Linux 上跑通了抓屏→编码→加密→客户端解码→注入回读的整条链路；
Windows 上只是把 `FakeWinScreen` 换成 `WinScreen`。

## v4.0 已有（Linux）

VNC 服务端/客户端、文件传输、剪贴板、音频链路、多会话仲裁、多屏枚举、XDamage 增量。
详见根 README 的能力矩阵与实测表。

## 未做

- Wayland 纯会话的 ScreenCast 链路（需 portal + PipeWire + 用户授权）
- macOS 端
- Windows/Android 真机验证
