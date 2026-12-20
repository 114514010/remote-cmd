# remote-cmd v4.5

三端（Windows / Linux / Android）远程控制：命令行 + 远程桌面互控。
**每端一个包，包里只有自己的后端和共用内核。**

这一版的重点不是加功能，是把审计提的问题**修掉、跑通、把源码放回 git**。

## 仓库结构（源码在这里，不在 zip 里）

```
core/        framed.py   帧线格式 + PNG 编解码（零平台依赖）
             seal.py      X25519 / ChaCha20-Poly1305 / HKDF / HMAC + ReplayGuard
             rdlink.py    加密桌面协议
             filex.py     加密文件传输      lease.py  多会话输入仲裁
             gui_pro.py   图形客户端（三端通用，Tk）
linux/       x11screen x11shm x11input x11monitors vnc_server vnc_client vnc_probe
             clip audio memo_core rdself gui_tk keyrecv
windows/     win_screen（GDI） win_input（SendInput） win_agent
android/     android_agent
docs/        LINUX.txt  WINDOWS.txt  ANDROID.txt
tools/       pack.py       按端打 zip（CI 用同一份）
```

**v3 的老 MQTT 通道（chancfg / mqtt_min / server / ctl / node）已从仓库移除**，
不再跟任何一个包一起发。要看历史实现：`git log --all -- pad-side/ ctl-side/`。
移除原因就是 R-18：三个包各带一份，攻击面等于三包取并集。

## 打包

```bash
python3 tools/pack.py       # → dist/remote-cmd-{linux,windows,android}.zip + dist/run-*
sha256sum dist/*.zip        # → dist/SHA256SUMS
```

CI（`.github/workflows/build.yml`）在每次 push 时跑同一条命令，产物是 artifact `remote-cmd-packages`，
里面就是三个 zip 和 `SHA256SUMS`。**校验和请从 Actions artifact 或本地自己跑一遍取，别只信 README 里的数字。**

| 包 | 文件数 | 内容 |
|---|---|---|
| linux | 20 | core 6 + linux 13 + 说明（含 gui_pro / gui_tk / audio / memo_core）|
| windows | 10 | core 6 + windows 3 + 说明（不含 x11screen）|
| android | 8 | core 6 + android_agent + 说明（不含 x11screen / gui_pro）|

## 审计修复对照（R-1 … R-18 / RC-1 … RC-3）

| 编号 | 问题 | 处置 |
|---|---|---|
| R-1 | v4 实码只在 zip 里，md5 不构成凭据 | **源码全量入库**（本仓库 core/linux/windows/android），CI 出包 + SHA256SUMS |
| R-2 | 口令走 argv，ps 可见 | 所有入口加 `--token-file` / `--token-stdin`（rdlink / gui_pro / gui_tk / audio）；`--token` 保留但启动时告警 |
| R-3 | `_mask` 露 12/32 位 | 只露前 4 位，另给 `sha256:` 8 位指纹 |
| R-4 | v3 三份文件两份副本 | v3 已从仓库移除，只剩 git 历史一份 |
| R-5 | X25519 不查全零共享值 | `x25519()` 出参全零直接抛（RFC 7748 §6.1），三处引用同一份 |
| R-6 | TLS 默认 0 | 默认 `TLS=1`，端口跟到 8883 |
| R-7 | MQTT 单包 256 MB | 降到 1 MB |
| R-8 | STATIC_SK 明文存 | 保持 0600（已声明），`show` 不再露任何私钥前缀 |
| R-9 | 重放表各调用方各管一份 | 下沉成 `seal.ReplayGuard`，server 改为 check/remember |
| R-10 | 纯 Python 椭圆曲线慢 | 未改（可选，见下） |
| R-11 | compat 只在首条告警 | **每条 v2 明文都告警**并带序号 |
| R-12 | 话题名 8 位就算强 | 提到 16 位 + 字符类熵判定，`a/12345678` 被拒 |
| R-13 | `_mask` 同源问题 | 一并改掉 |
| R-14 | `ctl.py` 模块级 `sys.exit` | 加 `if __name__ == "__main__":` |
| R-15 | 根目录 `node.py` 与 v4 结构不符 | **已删除**（与 pad-side/ctl-side/v4/ 一同清出仓库） |
| R-16 | 两份 README 重叠 | 删掉 `v4/README.md`，只留根这一份 + `docs/` 三份分端说明 |
| R-17 | VNC 非本机绑定等于裸奔 | 非本机绑定**强制口令**（`--token-file`），本机绑定行为不变 |
| R-18 | 三包都带 v3 通道，攻击面取并集 | `chancfg` / `mqtt_min` 移出 `core/`，随 v3 一起从仓库移除 |
| RC-1 | 进程重启后 5 分钟内可原样重放 | **重放表落盘**（`~/.config/remote-cmd/seen-<topic>.jsonl`，0600，启动载入 2×skew 内），实测重启后仍拦得住 |
| RC-2 | `--compat` 下 v2 明文可执行 | 每条都告警；**兼容模式是临时的，用完立刻关** |
| RC-3 | `ctl` 守卫 / `_mask` / 示例配对码 | 三条都改；文档里那枚 52 位配对码已作废，统一写 `<你的配对码>` |

R-10（换 `cryptography`）没做：单次握手 ms 级够用，换库会引入第三方依赖，
和“不装任何 pip 包”的设计冲突。真要批量文件同步时再单独评估。

## 本轮额外修掉的 3 个真 bug（审计没有提到）

都是同一类：**ctypes 调 libX11 时没声明 `argtypes`，64 位指针被当成 `c_int` 截断**。

| 位置 | 症状 | 修法 |
|---|---|---|
| `x11screen`（XFlush/XSync/XPending/XNextEvent/XCloseDisplay） | `rdlink.py selftest` 在 damage 抓屏阶段 SIGSEGV，退出码 139 | 全部补 argtypes + 调一次 `XInitThreads()` |
| `x11input.close()`（XCloseDisplay） | 断开时 SIGSEGV | 同上 |
| `memo_core`（裸 `libc.free`） | 一取词就崩 | 改用 `XFree` 并声明 argtypes |

修复后 `rdlink.py selftest` 连续跑退出码均为 0。

## 实测（1920×1080，Xvfb）

| 项 | 结果 |
|---|---|
| rdlink 端到端（selftest，damage 抓屏） | 6.1 s / 98 帧 / 16.2 fps / 40.6 KB |
| 加密握手 | 8–9 ms |
| 注入回读 | move(321,234) → 光标 (321,234)，一致 |
| 画面抽样比对 | 0 个采样点不一致 |
| gui_pro 端到端（1:2 动画桌面） | 30 fps / 10.7 KB/s |
| 静止帧 | 11 B / 0.00 ms |
| 首帧全量（510 块） | 34,156 B / 60.23 ms |
| 文件传输 | 720 KB/s，5 MB sha256 一致 |
| 输入仲裁 | 8 会话 1600 次，20 ms 全落地，均分 200/200 |
| 备忘加密导出 | 错误密码拒绝 / 篡改 1 字节拒绝 |
| 音频 wavtest | 50 帧逐字节一致 |
| v3 重放（重启后） | 拦住（RC-1） |
| X25519 低阶点公钥 | 拒绝（R-5） |

## 快速开始

```bash
# 口令别写进 argv
printf '%s' '你的口令' > ~/.rc-token && chmod 600 ~/.rc-token

python3 rdlink.py serve --port 7950 --fps 30 --damage --token-file ~/.rc-token
python3 gui_pro.py --port 7950 --token-file ~/.rc-token
python3 vnc_server.py --port 5901                 # 只绑本机；要外网请套 SSH 隧道
```

各端细节见 `docs/LINUX.txt` / `docs/WINDOWS.txt` / `docs/ANDROID.txt`。

## 三端自检（不装被控环境也能跑）

```bash
python3 rdlink.py selftest            # Linux：握手/注入/帧流/重放，退出码 0 = 全过
python3 win_agent.py selfcheck        # Windows：BGRA 顺序 + 后端注入 + 协议互通
python3 android_agent.py check        # Android：如实报 screencap/input/root 能力
```
`android_agent.py check` 在普通 Linux/未 root 机型上**故意返回 2**（如实表示“当前环境不能做被控端”），这是预期行为。

## 安全模型（三层）

1. **传输层**：TLS（v3）/ 会话密钥 AEAD（v4 `rdlink`），双方各自持有一份口令，不裸传。
2. **身份层**：X25519 静态密钥交换 + 配对码 HMAC 校验，错一次就断，不回任何数据。
3. **反重放/仲裁层**：`ReplayGuard` 落盘防重放；`lease` 多会话输入串行化；
   非本机 VNC 绑定强制口令。

口令不要走 argv（`ps` 可见）；文件权限 600；非本机 VNC 那层口令**只能挡误连和瞎扫，防不了嗅探**。

## 已知限制（不粉饰）

- **Windows / Android 未在真机运行**。`win_agent.py selfcheck` 用 FakeWinScreen 在 Linux 上验了
  BGRA 顺序、后端注入、协议互通；GDI 抓屏 / SendInput / `screencap` 提权只在代码层面正确。
- **Wayland 抓不了**：纯 Wayland 需 portal ScreenCast + PipeWire，本仓库没实现；有 XWayland 走 X11。
- **VNC 无认证**：标准 RFB 的 None 认证等于没有，所以默认只绑 127.0.0.1；非本机绑定强制口令。
- **音频**：容器里没有 PulseAudio 服务，链路用 WAV 验过，缺硬件回放。

## 许可

MIT。
