# remote-cmd v4.3

三端（Windows / Linux / Android）远程控制，一包一端。本目录是 v4 的开发树（`src/` 分层 + `dist/` 产物）。

## 开发树

```
src/
  core/      framed.py  seal.py  rdlink.py  filex.py  lease.py  gui_pro.py  chancfg.py  mqtt_min.py
  linux/     x11screen.py  x11shm.py  x11input.py  x11monitors.py
             vnc_server.py  vnc_client.py  vnc_probe.py  clip.py  audio.py  memo_core.py  rdself.py  gui_tk.py  keyrecv.py
  windows/   win_screen.py  win_input.py  win_agent.py
  android/   android_agent.py  README.md
  docs/      LINUX.txt  WINDOWS.txt  ANDROID.txt
  tools/     pack.py
```

分层之后本地跑要带 `PYTHONPATH`，比如：

```bash
cd src && DISPLAY=:0 PYTHONPATH=core:linux python3 core/rdlink.py serve --port 7950 --token 口令
```

或者直接跑打包产物（平铺，最省事）：

```bash
python3 tools/pack.py      # → dist/remote-cmd-{linux,windows,android}.zip + dist/run-*
cd dist/run-linux && python3 rdlink.py serve --port 7950 --token 口令
```

## 为什么拆成 core + 每端

拆之前一个包里 `win_agent.py` 和 `android_agent.py` 跟 `x11screen.py` 并排躺着，
`win_screen.frame()` 里还写着 `import x11screen` —— 一个 Windows 文件 import X11 模块，
只为拿一个 `encode_frame`。改协议要动三处，发包必须带全部代码。

现在：

- `core/framed.py` 只装帧线格式（HDR/BLK/encode_frame/decode_frame/png_bytes/write_png），纯标准库，零平台依赖。
- `core/rdlink.py` 的 X11 后端改成可选导入，没注入后端就抛「请用 screen= 注入本平台后端」，不假装能用。
- 各端后端只 `import framed`，谁也不认识谁。

`x11screen.py` 保留向后兼容：文件末尾 `from framed import ...`，老代码 `x11screen.encode_frame` 照样能用。

## 三个包的构成

| 包 | core | 本端 | 合计 |
|---|---|---|---|
| linux | 8 | 14 | 22 |
| windows | 9 | 3 | 12（不含 x11screen）|
| android | 8 | 2 | 10（不含 x11screen / gui_pro）|

`gui_pro.py` 在 core 里，因为它是控制端，三端通用；只有 Android 包不带（Termux 没有 Tk）。

## 验证

| 包 | 命令 | 结果 |
|---|---|---|
| linux | `rdlink.py selftest` | 握手 11 ms，XShm，后端注入正常 |
| linux | `gui_pro.py --port 7963` | 30 fps / 11.9 KB/s |
| windows | `win_agent.py selfcheck` | BGRA 对、注入回读对、2 秒 16 帧 |
| windows | import 检查 | 没有 x11screen 也能 import 全部模块 |
| android | `android_agent.py check` | 如实报无 Termux / su / screencap / input |

## 实测数字（1920×1080，Xvfb）

| 项 | 结果 |
|---|---|
| gui_pro 端到端（1:1） | 30 fps / 8.8 KB/s |
| 静止帧 | 11 B / 0.00 ms |
| 局部变化帧 | 517 B / 3.30 ms |
| 首帧全量（510 块） | 34,156 B / 60.23 ms |
| 旧 gui_tk（整屏 PNG） | ≈12 fps 天花板 |
| VNC 客户端 | 20.2 fps / 90.4 KB/s |
| 文件传输 | 720 KB/s，sha256 一致 |
| 输入仲裁 | 1600 次全部落地，均分 200/200 |

## 限制

Windows / Android 没在真机跑过，只有代码 + selfcheck。Wayland 抓屏没实现。音频缺硬件服务。VNC 服务端无密码。

## 许可

MIT。
