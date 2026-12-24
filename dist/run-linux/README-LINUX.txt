remote-cmd linux 包
===================

这个包里只有 Linux 后端 + 三端共用内核：

装成系统服务（推荐，不用 root）
--------------------------------
    mkdir -p ~/.config/remote-cmd
    head -c 32 /dev/urandom | base64 | tr -d '\n' > ~/.config/remote-cmd/token
    chmod 600 ~/.config/remote-cmd/token
    python3 svcmode.py install --port 7950 --script ~/remote-cmd/rdlink.py
    systemctl --user status remote-cmd

它做三件事：写 ~/.config/systemd/user/remote-cmd.service（0600）、enable --now、
loginctl enable-linger（不登录也开机自启）。unit 里 NoNewPrivileges=yes 封死 sudo，
ProtectSystem/ProtectHome 把文件系统押成只读，只放行 ~/.config/remote-cmd。
root 下会拒绝安装，这是故意的。

先看要写什么、只做语法校验：
    python3 svcmode.py show
    python3 svcmode.py verify
卸载：
    python3 svcmode.py remove

用途与免责（三端一致）
----------------------
  * v5.0 起密钥协商换了（SPAKE2 口令 + 抗量子 + 双向密钥），三端必须同版本，混版本连不上。
  * 只用于你本人拥有的设备之间互控。给别人装、给不属于你的机器装，都不在授权范围内。
  * 被控端常驻时必须在桌面可见位置显示状态（Linux/Windows 右下角提示条）。
    没有静默模式，也不要改成静默——看不见的远程控制等于后门。
  * 第一次连接必须在本机完成配对：被控端显示 6 位码，控制端输入。
    没有本机确认，光有口令也进不来。已配对设备可随时逐条撤销。
  * 传输层用 X25519 + ChaCha20-Poly1305 + HKDF，零第三方依赖。
    它不是经过第三方审计的密码库，跨公网建议再套 WireGuard / SSH 隧道。
  * 按 MIT 协议「原样提供」，不附带任何担保。误操作造成的数据损失由使用者承担，
    上生产前先在隔离环境里跑通一遍。

  core/            framed.py（帧格式） seal.py（加密） rdlink.py（协议）
                   filex.py（文件） lease.py（仲裁） gui_pro.py（图形客户端）
                   autostart.py（开机自启） notice.py（可见性闸口）
  linux/           x11screen x11shm x11input x11monitors（抓屏与注入）
                   vnc_server vnc_client vnc_probe（标准 VNC）
                   clip audio memo_core rdself gui_tk linux_tray（右下角提示）
没有 Windows / Android 的后端，也没有别的端的东西。

一、装什么
  只要 Python 3.8+ 和 X11。不需要 pip 装任何东西。
  可选：libXdamage（提速）、libXrandr（多屏）、libpulse（音频）。

二、被控（让别人看你这台）
  python3 rdlink.py serve --port 7950 --token-file ./token --fps 30 --damage
  日志里能看到  抓屏=XShm  或者  抓屏=XGetImage，后者慢一点但也能用。
  起来的同时右下角会弹出提示条 + 3.5 秒 toast，不会静默。

三、主控（你看别人）
  python3 gui_pro.py --port 7950 --token-file ./token
    F5 重画、F11 全屏、Esc 松开按键、画面区点击会转发到远端。
    小屏自动缩到 1/2 或 1/3，要原尺寸加 --scale 1。
  命令行版：python3 rdlink.py client --port 7950 --token-file ./token

四、标准 VNC（RealVNC / Remmina / TigerVNC 直接连）
  python3 vnc_server.py --port 5901
  默认只监听 127.0.0.1。要让别人连加 --allow-nonlocal，会打告警，风险自己判断。

五、文件 / 剪贴板 / 音频 / 仲裁
  python3 filex.py serve --port 7801 --token-file ./token --root /tmp/share
  python3 filex.py put --local ./a.bin --remote a.bin --token-file ./token
  python3 clip.py set "文本"          # 这个进程要一直开着
  python3 audio.py devs
  python3 lease.py

六、自检（不接别人，自己验）
  python3 seal.py                 # 加密原语 RFC 向量
  python3 rdlink.py selftest      # 桌面通道端到端
  python3 vnc_probe.py            # 要先起 vnc_server.py

七、坑
  - 抓屏 prev 缓冲必须是 bytearray。
  - XDamage 要 XFlush + XPending。
  - Tk 的 Label/Button 在某些 X 环境会 abort，GUI 全画在 Canvas 上（tk.Menu 也同理）。
  - 别用 pkill -f python3，会把自己杀掉。


八、远程命令 + 常驻控制台
  serve 起来先问怎么跑（没终端就等 30 秒，自动后台；自启不会被卡住）：
      1) 后台跑（daemon）—— 终端还给你
      2) 前台常驻 —— 能看控制端发来的每条命令和输出，能随时掐住它
  常驻控制台：status / pause [1|2|3] / resume / peers / revoke <指纹> /
              audit [n] / exec <命令> / quit
      pause 1  断当前会话        pause 2  全面冻结（新连接也不接）
      pause 3  只冻结输入画面，连接保留
  远程命令默认关，要显式开：
      --exec deny   命中危险清单直接拒（建议起点）
      --exec ask    命中清单先问，15 秒没人答就拒
      --exec allow  全放
  危险清单 ~/.config/remote-cmd/deny.txt，一行一个正则，首次启动自动生成，
  可以加可以删，改完不用重启。
  控制端：python3 rdlink.py client --host 1.2.3.4 --port 7950 \
              --token-stdin --exec "systemctl status nginx"
  退出码 / stdout / stderr 分开回显；被拒时打印原因，退出码 4。


开机自启 + 强制可见提示
-----------------------
远程控制不允许静默驻留。注册自启：
    python3 autostart.py install --script ./rdlink.py --port 7901 --token-file ./token
    python3 autostart.py status | show | remove

生成的启动命令强制带 --notice；想静默会被拒绝（退出码 2）。

serve 起来后右下角会出现常驻小条和 3.5 秒 toast，点小条可停止。
--notice 三档：on(默认，托盘起不来就退出码 3) / off(允许静默) / strict(没图形界面也退出码 3)。

注意：Linux 桌面远程控制需要 DISPLAY 或 WAYLAND_DISPLAY。无头环境会打印"无人可见"警告后继续。
