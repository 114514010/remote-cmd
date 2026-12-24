remote-cmd windows 包
=====================

这个包里只有 Windows 后端 + 三端共用内核：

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
                   filex.py lease.py gui_pro.py（图形客户端）
                   autostart.py（开机自启） notice.py（可见性闸口）
  windows/         win_screen.py（GDI 抓屏） win_input.py（SendInput）
                   win_agent.py win_tray.py（托盘 + 气泡）
没有 X11 后端，没有 Android 的东西。这一端不 import x11screen。

一、装什么
  Windows 自带 python.org 的 Python 3.8+ 就够，不需要 pip 装任何包。
  控制端 GUI 用 tkinter，官方安装包默认带。

二、先自检（不碰真桌面，验协议）
  python win_agent.py selfcheck
  它会用 FakeWinScreen 跑完握手、编码、注入回读，全过才算这一端链路正常。

三、被控（让别的端看你这台）
  python win_agent.py serve --port 7950 --token-file ./token --fps 30
  起来后托盘出现图标 + 立刻弹气泡，不会静默。

四、主控（你看别人）
  python gui_pro.py --port 7950 --token-file ./token
    F5 重画、F11 全屏、Esc 松开按键、画面区点击转发到远端。
    --scale 1 强制原尺寸，不给就按屏幕自动缩。

五、还没验证的地方（说清楚）
  - GDI 抓屏、SendInput 注入、Shell_NotifyIcon 托盘均只在代码层面正确，没在真 Windows 上跑过。
  - 高 DPI 屏可能要在 exe 属性里关掉缩放，否则坐标会偏。
  - 以普通权限跑的程序，注入不到管理员窗口（UIPI 限制），这是系统行为，不是 bug。
  - 多屏用 EnumDisplayMonitors 枚举，抓屏默认抓主屏。


开机自启 + 强制可见提示
-----------------------
    python autostart.py install --script .\win_agent.py serve --port 7950 --token-file token.txt
    python autostart.py status | show | remove

写 HKCU\...\Run，自动挑 pythonw.exe，开机不闪黑框。
serve 起来后托盘出现图标并立刻弹气泡（远程控制已开启 + 端口），右键可停止。
--notice 默认 on：托盘起不来就退出码 3，不许静默跑。
