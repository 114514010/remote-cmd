remote-cmd android 包
=====================

这个包里只有 Android 后端 + 三端共用内核：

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

  core/            framed.py seal.py rdlink.py filex.py lease.py
                   autostart.py（开机自启） notice.py（可见性闸口）
  android/         android_agent.py（被控 + 控制端命令行）
没有 X11 / Windows 后端。Termux 里没有 Tk，所以不带图形客户端。

一、装什么
  Termux 里 pkg install python。不需要 pip 装包。
  被控端要 root：安卓 8+ 的 screencap / input 需要 su 提权。

二、检查环境
  python3 android_agent.py check
  它会逐项报：Termux / root(su) / screencap / input 有没有，以及能当被控还是只能当控制端。

三、被控（需 root）
  python3 android_agent.py serve --port 7950 --token-file ./token --fps 30
  起来后通知栏会常驻一条通知，不会静默。

四、主控（任何 Android 都能跑）
  python3 android_agent.py client --host 1.2.3.4 --port 7950 --token-file ./token

五、薄 APK 壳
  见 android/README.md。思路是把 python 解释器和这几个 py 塞进 assets，
  首启解到私有目录再起 Termux 式环境；只有 Java 片段和说明，没有构建产物。

六、还没验证的地方
  - 没在真机跑过。screencap 出来的 PNG 要解码（标准库 zlib 手解，见 _read）。
  - 不同厂商 ROM 对 su 的限制不一样，check 通过不代表 serve 一定能拿到帧。


开机自启 + 强制可见提示
-----------------------
Termux 下：
    python autostart.py install --script ./android_agent.py serve --port 7950 --token-file token.txt
需要先装 Termux:Boot 插件，脚本写到 ~/.termux/boot/remote-cmd.sh。
没装插件时 install 会返回 hint，不会假装成功。

serve 起来后用 termux-notification 发常驻通知（--ongoing --priority high），
通知栏下拉可见、带端口，长按可停。
--notice 默认 on；Termux 没有 termux-notification 时会警告"无人可见"。
