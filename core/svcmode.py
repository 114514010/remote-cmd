"""svcmode.py —— 把被控端装成「当前用户的系统服务」，全程不用 root

为什么不以 root 跑
------------------
远程控制要能抓屏、要能注入键鼠，这两件事放给 root 等于把整台机器交出去：
一旦进程被利用，对方拿到的是 root shell，能改内核、装后门、动别人的家目录。
而它真正需要的权限只有两个：读自己的图形会话、写自己的配置目录。

为什么不用新建一个 rcd 用户
--------------------------
因为 X11 的授权是按用户走的。另开一个用户想抓屏，只有两条路：
  a) 把 X 授权共享给它（xhost / 复制 .Xauthority）——那等于任何本机进程
     都能监听你的键盘和剪贴板，比用你自己的用户更不安全；
  b) 给它单独起一个 X server——那抓到的是另一个空桌面，不是你在用的这个。
所以正解是：**用你自己的普通用户**，再用 systemd 的 hardening 把它的能力削到
只剩「跑这一个程序」。这比换用户隔离得更干净。

关键的一条是 NoNewPrivileges=yes
--------------------------------
它让进程和它的所有子进程**永久**失去通过 setuid/setgid 提权的能力。
注意 exec 通道：被控端执行命令时用的是同一个进程树，所以这条同时封死了
`sudo`、`su`、`pkexec`，以及任何带 setuid 位的程序。不是「用户不在 sudo 组」
那种软限制，是内核层面直接不给。

用法
----
    python3 svcmode.py install [--port 7950] [--script /path/rdlink.py]
    python3 svcmode.py show
    python3 svcmode.py verify
    python3 svcmode.py status
    python3 svcmode.py remove
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

NAME = "remote-cmd"
UNIT = NAME + ".service"
CFG_DIR = ".config/remote-cmd"


class SvcError(RuntimeError):
    pass


def _home(*parts):
    return os.path.join(os.path.expanduser("~"), *parts)


def unit_path():
    return _home(".config", "systemd", "user", UNIT)


def _display():
    d = os.environ.get("DISPLAY") or ":0"
    return d


def _xauth():
    x = os.environ.get("XAUTHORITY")
    if x:
        return os.path.abspath(os.path.expanduser(x))
    p = _home(".Xauthority")
    return p


def build_unit(script=None, port=7950, fps=8.0, token_file=None,
               display=None, xauth=None, extra_args=""):
    py = sys.executable or "/usr/bin/python3"
    script = os.path.abspath(os.path.expanduser(
        script or _home("remote-cmd", "rdlink.py")))
    token_file = os.path.abspath(os.path.expanduser(
        token_file or _home(CFG_DIR, "token")))
    display = display if display is not None else _display()
    xauth = xauth if xauth is not None else _xauth()

    cmd = [py, script, "serve", "--port", str(port),
           "--token-file", token_file, "--fps", str(fps)]
    if extra_args:
        cmd.extend(extra_args.split())

    return """[Unit]
Description=remote-cmd 加密远程桌面（当前用户的普通服务，非 root）
Documentation=file:%(home)s/remote-cmd/docs/SECURITY.txt
After=graphical-session.target
# 图形会话可能比服务晚起来，先等 X socket 出现再启动

[Service]
Type=simple
Environment=DISPLAY=%(display)s
Environment=XAUTHORITY=%(xauth)s
Environment=PYTHONUNBUFFERED=1
ExecStartPre=/bin/sh -c 'for i in $(seq 1 60); do [ -S /tmp/.X11-unix/X%(dispnum)s ] && exit 0; sleep 2; done; exit 1'
ExecStart=%(cmd)s
Restart=on-failure
RestartSec=10
TimeoutStopSec=10

# ---------- 提权封死（核心）----------
# 进程及其所有子进程永久失去 setuid/setgid 提权能力，sudo / su / pkexec 全部失效。
# exec 通道跑命令用的是同一个进程树，所以这条对它一样有效。
NoNewPrivileges=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
AmbientCapabilities=
# ---------- 文件系统 ----------
# /usr /etc /boot 只读；家目录只读；只有配置目录可写（配对表、拒绝清单在里面）
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%(cfgdir)s
PrivateTmp=yes
# PrivateTmp 建了私有 /tmp，X11 的 socket 得单独挂进来，否则抓不到屏
BindReadOnlyPaths=/tmp/.X11-unix
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
# ---------- 网络 ----------
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
# ---------- 其它 ----------
LockPersonality=yes
RestrictNamespaces=yes
RestrictRealtime=yes
MemoryDenyWriteExecute=yes
UMask=0077
# ---------- 系统调用面 ----------
# 只留 @system-service 那一套（普通用户态服务该有的那些）。比手工列白名单
# 稳，systemd 维护的集合，Python 解释器 + ssl + X11 都够用。
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
SystemCallArchitectures=native
# 不建 /dev 里的设备节点：抓屏走 X11，不需要直接碰显卡设备
PrivateDevices=yes
# 退出时清掉自己留下的 SysV/POSIX IPC
RemoveIPC=yes
# 不给 KILL 别人的能力（自己进程树内的信号不受影响）
# 注意：这一条会让控制台的 pause 3（冻结输入）仍然可用，
# 因为它只对自己线程发信号
# KillMode 保持默认的 control-group

[Install]
WantedBy=default.target
""" % {
        "home": os.path.expanduser("~"),
        "display": display,
        "xauth": xauth,
        "dispnum": display.lstrip(":").split(".")[0] or "0",
        "cmd": " ".join(cmd),
        "cfgdir": _home(CFG_DIR),
    }


def _run(args, check=True, quiet=False):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        raise SvcError("找不到命令：%s" % args[0])
    except subprocess.TimeoutExpired:
        raise SvcError("命令超时：%s" % " ".join(args))
    if not quiet and p.stdout.strip():
        print(p.stdout.strip())
    if not quiet and p.stderr.strip():
        print(p.stderr.strip(), file=sys.stderr)
    if check and p.returncode != 0:
        raise SvcError("命令失败(%d)：%s" % (p.returncode, " ".join(args)))
    return p


def _have_systemd():
    return os.path.isdir("/run/systemd/system")


def cmd_show(args):
    print(build_unit(args.script, args.port, args.fps, args.token_file,
                     args.display, args.xauth, args.extra))


def cmd_verify(args):
    """不装，只让 systemd 自己检查 unit 语法。"""
    text = build_unit(args.script, args.port, args.fps, args.token_file,
                      args.display, args.xauth, args.extra)
    tool = shutil.which("systemd-analyze")
    if not tool:
        raise SvcError("没有 systemd-analyze，没法静态校验")
    fd, tmp = tempfile.mkstemp(suffix=".service")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        p = _run([tool, "verify", tmp], check=False)
        if p.returncode == 0 and "error" not in (p.stderr or "").lower():
            print("unit 语法通过（systemd-analyze verify）")
            return
        print("unit 有问题，看上面输出")
        sys.exit(1)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def cmd_install(args):
    if os.geteuid() == 0:
        raise SvcError("别用 root 装。这套东西的意义就是「不以 root 跑」，"
                       "root 下装等于把隔离全部作废。换成你自己的账号再跑。")
    if not _have_systemd():
        raise SvcError("这台机器没有运行 systemd（/run/systemd/system 不存在），"
                       "装不了用户服务。容器里请用 console.py 的 daemon 模式。")

    script = os.path.abspath(os.path.expanduser(
        args.script or _home("remote-cmd", "rdlink.py")))
    if not os.path.exists(script):
        raise SvcError("找不到入口脚本：%s（用 --script 指定）" % script)
    token = os.path.abspath(os.path.expanduser(
        args.token_file or _home(CFG_DIR, "token")))
    if not os.path.exists(token):
        raise SvcError("找不到口令文件：%s\n先建一个：\n"
                       "  mkdir -p %s && head -c 32 /dev/urandom | "
                       "base64 | tr -d '\\n' > %s && chmod 600 %s"
                       % (token, _home(CFG_DIR), token, token))

    os.makedirs(_home(".config", "systemd", "user"), exist_ok=True)
    os.makedirs(_home(CFG_DIR), exist_ok=True)

    text = build_unit(script, args.port, args.fps, token,
                      args.display, args.xauth, args.extra)
    p = unit_path()
    with open(p, "w") as f:
        f.write(text)
    os.chmod(p, 0o600)
    print("已写入 %s（0600）" % p)

    _run(["systemctl", "--user", "daemon-reload"])
    _run(["systemctl", "--user", "enable", "--now", UNIT])

    # linger：不登录也把用户管理器拉起来，服务才能开机自启
    if not args.no_linger:
        u = os.environ.get("USER") or os.environ.get("LOGNAME") or ""
        if u:
            p2 = _run(["loginctl", "enable-linger", u], check=False)
            if p2.returncode != 0:
                print("提示：enable-linger 失败（可能要管理员执行 "
                      "`sudo loginctl enable-linger %s`）。"
                      "不开 linger 的话，登录时才会启动。" % u)

    print("\n装好了。检查一下：")
    print("  systemctl --user status %s" % UNIT)
    print("  systemctl --user show %s -p NoNewPrivileges,ProtectSystem" % UNIT)
    print("\n想确认提权真的被封死，在被控端本地跑：")
    print("  systemd-run --user --pipe -p NoNewPrivileges=yes -p "
          "CapabilityBoundingSet= sudo id")
    print("  应当报 sudo 不存在或无权限，而不是给你 root。")


def cmd_status(args):
    if not _have_systemd():
        print("这台机器没有 systemd，服务模式不可用。")
        return
    _run(["systemctl", "--user", "status", UNIT, "--no-pager"], check=False)


def cmd_remove(args):
    if _have_systemd():
        _run(["systemctl", "--user", "disable", "--now", UNIT], check=False)
    p = unit_path()
    if os.path.exists(p):
        os.unlink(p)
        print("已删除 %s" % p)
    if _have_systemd():
        _run(["systemctl", "--user", "daemon-reload"], check=False)


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="把被控端装成当前用户的 systemd 服务（不用 root）")
    ap.add_argument("action",
                    choices=["install", "show", "verify", "status", "remove"])
    ap.add_argument("--port", type=int, default=7950)
    ap.add_argument("--fps", type=float, default=8.0)
    ap.add_argument("--script", default=None, help="rdlink.py 的绝对路径")
    ap.add_argument("--token-file", default=None)
    ap.add_argument("--display", default=None)
    ap.add_argument("--xauth", default=None)
    ap.add_argument("--extra", default="", help="额外参数，原样拼到 ExecStart 后面")
    ap.add_argument("--no-linger", action="store_true",
                    help="不执行 loginctl enable-linger（不开机自启）")
    a = ap.parse_args(argv)

    try:
        {"install": cmd_install, "show": cmd_show, "verify": cmd_verify,
         "status": cmd_status, "remove": cmd_remove}[a.action](a)
    except SvcError as e:
        print("错误：%s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
