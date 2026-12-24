"""execgate.py —— 远程命令的危险判定

四档策略（--exec 参数，默认 off）：
    off    不开 exec 通道，协议里 T_EXEC 一律拒（与没有这个功能等价）
    allow  全放：命中危险清单也执行
    ask    打断：命中危险清单先挂住，等人在这台机器上点头；没人答就超时拒
    deny   全禁：命中危险清单直接拒，控制台留一条被拒记录

危险清单在配置文件里，一行一个正则，命中任意一条即视为危险。
文件首次启动自动生成默认内容，可以随便加、随便删、随便注释掉。
改完不用重启：判定时看 mtime，变了就重读。

    Linux / Android : ~/.config/remote-cmd/deny.txt
    Windows         : %APPDATA%\\remote-cmd\\deny.txt
"""
import os
import re
import sys

POLICIES = ("off", "allow", "ask", "deny")

# 默认清单。故意写得保守：宁可多问一句，不愿少拦一次。
DEFAULT_PATTERNS = r"""# remote-cmd 危险命令清单
# 一行一个正则（Python re 语法），命中任意一条就算危险。
#   - 以 # 开头的是注释
#   - 空行忽略
#   - 想让某条失效就把它注释掉，想加就照格式补一行
# 修改后不需要重启服务：下次判定会自动重读。

# 删根 / 递归强删
\brm\s+.*-[a-zA-Z]*[rR]
\brm\s+.*-[a-zA-Z]*[fF].*[rR]

# 写裸设备 / 格式化
\bmkfs(\.[a-z0-9]+)?\b
\bmke2fs\b
\bmkswap\b
\bdd\b[^|;&]*\bof\s*=\s*/dev/
\bwipefs\b
\b(shred|fdisk|sfdisk|parted|gdisk)\b
>\s*/dev/(sd|nvme|hd|vd|mmcblk)

# 权限炸开
\bchmod\s+(-[a-zA-Z]+\s+)*777\s+/(\s|\*|$)
\bchmod\s+-[a-zA-Z]*R[a-zA-Z]*\s+777\s+
\bchown\s+(-[a-zA-Z]+\s+)*[^ ]+\s+/(\s|$)

# 从网上直接管道执行
\b(curl|wget)\b[^|]*\|\s*(ba|z|da|k)?sh

# fork 炸弹
:\s*\(\s*\)\s*\{

# 毁掉版本历史
\bgit\s+push\b[^|;&]*(--force\b|--force-with-lease\b|\s-f\b)
\bgit\s+reset\s+--hard\b

# 清空计划任务 / 关掉关键服务
\bcrontab\s+-r\b
\bsystemctl\s+(mask|disable)\s+(ssh|sshd|network|networking|systemd-)
"""

_cache = {"path": None, "mtime": None, "patterns": []}


def config_dir():
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or os.path.expanduser(r"~\AppData\Roaming")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "remote-cmd")


def config_path():
    return os.path.join(config_dir(), "deny.txt")


def ensure_config():
    """清单文件不存在就生成默认内容。已存在绝不覆盖。返回路径。"""
    p = config_path()
    if os.path.exists(p):
        return p
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(DEFAULT_PATTERNS)
        os.chmod(p, 0o600)
    except OSError:
        pass          # 只读环境（比如打包进只读目录）就别强求，用内置默认
    return p


def load_patterns():
    """读清单并编译。文件没变就用缓存。"""
    p = ensure_config()
    try:
        mtime = os.stat(p).st_mtime
    except OSError:
        mtime = None

    if _cache["path"] == p and _cache["mtime"] == mtime and _cache["patterns"]:
        return _cache["patterns"]

    raw = DEFAULT_PATTERNS
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    except OSError:
        pass

    pats = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            pats.append(re.compile(s))
        except re.error:
            continue      # 写错的正则跳过，不让一条笔误废掉整张表

    _cache.update(path=p, mtime=mtime, patterns=pats)
    return pats


def matched(cmd):
    """返回命中的第一条正则原文，没命中返回 None。"""
    for r in load_patterns():
        try:
            if r.search(cmd):
                return r.pattern
        except Exception:
            continue
    return None


def decide(cmd, policy):
    """返回 (verdict, reason)。verdict ∈ run / ask / deny / off。"""
    if policy == "off":
        return "off", "exec 通道未开启"
    if policy not in POLICIES:
        return "deny", "未知策略 %r，按最严处理" % (policy,)
    hit = matched(cmd)
    if hit is None:
        return "run", ""
    if policy == "allow":
        return "run", "命中危险模式 %s，但策略是 allow" % hit
    if policy == "deny":
        return "deny", "命中危险模式：%s" % hit
    return "ask", "命中危险模式：%s" % hit


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description="测一条命令会被判成什么")
    ap.add_argument("cmd", nargs="+")
    ap.add_argument("--policy", default="ask", choices=POLICIES)
    a = ap.parse_args()
    cmd = " ".join(a.cmd)
    print("清单文件:", config_path())
    print("已载入 %d 条规则" % len(load_patterns()))
    v, why = decide(cmd, a.policy)
    print("命令:", cmd)
    print("策略 %s → %s   %s" % (a.policy, v, why))
