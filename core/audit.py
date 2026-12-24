"""audit.py —— 审计日志（S2）

谁、何时、从哪、做了什么、持续多久。JSONL 一行一条，追加入库，可直接导出。
文件 0600；不记录口令、不记录配对码原文（只记是否通过）。
"""
import json
import os
import time

import pairing

PATH = os.path.join(pairing.cfg_dir(), "audit.log")


def record(event, peer="", remote="", **extra):
    rec = {"ts": int(time.time()), "event": event,
           "peer": (peer or "")[:16], "remote": remote or ""}
    rec.update({k: v for k, v in extra.items() if v is not None})
    line = json.dumps(rec, ensure_ascii=False, sort_keys=True)
    try:
        fd = os.open(PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    return rec


def read(limit=0):
    if not os.path.exists(PATH):
        return []
    out = []
    with open(PATH, encoding="utf-8") as f:
        for ln in f:
            ln = ln.strip()
            if not ln:
                continue
            try:
                out.append(json.loads(ln))
            except ValueError:
                continue
    return out[-limit:] if limit else out


def export_csv(path):
    rows = read()
    keys = ["ts", "event", "peer", "remote", "detail", "duration", "result"]
    with open(path, "w", encoding="utf-8") as f:
        f.write(",".join(keys) + "\n")
        for r in rows:
            f.write(",".join(_cell(r.get(k, "")) for k in keys) + "\n")
    return len(rows)


_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _cell(v):
    """CSV 单元格。detail 里有远端可控内容，以 = + - @ 开头会被 Excel 当公式执行，
    前面加个单引号把它钉成纯文本。"""
    if v is None:
        return ""
    s = str(v)
    if s[:1] in _FORMULA_LEAD:
        s = "'" + s
    return '"' + s.replace('"', '""') + '"' if ("," in s or '"' in s) else s
