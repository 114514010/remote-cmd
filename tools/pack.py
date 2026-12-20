#!/usr/bin/env python3
"""pack.py —— 按端打三个包，每端只带自己的后端 + 共用的 core

    python3 tools/pack.py

产出 dist/
    remote-cmd-linux.zip     core + linux
    remote-cmd-windows.zip   core + windows
    remote-cmd-android.zip   core + android

包内是平铺的（所有 .py 同一层），所以 python3 rdlink.py serve 这类命令不用改。
legacy/v3 不进任何包：只有 v3 的 MQTT 通道用得到 chancfg/mqtt_min（审计 R-18）。
"""
import os
import shutil
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")

PKGS = {
    "linux": ["linux"],
    "windows": ["windows"],
    "android": ["android"],
}

# 控制端 GUI 三端通用，但 Android/Termux 没有 Tk，不带
SKIP = {"android": {"gui_pro.py"}}

EXTRA = {
    "linux": {"readme": "LINUX.txt"},
    "windows": {"readme": "WINDOWS.txt"},
    "android": {"readme": "ANDROID.txt"},
}


def files_of(d):
    out = []
    base = os.path.join(ROOT, d)
    if not os.path.isdir(base):
        return out
    for name in sorted(os.listdir(base)):
        p = os.path.join(base, name)
        if name == "__pycache__":
            continue
        if os.path.isfile(p):
            out.append((p, name))
    return out


def stage(plat, dest):
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest)
    skip = SKIP.get(plat, set())
    for f, name in files_of("core"):
        if name in skip:
            continue
        shutil.copy2(f, os.path.join(dest, name))
    for d in PKGS[plat]:
        for f, name in files_of(d):
            shutil.copy2(f, os.path.join(dest, name))
    rp = os.path.join(ROOT, "docs", EXTRA[plat]["readme"])
    if os.path.exists(rp):
        shutil.copy2(rp, os.path.join(dest, "README-" + plat.upper() + ".txt"))


def build(plat):
    dest = os.path.join(DIST, "_stage_" + plat)
    stage(plat, dest)
    zpath = os.path.join(DIST, "remote-cmd-%s.zip" % plat)
    if os.path.exists(zpath):
        os.remove(zpath)
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for name in sorted(os.listdir(dest)):
            z.write(os.path.join(dest, name), name)
    shutil.rmtree(dest, ignore_errors=True)
    return zpath


def main():
    os.makedirs(DIST, exist_ok=True)
    for plat in PKGS:
        z = build(plat)
        n = len(zipfile.ZipFile(z).namelist())
        print("%-24s %7d B  %2d 文件" % (os.path.basename(z), os.path.getsize(z), n))
    # 顺带留一份可直接运行的平铺目录，方便本地真跑
    for plat in PKGS:
        stage(plat, os.path.join(DIST, "run-" + plat))
    print("平铺运行目录：dist/run-linux  dist/run-windows  dist/run-android")


if __name__ == "__main__":
    main()
