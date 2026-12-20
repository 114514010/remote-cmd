"""rdself.py —— Linux 桌面能力自检（抓屏 / 差分 / 注入 / 键盘事件）

跑法：
    python3 rdself.py                 # 用当前 DISPLAY
    python3 rdself.py --png /tmp/x.png

输出全是实测数字，任何一项失败都会明确说失败原因。
"""
import argparse
import os
import sys
import time

import x11screen
import x11input


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--png", default="rdself-frame.png")
    ap.add_argument("--display", default=None)
    args = ap.parse_args()

    print("DISPLAY = %r" % (args.display or os.environ.get("DISPLAY")))

    # 1. 抓屏
    t0 = time.time()
    try:
        s = x11screen.X11Screen(args.display)
    except x11screen.ScreenError as e:
        print("[抓屏] FAIL  %s" % e)
        return 2
    print("[抓屏] OK    %dx%d depth=%d   打开 %.0f ms"
          % (s.width, s.height, s.depth, (time.time() - t0) * 1000))

    t0 = time.time()
    raw = s.grab()
    t_grab = (time.time() - t0) * 1000
    n = x11screen.write_png(args.png, s.width, s.height, raw)
    print("[抓屏] 一帧 %.1f ms  RGB %d 字节  → %s (%d 字节)" % (t_grab, len(raw), args.png, n))

    # 2. 全量帧编码 + 解码往返
    s.prev = None
    t0 = time.time()
    pkt = s.frame("light")
    t_enc = (time.time() - t0) * 1000
    t0 = time.time()
    w2, h2, back = x11screen.decode_frame(pkt)
    t_dec = (time.time() - t0) * 1000
    same = back == raw
    print("[编码] 全量 %.1f ms  → %d 字节（压缩比 %.1fx）  解码 %.1f ms  往返一致=%s"
          % (t_enc, len(pkt), len(raw) / max(1, len(pkt)), t_dec, same))
    if not same:
        print("[编码] FAIL 解码结果和原图不一致")

    # 3. 静止画面应零脏块
    time.sleep(0.3)
    pkt2 = s.frame("light")
    cnt = x11screen.HDR.unpack_from(pkt2, 0)[4]
    print("[差分] 静止第二帧 脏块=%d  包大小=%d 字节" % (cnt, len(pkt2)))

    # 4. 注入：鼠标
    try:
        i = x11input.X11Input(args.display)
    except x11input.InputError as e:
        print("[注入] FAIL  %s" % e)
        return 3

    tx, ty = s.width // 3, s.height // 3
    i.move(tx, ty)
    time.sleep(0.15)
    px, py = i.pos()
    print("[注入] 鼠标 move(%d,%d) → 回读 (%d,%d)  %s"
          % (tx, ty, px, py, "命中" if (px, py) == (tx, ty) else "偏差 %d,%d" % (px - tx, py - ty)))

    # 5. 注入：键盘（另起一个进程当接收器；同进程 Tk 和 libX11 会撞 xcb）
    import json
    import subprocess
    import tempfile

    klog = tempfile.mktemp(suffix="-keys.jsonl")
    here = os.path.dirname(os.path.abspath(__file__))
    recv = subprocess.Popen([sys.executable, os.path.join(here, "keyrecv.py"), klog, "25"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        win = None
        for _ in range(60):
            time.sleep(0.2)
            r = subprocess.run(["xdotool", "search", "--name", "rdself-keyrecv"],
                               capture_output=True, text=True)
            if r.stdout.strip():
                win = r.stdout.strip().splitlines()[-1]
                break
        if not win:
            print("[注入] 键盘接收器窗口没出现，跳过键盘测试")
        else:
            print("[注入] 键盘接收器窗口 id=%s" % win)
            # 点一下窗口，确保焦点
            i.move(400, 260)
            i.click(1)
            time.sleep(0.4)

            def read_keys():
                time.sleep(0.25)
                try:
                    with open(klog, encoding="utf-8") as f:
                        return [json.loads(x) for x in f if x.strip()]
                except FileNotFoundError:
                    return []

            i.tap("a")
            ka = read_keys()
            i.combo("ctrl+b")
            kb = read_keys()
            kb2 = [x for x in kb if x not in ka]
            print("[注入] 键盘 'a'      → 收到 %s"
                  % [x["keysym"] for x in ka])
            print("[注入] 键盘 'ctrl+b' → 收到 %s（state 含 Ctrl 位=%s）"
                  % ([x["keysym"] for x in kb2],
                     any(x["state"] & 0x4 for x in kb2)))

            # 画面变化 → 脏块（让接收器把背景改红）
            s.prev = None
            s.frame("light")
            i.tap("F5")
            time.sleep(0.5)
            pkt3 = s.frame("light")
            cnt3 = x11screen.HDR.unpack_from(pkt3, 0)[4]
            print("[差分] 按下 F5 后窗口变红 脏块=%d  包大小=%d 字节（%s）"
                  % (cnt3, len(pkt3), "画面确实变了" if cnt3 > 0 else "没检测到变化"))
            p2 = args.png.replace(".png", "-2.png")
            x11screen.write_png(p2, s.width, s.height, s.grab())
            print("[抓屏] 变化后整屏 → %s" % p2)
    finally:
        recv.terminate()
        try:
            recv.wait(3)
        except Exception:
            recv.kill()


    i.close()
    s.close()
    print("完成。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
