"""keyrecv.py —— 键盘事件接收器（自检用，跑在独立进程里）

    python3 keyrecv.py /tmp/keys.jsonl [秒数]

它开一个窗口拿焦点，把所有 KeyPress 追加成 JSON 行写进文件；
收到 F5 时把背景换成红色（用来验证"画面真的变了"）。
独立进程的原因：Tk 和 libX11(ctypes) 在同进程会撞 xcb 连接，注入端必须和它分开。
"""
import json
import sys
import time
import tkinter as tk

out = sys.argv[1]
ttl = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0

root = tk.Tk()
root.geometry("640x420+80+60")
root.title("rdself-keyrecv")
root.configure(bg="#202830")
lab = tk.Label(root, text="RD-SELF", fg="#e8f0f8", bg="#202830",
               font=("TkDefaultFont", 26))
lab.pack(expand=True)


def on_key(e):
    with open(out, "a", encoding="utf-8") as f:
        f.write(json.dumps({"keysym": e.keysym, "state": int(e.state),
                            "char": e.char, "t": round(time.time(), 3)},
                           ensure_ascii=False) + "\n")
    if e.keysym == "F5":
        root.configure(bg="#7a2020")
        lab.configure(bg="#7a2020", text="CHANGED")


root.bind("<KeyPress>", on_key)
root.lift()
root.focus_force()
root.update()
root.after(int(ttl * 1000), root.destroy)
root.mainloop()
