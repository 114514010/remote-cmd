#!/usr/bin/env python3
"""check_mlkem.py —— 用 kyber_py 交叉验证 core/mlkem.py 是否符合 FIPS 203

只测「自己 encaps 自己 decaps」是不够的：一个完全跑偏的实现也能自洽。
这里做双向互操作——我方的公钥交给对方封装、对方解封装，反过来也一样。
两个方向都过，才说明编码、NTT、压缩、采样跟标准一致。

    pip install kyber-py
    python3 tools/check_mlkem.py [轮数]
"""
import os
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "core"))

import mlkem

try:
    from kyber_py.ml_kem import ML_KEM_768 as REF
except ImportError:
    print("没有 kyber-py，跳过跨实现验证：")
    print("  pip install kyber-py")
    sys.exit(0)

rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 50

for i in range(rounds):
    # 方向一：我方出密钥，对方封装，我方解
    ek, dk = mlkem.keygen()
    if len(ek) != REF._ek_size() or len(dk) != REF._dk_size():
        print("长度不一致：%d/%d vs %d/%d"
              % (len(ek), len(dk), REF._ek_size(), REF._dk_size()))
        sys.exit(1)
    k_ref, c = REF.encaps(ek)
    k_mine = mlkem.decaps(dk, c)
    if k_mine != k_ref:
        print("第 %d 轮：我方私钥 + 对方密文 解出的密钥不一致" % i)
        print("  期望 %s" % k_ref.hex())
        print("  实得 %s" % k_mine.hex())
        sys.exit(1)

    # 方向二：对方出密钥，我方封装，对方解
    ek2, dk2 = REF.keygen()
    k_mine2, c2 = mlkem.encaps(ek2)
    k_ref2 = REF.decaps(dk2, c2)
    if k_mine2 != k_ref2:
        print("第 %d 轮：对方私钥 + 我方密文 解出的密钥不一致" % i)
        sys.exit(1)

print("跨实现双向互操作 %d 轮全部通过（我方 ↔ kyber_py ML-KEM-768）" % rounds)
