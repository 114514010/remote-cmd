    if proto == "v3" and not peer_pub:
        print("[ctl] 要发 v3 加密，但还没钉住设备公钥。", file=sys.stderr)
