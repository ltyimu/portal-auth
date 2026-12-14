#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""监听多个 UDP 端口，捕获 AC 主动发来的报文，分析 Portal 协议方向。"""
import socket, threading, time, sys
sys.path.insert(0, "/opt/portal-auth")
from app import portal_protocol as pp

PORTS = [2000, 2001, 50100, 1812, 1813]
stop = False

def listen(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
    except OSError as e:
        print("[port %d] 绑定失败(可能被占用): %s" % (port, e))
        return
    s.settimeout(1)
    while not stop:
        try:
            data, addr = s.recvfrom(4096)
        except socket.timeout:
            continue
        print("\n[port %d] 收到来自 %s 的 %d 字节报文" % (port, addr, len(data)))
        print("  hex:", data.hex())
        try:
            p = pp.decode(data)
            print("  Portal解析: type=%s seq=%d attrs=%s" % (
                p.type_name, p.seq, {k: v.hex() for k, v in p.attrs.items()}))
        except Exception as e:
            print("  非Portal报文:", e)
    s.close()

threads = []
for p in PORTS:
    t = threading.Thread(target=listen, args=(p,), daemon=True)
    t.start()
    threads.append(t)
print("监听端口 %s，等待 30 秒（请在 AC 上触发 Portal 测试）..." % PORTS)
time.sleep(30)
stop = True
print("监听结束")
