#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""测试不同源端口/目标端口组合，找出 AC 响应配置"""
import socket, sys, threading, time
sys.path.insert(0, "/opt/portal-auth")
from app import portal_protocol as pp

SECRET = b"admin123"
# (本地端口, 目标端口)
combos = [(2000, 2000), (50100, 2000), (2000, 50100), (5011, 2000), (0, 2000)]

for local, remote in combos:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(("0.0.0.0", local))
    except OSError as e:
        print("local %d bind fail: %s" % (local, e))
        s.close()
        continue
    s.settimeout(2)
    p = pp.PortalPacket(type=pp.REQ_CHALLENGE, auth_type=pp.AUTH_CHAP,
                        serial_no=7, req_id=0, user_ip="192.168.6.50",
                        attrs={pp.ATTR_USERNAME: "demo"})
    s.sendto(pp.encode(p, SECRET), ("192.168.3.1", remote))
    got = False
    try:
        data, addr = s.recvfrom(4096)
        print("local %d -> AC %d: RECV %d bytes from %s" % (local, remote, len(data), addr))
        print("   hex:", data.hex()[:120])
        r = pp.decode(data)
        print("   ", r.type_name)
        got = True
    except socket.timeout:
        pass
    if not got:
        print("local %d -> AC %d: TIMEOUT" % (local, remote))
    s.close()
