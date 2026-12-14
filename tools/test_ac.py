#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import socket, sys
sys.path.insert(0, "/opt/portal-auth")
from app import portal_protocol as pp

SECRET = b"admin123"
for port in (2000, 50100):
    for secret in (b"admin123", b"portal@2026", b""):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", 0))
        s.settimeout(2)
        p = pp.PortalPacket(type=pp.REQ_CHALLENGE, auth_type=pp.AUTH_CHAP,
                            serial_no=7, req_id=0, user_ip="192.168.6.50",
                            attrs={pp.ATTR_USERNAME: "demo"})
        s.sendto(pp.encode(p, secret), ("192.168.3.1", port))
        try:
            data, addr = s.recvfrom(4096)
            print("port %d secret %s: RECV %d bytes" % (port, secret, len(data)))
            print("  hex:", data.hex())
            r = pp.decode(data)
            print("  ", r.type_name, "err", r.err_code)
        except socket.timeout:
            print("port %d secret %s: TIMEOUT" % (port, secret))
        s.close()
