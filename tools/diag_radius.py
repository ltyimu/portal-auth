#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""RADIUS 诊断工具：抓包分析 AC 发来的认证请求，验证 Authenticator 与密钥。"""
import socket
import struct
import sys
import hashlib
import time

sys.path.insert(0, "/opt/portal-auth")
from app import radius_protocol as rp

SECRET = None
try:
    import configparser
    cfg = configparser.ConfigParser()
    cfg.read("/opt/portal-auth/config.ini", encoding="utf-8")
    SECRET = cfg.get("radius", "secret").encode()
except Exception:
    SECRET = b"admin123"

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 1812
DURATION = int(sys.argv[2]) if len(sys.argv) > 2 else 20
COUNT = int(sys.argv[3]) if len(sys.argv) > 3 else 3

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", PORT))
s.settimeout(2)
print("诊断监听 UDP %d，密钥=%s，等待 %d 秒或 %d 个报文..." % (PORT, SECRET.decode(), DURATION, COUNT))
deadline = time.time() + DURATION
got = 0
while time.time() < deadline and got < COUNT:
    try:
        data, addr = s.recvfrom(4096)
    except socket.timeout:
        continue
    got += 1
    print("\n" + "=" * 60)
    print("报文 #%d from %s 长度=%d" % (got, addr, len(data)))
    try:
        p = rp.decode_packet(data)
    except Exception as e:
        print("解码失败:", e)
        print("原始hex:", data.hex())
        continue
    print("Code=%s (%d) ID=%d" % (rp.CODE_NAMES.get(p["code"], "?"), p["code"], p["ident"]))
    print("Authenticator:", p["authenticator"].hex())
    print("属性列表:")
    for t, v in p["attrs"].items():
        name = {
            1: "User-Name", 2: "User-Password", 3: "CHAP-Password", 4: "NAS-IP",
            5: "NAS-Port", 6: "Service-Type", 8: "Framed-IP", 30: "Called-Station-Id",
            31: "Calling-Station-Id", 32: "NAS-Identifier", 40: "Acct-Status-Type",
            44: "Acct-Session-Id", 60: "CHAP-Challenge", 61: "NAS-Port-Type",
            80: "Message-Authenticator", 26: "Vendor-Specific",
        }.get(t, "Type%d" % t)
        if t in (2, 3, 80, 26):
            print("  [%d] %-22s len=%d hex=%s" % (t, name, len(v), v.hex()))
        else:
            print("  [%d] %-22s %s" % (t, name, v.decode("utf-8", "ignore")))
    # 验证 Message-Authenticator (属性80)
    # RFC3579: HMAC-MD5(Code+ID+Length+RequestAuth+所有属性(MA字段置零), secret)
    ma = p["attrs"].get(80)
    if ma:
        print("\n>>> 发现 Message-Authenticator，正在验证...")
        offset = 20
        ma_offset = None
        while offset + 2 <= len(data):
            at, al = data[offset], data[offset + 1]
            if at == 80:
                ma_offset = offset
                break
            offset += al
        if ma_offset:
            tmp = bytearray(data)
            for i in range(ma_offset + 2, ma_offset + 2 + 16):
                tmp[i] = 0
            import hmac
            calc = hmac.new(SECRET, bytes(tmp), hashlib.md5).digest()
            print("  MA 报文中值:", ma.hex())
            print("  MA 计算值  :", calc.hex())
            print("  MA 校验结果:", "✓ 一致(密钥正确)" if ma == calc else "✗ 不一致(密钥错误!)")
    # 尝试 PAP 密码解密
    up = p["attrs"].get(2)
    if up:
        try:
            print("  PAP 解密密码:", rp.decrypt_password(up, SECRET, p["authenticator"]))
        except Exception as e:
            print("  PAP 解密失败:", e)
s.close()
print("\n诊断完成，共捕获 %d 个报文" % got)
