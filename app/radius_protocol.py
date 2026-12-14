# -*- coding: utf-8 -*-
"""
RADIUS 协议编解码模块（RFC 2865 / 2866 / 3579）
支持 Access-Request/Accept/Reject、Accounting、CoA/Disconnect。
"""

import hashlib
import hmac
import struct

# 报文类型 Code
ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2
ACCESS_REJECT = 3
ACCOUNTING_REQUEST = 4
ACCOUNTING_RESPONSE = 5
ACCESS_CHALLENGE = 11
DISCONNECT_REQUEST = 40
DISCONNECT_ACK = 41
DISCONNECT_NAK = 42
COA_REQUEST = 43
COA_ACK = 44
COA_NAK = 45

CODE_NAMES = {
    ACCESS_REQUEST: "Access-Request", ACCESS_ACCEPT: "Access-Accept",
    ACCESS_REJECT: "Access-Reject", ACCOUNTING_REQUEST: "Accounting-Request",
    ACCOUNTING_RESPONSE: "Accounting-Response", ACCESS_CHALLENGE: "Access-Challenge",
    DISCONNECT_REQUEST: "Disconnect-Request", DISCONNECT_ACK: "Disconnect-ACK",
    DISCONNECT_NAK: "Disconnect-NAK", COA_REQUEST: "CoA-Request",
    COA_ACK: "CoA-ACK", COA_NAK: "CoA-NAK",
}

# 属性类型
A_USER_NAME = 1
A_USER_PASSWORD = 2
A_CHAP_PASSWORD = 3
A_NAS_IP_ADDRESS = 4
A_NAS_PORT = 5
A_SERVICE_TYPE = 6
A_FRAMED_IP_ADDRESS = 8
A_FILTER_ID = 11
A_REPLY_MESSAGE = 18
A_STATE = 24
A_VENDOR_SPECIFIC = 26
A_CALLED_STATION_ID = 30
A_CALLING_STATION_ID = 31
A_NAS_IDENTIFIER = 32
A_ACCT_STATUS_TYPE = 40
A_ACCT_INPUT_OCTETS = 42
A_ACCT_OUTPUT_OCTETS = 43
A_ACCT_SESSION_ID = 44
A_ACCT_AUTHENTIC = 45
A_ACCT_SESSION_TIME = 46
A_ACCT_INPUT_PACKETS = 47
A_ACCT_OUTPUT_PACKETS = 48
A_ACCT_TERMINATE_CAUSE = 49
A_NAS_PORT_TYPE = 61
A_CHAP_CHALLENGE = 60
A_MESSAGE_AUTHENTICATOR = 80
A_ACCT_INTERIM_INTERVAL = 85  # Acct-Interim-Interval：实时计费上报周期(秒)

ACCT_START = 1
ACCT_STOP = 2
ACCT_INTERIM_UPDATE = 3
ACCT_STATUS_NAMES = {ACCT_START: "Start", ACCT_STOP: "Stop", ACCT_INTERIM_UPDATE: "Interim-Update"}

TERMINATE_CAUSE = {
    1: "user-request", 2: "lost-carrier", 3: "lost-service", 4: "idle-timeout",
    5: "session-timeout", 6: "admin-reset", 7: "admin-reboot", 8: "port-error",
    9: "admin-reboot", 10: "nas-error", 15: "service-unavailable", 18: "admin-clear",
}


def _md5(*parts: bytes) -> bytes:
    m = hashlib.md5()
    for p in parts:
        m.update(p)
    return m.digest()


def encrypt_password(password: str, secret: bytes, authenticator: bytes) -> bytes:
    """RFC 2865 User-Password 加密算法。"""
    pwd = password.encode("utf-8")
    pwd = pwd + b"\x00" * ((16 - len(pwd) % 16) % 16)  # 填充到16倍数
    result = bytearray()
    prev = authenticator
    for i in range(0, len(pwd), 16):
        block = pwd[i:i + 16]
        digest = _md5(secret + prev)
        result.extend(bytes(a ^ b for a, b in zip(block, digest)))
        prev = bytes(result[-16:])
    return bytes(result)


def decrypt_password(cipher: bytes, secret: bytes, authenticator: bytes) -> str:
    """RFC 2865 User-Password 解密算法。"""
    result = bytearray()
    prev = authenticator
    for i in range(0, len(cipher), 16):
        block = cipher[i:i + 16]
        digest = _md5(secret + prev)
        plain = bytes(a ^ b for a, b in zip(block, digest))
        result.extend(plain)
        prev = block
    return result.rstrip(b"\x00").decode("utf-8", "ignore")


def response_authenticator(code: int, ident: int, attrs: bytes,
                           request_auth: bytes, secret: bytes) -> bytes:
    """Access-Accept/Reject 的 Response Authenticator。"""
    length = 20 + len(attrs)
    return _md5(bytes([code, ident]) + struct.pack("!H", length) +
                request_auth + attrs + secret)


def accounting_response_authenticator(code: int, ident: int, attrs: bytes,
                                      request_auth: bytes, secret: bytes) -> bytes:
    """Accounting-Response 的 Response Authenticator（RFC 2866）。

    MD5(Code + ID + Length + RequestAuthenticator + Attributes + Secret)
    RequestAuthenticator 必须是对应 Accounting-Request 报文头里的 16 字节验证字，
    不能全零。写全零会导致 AC 校验失败并反复重传，最终判定计费失败把用户下线。
    """
    length = 20 + len(attrs)
    return _md5(bytes([code, ident]) + struct.pack("!H", length) +
                request_auth + attrs + secret)


def accounting_authenticator(code: int, ident: int, attrs: bytes, secret: bytes) -> bytes:
    """Accounting-Request 的 Request Authenticator（RFC 2866，16 字节零填充）。

    仅用于构造测试/主动请求报文；应答报文请用 accounting_response_authenticator。
    """
    length = 20 + len(attrs)
    return _md5(bytes([code, ident]) + struct.pack("!H", length) +
                b"\x00" * 16 + attrs + secret)


def ip_to_bytes(ip: str) -> bytes:
    """点分十进制 IP -> 4 字节二进制。"""
    try:
        return bytes(int(x) for x in ip.strip().split("."))
    except Exception:
        return b"\x00\x00\x00\x00"


def make_attr(attr_type: int, value) -> bytes:
    # IP 类属性必须是 4 字节二进制
    if attr_type in (A_NAS_IP_ADDRESS, A_FRAMED_IP_ADDRESS) and isinstance(value, str):
        value = ip_to_bytes(value)
    elif isinstance(value, str):
        value = value.encode("utf-8")
    elif isinstance(value, int):
        value = struct.pack("!I", value)
    return bytes([attr_type & 0xFF, (len(value) + 2) & 0xFF]) + value


def encode_packet(code: int, ident: int, authenticator: bytes, attrs: list[tuple]) -> bytes:
    """attrs: [(type, value), ...]"""
    body = b"".join(make_attr(t, v) for t, v in attrs)
    length = 20 + len(body)
    return struct.pack("!BBH", code & 0xFF, ident & 0xFF, length) + authenticator + body


def decode_packet(data: bytes) -> dict:
    """返回 dict: code, ident, authenticator, attrs(dict[type]=value原始bytes), raw_attrs"""
    if len(data) < 20:
        raise ValueError("RADIUS 报文过短")
    code, ident, length = struct.unpack("!BBH", data[:4])
    if length != len(data):
        raise ValueError("RADIUS 报文长度不匹配: header=%d actual=%d" % (length, len(data)))
    authenticator = data[4:20]
    attrs = {}
    offset = 20
    while offset + 2 <= len(data):
        a_type = data[offset]
        a_len = data[offset + 1]
        if a_len < 2 or offset + a_len > len(data):
            break
        value = data[offset + 2:offset + a_len]
        attrs[a_type] = value  # 多值属性仅保留最后一个，够用
        offset += a_len
    return {"code": code, "ident": ident, "authenticator": authenticator,
            "attrs": attrs, "raw_attrs": data[20:], "length": length}


def get_str(attrs: dict, key: int, default: str = "") -> str:
    v = attrs.get(key)
    return v.decode("utf-8", "ignore") if v is not None else default


def get_ip(attrs: dict, key: int, default: str = "") -> str:
    v = attrs.get(key)
    if v is None or len(v) < 4:
        return default
    # 兼容文本型 IP（部分 AC 用 Calling-Station-Id 传文本）
    if len(v) >= 7 and b"." in v:
        return v.decode("utf-8", "ignore")
    return ".".join(str(b) for b in v[:4])


def get_int(attrs: dict, key: int, default: int = 0) -> int:
    v = attrs.get(key)
    if v is None:
        return default
    try:
        return struct.unpack("!I", v[:4])[0]
    except struct.error:
        return default


def chap_verify(chap_password: bytes, password: str, challenge: bytes) -> bool:
    """
    RFC 2865 CHAP 验证。
    CHAP-Password(3) = 1字节CHAP-ID + 16字节 MD5(ID + password + challenge)
    challenge 来自 CHAP-Challenge(60)，缺省用 Request Authenticator。
    """
    if len(chap_password) < 17:
        return False
    chap_id = chap_password[0]
    response_hash = chap_password[1:17]
    expected = _md5(bytes([chap_id]) + password.encode("utf-8") + challenge)
    return hmac.compare_digest(response_hash, expected)


def message_authenticator(code: int, ident: int, authenticator: bytes,
                          attrs: list[tuple], secret: bytes) -> bytes:
    """
    RFC 3579 Message-Authenticator (属性80) 计算：
    HMAC-MD5(Code+ID+Length+Authenticator+属性(MA字段本身置16字节0), secret)
    """
    # 构造临时报文，MA 属性先置零
    tmp_attrs = []
    for t, v in attrs:
        if t == A_MESSAGE_AUTHENTICATOR:
            tmp_attrs.append((t, b"\x00" * 16))
        else:
            tmp_attrs.append((t, v))
    tmp = encode_packet(code, ident, authenticator, tmp_attrs)
    return hmac.new(secret, tmp, hashlib.md5).digest()


def verify_message_authenticator(data: bytes, secret: bytes) -> bool:
    """校验请求报文中的 Message-Authenticator，返回 (是否通过, 是否存在)。"""
    pkt = decode_packet(data)
    ma_value = pkt["attrs"].get(A_MESSAGE_AUTHENTICATOR)
    if ma_value is None or len(ma_value) < 16:
        return True, False  # 无 MA 属性，跳过校验
    # 定位 MA 属性在原始报文中的偏移并置零
    offset = 20
    ma_offset = -1
    while offset + 2 <= len(data):
        a_type, a_len = data[offset], data[offset + 1]
        if a_type == A_MESSAGE_AUTHENTICATOR:
            ma_offset = offset + 2
            break
        if a_len < 2:
            break
        offset += a_len
    if ma_offset < 0:
        return True, False
    tmp = bytearray(data)
    for i in range(ma_offset, ma_offset + 16):
        tmp[i] = 0
    calc = hmac.new(secret, bytes(tmp), hashlib.md5).digest()
    return hmac.compare_digest(ma_value[:16], calc), True
