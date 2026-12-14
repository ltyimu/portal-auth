# -*- coding: utf-8 -*-
"""
华为 Portal V2.0 协议编解码（严格遵循《华为公司宽带产品Portal协议标准V2.0》）

报文头 32 字节：
  Ver(1) Type(1) PAP/CHAP(1) Rsvd(1) SerialNo(2) ReqID(2)
  UserIP(4) UserPort(2) ErrCode(1) AttrNum(1) Authenticator(16)
属性 TLV：AttrType(1) AttrLen(1) AttrValue，AttrLen = AttrValue长度 + 2
验证字：Authenticator 字段填 0 参与计算，MD5(整个报文 + Secret)
"""

import hashlib
import hmac
import ipaddress
import struct
from dataclasses import dataclass, field

VER_V2 = 0x02
AUTH_CHAP = 0x00
AUTH_PAP = 0x01

# 报文类型
REQ_CHALLENGE = 0x01
ACK_CHALLENGE = 0x02
REQ_AUTH = 0x03
ACK_AUTH = 0x04
REQ_LOGOUT = 0x05
ACK_LOGOUT = 0x06
AFF_ACK_AUTH = 0x07
NTF_LOGOUT = 0x08
REQ_INFO = 0x09
ACK_INFO = 0x0A

TYPE_NAMES = {
    REQ_CHALLENGE: "REQ_CHALLENGE", ACK_CHALLENGE: "ACK_CHALLENGE",
    REQ_AUTH: "REQ_AUTH", ACK_AUTH: "ACK_AUTH",
    REQ_LOGOUT: "REQ_LOGOUT", ACK_LOGOUT: "ACK_LOGOUT",
    AFF_ACK_AUTH: "AFF_ACK_AUTH", NTF_LOGOUT: "NTF_LOGOUT",
    REQ_INFO: "REQ_INFO", ACK_INFO: "ACK_INFO",
}

# 属性类型（华为标准）
ATTR_USERNAME = 0x01
ATTR_PASSWORD = 0x02
ATTR_CHALLENGE = 0x03
ATTR_CHAPPASSWORD = 0x04
ATTR_TEXTINFO = 0x05
ATTR_SESSIONID = 0x06  # 非标准扩展，本地会话映射用
ATTR_MAC = 0x0B        # 终端 MAC（华为扩展，NTF_LOGOUT 会携带；下线时用于精确匹配用户）

ERR_SUCCESS = 0x00


@dataclass
class PortalPacket:
    ver: int = VER_V2
    type: int = 0
    auth_type: int = AUTH_CHAP
    serial_no: int = 0
    req_id: int = 0
    user_ip: str = "0.0.0.0"
    user_port: int = 0
    err_code: int = 0
    authenticator: bytes = b"\x00" * 16
    attrs: dict = field(default_factory=dict)

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.type, "UNKNOWN(0x%02x)" % self.type)


def ip_to_bytes(ip: str) -> bytes:
    try:
        return ipaddress.ip_address(ip).packed
    except Exception:
        return b"\x00\x00\x00\x00"


def bytes_to_ip(data: bytes) -> str:
    if len(data) >= 4:
        return str(ipaddress.ip_address(data[:4]))
    return "0.0.0.0"


def chap_password(chap_id: int, password: str, challenge: bytes) -> bytes:
    """华为V2.0 CHAP：MD5(ID + 明文密码 + Challenge)，返回16字节摘要。"""
    md5 = hashlib.md5()
    md5.update(bytes([chap_id & 0xFF]))
    md5.update(password.encode("utf-8"))
    md5.update(challenge)
    return md5.digest()


def _build_header(pkt: PortalPacket, authenticator: bytes) -> bytes:
    return struct.pack(
        "!BBBBHHIHBB",
        pkt.ver & 0xFF, pkt.type & 0xFF, pkt.auth_type & 0xFF, 0,  # Ver Type PAP/CHAP Rsvd
        pkt.serial_no & 0xFFFF, pkt.req_id & 0xFFFF,               # SerialNo ReqID
        int(ipaddress.ip_address(pkt.user_ip)),                    # UserIP 4字节
        pkt.user_port & 0xFFFF,                                    # UserPort 2字节
        pkt.err_code & 0xFF, len(pkt.attrs) & 0xFF,                # ErrCode AttrNum
    ) + authenticator


def _build_attrs(attrs: dict) -> bytes:
    body = bytearray()
    for attr_type, value in attrs.items():
        if isinstance(value, str):
            value = value.encode("utf-8")
        body.append(attr_type & 0xFF)
        body.append((len(value) + 2) & 0xFF)
        body.extend(value)
    return bytes(body)


def authenticator_value(pkt: PortalPacket, secret: bytes,
                        request_auth: bytes | None = None) -> bytes:
    """
    计算验证字：Authenticator 填0，MD5(头(Auth=0) + 属性 + [请求验证字] + secret)
    华为V2.0标准请求/响应验证字均参照RADIUS计费方式，secret在末尾。
    """
    head = _build_header(pkt, b"\x00" * 16)
    attrs = _build_attrs(pkt.attrs)
    m = hashlib.md5()
    m.update(head)
    m.update(attrs)
    if request_auth:
        m.update(request_auth)
    m.update(secret)
    return m.digest()


def encode(pkt: PortalPacket, secret: bytes = b"",
           request_auth: bytes | None = None) -> bytes:
    auth = authenticator_value(pkt, secret, request_auth) if secret else pkt.authenticator
    return _build_header(pkt, auth) + _build_attrs(pkt.attrs)


def verify_authenticator(data: bytes, secret: bytes,
                         request_auth: bytes | None = None) -> bool:
    pkt = decode(data)
    calc = authenticator_value(pkt, secret, request_auth)
    return hmac.compare_digest(calc, pkt.authenticator)


def decode(data: bytes) -> PortalPacket:
    if len(data) < 32:
        raise ValueError("Portal V2.0 报文过短，最少32字节，实际%d" % len(data))
    (ver, ptype, auth_type, rsvd, serial_no, req_id,
     user_ip_int, user_port, err_code, attr_num) = struct.unpack("!BBBBHHIHBB", data[:16])
    pkt = PortalPacket(
        ver=ver, type=ptype, auth_type=auth_type,
        serial_no=serial_no, req_id=req_id,
        user_ip=str(ipaddress.ip_address(user_ip_int)),
        user_port=user_port, err_code=err_code, authenticator=data[16:32])

    offset = 32
    for _ in range(attr_num):
        if offset + 2 > len(data):
            break
        attr_type = data[offset]
        attr_len = data[offset + 1]
        if attr_len < 2 or offset + attr_len > len(data):
            break
        value = data[offset + 2:offset + attr_len]
        pkt.attrs[attr_type] = value.rstrip(b"\x00")
        offset += attr_len
    return pkt


def get_str(attrs: dict, key: int, default: str = "") -> str:
    v = attrs.get(key)
    return v.decode("utf-8", "ignore") if v is not None else default
