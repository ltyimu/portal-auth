# -*- coding: utf-8 -*-
"""
Portal V2.0 客户端：CHAP 认证全流程
REQ_CHALLENGE -> ACK_CHALLENGE -> REQ_AUTH -> ACK_AUTH -> AFF_ACK_AUTH
所有报文携带16字节验证字；UserIP填在报文头字段。
"""

import logging
import queue
import random
import socket
import threading

from . import portal_protocol as pp

logger = logging.getLogger("portal.client")


class PortalClient:
    def __init__(self, ac_ip: str, ac_port: int, local_port: int,
                 secret: str, timeout: float = 3.0, retry: int = 2):
        self.ac_ip = ac_ip
        self.ac_port = ac_port
        self.secret = secret.encode("utf-8") if secret else b""
        self.timeout = timeout
        self.retry = retry
        self._serial = random.randint(1, 60000)
        self._lock = threading.Lock()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("0.0.0.0", local_port))
        self._sock.settimeout(0.5)
        self._responses: queue.Queue = queue.Queue()
        self._running = True
        self._listener = threading.Thread(target=self._listen_loop, daemon=True,
                                          name="portal-listener")
        self._listener.start()

    def next_serial(self) -> int:
        with self._lock:
            self._serial = (self._serial + 1) & 0xFFFF
            return self._serial or 1

    def _listen_loop(self):
        while self._running:
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                pkt = pp.decode(data)
            except Exception as e:  # noqa: BLE001
                logger.debug("忽略非法Portal报文 from %s: %s", addr, e)
                continue
            if pkt.type in (pp.ACK_CHALLENGE, pp.ACK_AUTH, pp.ACK_LOGOUT, pp.ACK_INFO):
                self._responses.put(pkt)
            elif pkt.type == pp.REQ_INFO:
                resp = pp.PortalPacket(type=pp.ACK_INFO, serial_no=pkt.serial_no,
                                       req_id=pkt.req_id, user_ip=pkt.user_ip, err_code=0)
                self._sock.sendto(pp.encode(resp, self.secret), addr)
                logger.info("响应AC探测 ACK_INFO -> %s", addr)
            elif pkt.type == pp.NTF_LOGOUT:
                username = pp.get_str(pkt.attrs, pp.ATTR_USERNAME)
                # 诊断：记录 NTF_LOGOUT 完整属性与来源，用于确认 AC 踢下线原因
                logger.info("NTF_LOGOUT详情 from=%s ip=%s errcode=%s attrs=%s",
                            addr, pkt.user_ip, pkt.err_code,
                            {k: v.hex() for k, v in pkt.attrs.items()})
                try:
                    from . import database as db
                    # 不下线会话：华为AC在Portal认证成功后1~2秒会发NTF_LOGOUT同步，
                    # 此时用户实际在线。真正的下线以 RADIUS 计费 Stop 为准。
                    # 这里仅记录日志，供审计。
                    db.add_log(username or "(AC)", pkt.user_ip, "ntf_logout",
                               "AC通知下线(errcode=%s)" % pkt.err_code)
                    logger.info("AC通知下线 user=%s ip=%s（不下线会话，等待计费Stop）",
                                username, pkt.user_ip)
                except Exception as e:  # noqa: BLE001
                    logger.warning("处理NTF_LOGOUT失败: %s", e)

    def _send_recv(self, pkt: pp.PortalPacket, expect_type: int):
        payload = pp.encode(pkt, self.secret)
        last_err = None
        for attempt in range(self.retry + 1):
            try:
                self._sock.sendto(payload, (self.ac_ip, self.ac_port))
                resp, waited = None, 0.0
                while waited < self.timeout:
                    try:
                        resp = self._responses.get(timeout=0.2)
                        break
                    except queue.Empty:
                        waited += 0.2
                if resp is None:
                    last_err = "AC响应超时(%ss) [发往%s:%d]" % (
                        self.timeout, self.ac_ip, self.ac_port)
                elif resp.type == expect_type and resp.serial_no == pkt.serial_no:
                    return resp
                else:
                    if resp is not None:
                        self._responses.put(resp)
                    last_err = "响应类型/序列号不匹配: %s/%d" % (
                        resp.type_name, resp.serial_no)
            except Exception as e:  # noqa: BLE001
                last_err = str(e)
            logger.warning("Portal交互重试%d/%d: %s", attempt + 1, self.retry, last_err)
        raise RuntimeError("与AC通信失败: %s" % last_err)

    def authenticate(self, username: str, password: str,
                     user_ip: str, mac: str = "") -> tuple[bool, str, str]:
        """完成CHAP认证并通知AC放行。

        mac 为终端 MAC（绑定用户专用），写入报文属性 0x0B 供 AC 交叉校验；
        未绑定的普通用户传空，行为与旧版完全一致。
        """
        serial = self.next_serial()
        mac_clean = ""
        if mac:
            mac_clean = mac.replace(":", "").replace("-", "").lower()
            if len(mac_clean) != 12:
                mac_clean = ""

        # 1. REQ_CHALLENGE — UserIP在报文头，属性带用户名
        ch_attrs = {pp.ATTR_USERNAME: username}
        if mac_clean:
            ch_attrs[pp.ATTR_MAC] = mac_clean
        req_ch = pp.PortalPacket(
            type=pp.REQ_CHALLENGE, auth_type=pp.AUTH_CHAP,
            serial_no=serial, req_id=0, user_ip=user_ip,
            attrs=ch_attrs)
        ack_ch = self._send_recv(req_ch, pp.ACK_CHALLENGE)
        if ack_ch.err_code != pp.ERR_SUCCESS:
            return False, "AC拒绝挑战请求(ErrCode=%d)" % ack_ch.err_code, ""
        challenge = ack_ch.attrs.get(pp.ATTR_CHALLENGE)
        if not challenge or len(challenge) < 16:
            return False, "AC未返回有效Challenge", ""
        challenge = challenge[:16]

        # 2. REQ_AUTH — 华为V2.0: ChapPassWord属性只放16字节MD5摘要。
        #    ChapID取ReqID低8位，由AC从报文头自行还原，不得写进属性值。
        chap_id = ack_ch.req_id & 0xFF
        chap_pwd = pp.chap_password(chap_id, password, challenge)
        auth_attrs = {pp.ATTR_USERNAME: username,
                      pp.ATTR_CHAPPASSWORD: chap_pwd}
        if mac_clean:
            auth_attrs[pp.ATTR_MAC] = mac_clean
        req_auth = pp.PortalPacket(
            type=pp.REQ_AUTH, auth_type=pp.AUTH_CHAP,
            serial_no=serial, req_id=ack_ch.req_id, user_ip=user_ip,
            attrs=auth_attrs)
        ack_auth = self._send_recv(req_auth, pp.ACK_AUTH)
        if ack_auth.err_code != pp.ERR_SUCCESS:
            return False, "认证失败(ErrCode=%d)" % ack_auth.err_code, ""

        # 3. AFF_ACK_AUTH — 必须确认，否则AC不放行
        aff = pp.PortalPacket(
            type=pp.AFF_ACK_AUTH, auth_type=pp.AUTH_CHAP,
            serial_no=serial, req_id=ack_auth.req_id, user_ip=user_ip,
            attrs={pp.ATTR_USERNAME: username})
        self._sock.sendto(pp.encode(aff, self.secret), (self.ac_ip, self.ac_port))
        logger.info("已发送AFF_ACK_AUTH确认 user=%s", user_ip)

        session_id = pp.get_str(ack_auth.attrs, pp.ATTR_SESSIONID)
        logger.info("用户%s认证成功", username)
        return True, "", session_id

    def logout(self, username: str, user_ip: str, session_id: str = "",
               mac: str = "") -> tuple[bool, str]:
        """通知 AC 将用户下线（REQ_LOGOUT）。

        华为 AC 通过 UserIP + UserName 定位在线用户；同时携带 MAC（属性 0x0B）
        可提高匹配精度，避免 AC 仅应答 ACK_LOGOUT 却不真正删除用户表项。
        """
        serial = self.next_serial()
        attrs = {pp.ATTR_USERNAME: username}
        if mac:
            # 统一成 AC 使用的无分隔符小写格式
            mac_clean = mac.replace(":", "").replace("-", "").lower()
            if len(mac_clean) == 12:
                attrs[pp.ATTR_MAC] = mac_clean
        req_lo = pp.PortalPacket(
            type=pp.REQ_LOGOUT, auth_type=pp.AUTH_CHAP,
            serial_no=serial, req_id=0, user_ip=user_ip, attrs=attrs)
        ack_lo = self._send_recv(req_lo, pp.ACK_LOGOUT)
        if ack_lo.err_code != pp.ERR_SUCCESS:
            return False, "下线通知失败(ErrCode=%d)" % ack_lo.err_code
        logger.info("用户%s(%s)已下线 mac=%s", username, user_ip, mac or "-")
        return True, ""

    def close(self):
        self._running = False
        try:
            self._sock.close()
        except OSError:
            pass
