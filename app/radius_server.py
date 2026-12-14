# -*- coding: utf-8 -*-
"""RADIUS 服务端：处理认证、计费、CoA/Disconnect，与本地用户/会话打通。"""

import logging
import socket
import struct
import threading
import time

from . import radius_protocol as rp
from . import database as db

logger = logging.getLogger("portal.radius")


class RadiusServer:
    def __init__(self, secret: str, auth_port: int = 1812,
                 acct_port: int = 1813, coa_port: int = 3799,
                 interim_interval: int = 60):
        self.secret = secret.encode("utf-8")
        self.auth_port = auth_port
        self.acct_port = acct_port
        self.coa_port = coa_port
        # Access-Accept 下发 Acct-Interim-Interval，让 AC 定时上报实时计费（流量/时长）
        self.interim_interval = max(0, int(interim_interval or 0))
        self._sockets: list[socket.socket] = []
        self._running = False
        self._thread = None
        # MAC 绑定违规回调（由 main 注入）：签名 (username, user_ip, mac, reason)
        # 计费 Start 发现绑定不符时调用，用于强制把用户从 AC 踢下线。
        self.mac_violation_handler = None
        self.stats = {"access_request": 0, "access_accept": 0, "access_reject": 0,
                      "acct_start": 0, "acct_stop": 0, "acct_interim": 0, "coa": 0,
                      "mac_bind_reject": 0}

    def start(self):
        if self._running:
            return
        for port, label in [(self.auth_port, "auth/acct"), (self.coa_port, "coa")]:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(("0.0.0.0", port))
            s.settimeout(0.5)
            self._sockets.append(s)
            logger.info("RADIUS %s 监听 UDP %d", label, port)
        # 计费端口单独监听
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0", self.acct_port))
        s.settimeout(0.5)
        self._sockets.append(s)
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="radius-server")
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=2)
        for s in self._sockets:
            s.close()
        self._sockets.clear()

    def _loop(self):
        while self._running:
            for s in list(self._sockets):
                try:
                    data, addr = s.recvfrom(4096)
                    threading.Thread(target=self._handle, args=(s, data, addr), daemon=True).start()
                except socket.timeout:
                    continue
                except OSError:
                    continue

    def _handle(self, sock: socket.socket, data: bytes, addr):
        try:
            pkt = rp.decode_packet(data)
        except Exception as e:  # noqa: BLE001
            logger.warning("非法 RADIUS 报文 from %s: %s", addr, e)
            return
        code = pkt["code"]
        try:
            if code == rp.ACCESS_REQUEST:
                self._handle_auth(sock, pkt, addr, data)
            elif code == rp.ACCOUNTING_REQUEST:
                self._handle_accounting(sock, pkt, addr)
            elif code in (rp.COA_REQUEST, rp.DISCONNECT_REQUEST):
                self._handle_coa(sock, pkt, addr)
            else:
                logger.warning("未处理的 RADIUS Code=%d from %s", code, addr)
        except Exception as e:  # noqa: BLE001
            logger.exception("处理 RADIUS 报文异常: %s", e)

    def _send_response(self, sock, code, ident, authenticator, attrs, addr):
        raw = rp.encode_packet(code, ident, authenticator, attrs)
        sock.sendto(raw, addr)

    def _handle_auth(self, sock, pkt, addr, raw_data: bytes):
        self.stats["access_request"] += 1
        attrs = pkt["attrs"]
        username = rp.get_str(attrs, rp.A_USER_NAME)
        user_ip = rp.get_ip(attrs, rp.A_FRAMED_IP_ADDRESS) or rp.get_str(attrs, rp.A_CALLING_STATION_ID)
        nas_ip = rp.get_ip(attrs, rp.A_NAS_IP_ADDRESS)
        nas_id = rp.get_str(attrs, rp.A_NAS_IDENTIFIER)

        # 调试：打印所有属性，便于排查 AC 认证方式
        logger.debug("Access-Request 属性: user=%r ip=%r nas=%r attrs=%s",
                     username, user_ip, nas_ip,
                     {k: v.hex() for k, v in attrs.items()})

        # ===== 1. 校验请求的 Message-Authenticator（RFC 3579）=====
        ma_ok, has_ma = rp.verify_message_authenticator(raw_data, self.secret)
        if has_ma and not ma_ok:
            # 密钥不一致时，AC 请求中的 MA 会校验失败 —— 明确记录根因
            logger.error("Message-Authenticator 校验失败(用户=%s from=%s) -> 共享密钥不匹配！", username, addr)
            db.add_log(username, user_ip, "radius_auth", "共享密钥不匹配(MA校验失败)")
        # 响应是否携带 MA：请求带了就必须带（华为 AC 强制要求）
        include_ma = has_ma

        # ===== 2. 解析凭证：CHAP 优先，其次 PAP =====
        ok, reason = False, "未收到凭证"
        chap_pwd = attrs.get(rp.A_CHAP_PASSWORD)
        enc_pwd = attrs.get(rp.A_USER_PASSWORD)
        if chap_pwd and ma_ok:
            # CHAP: MD5(ID + 明文密码 + Challenge)
            challenge = attrs.get(rp.A_CHAP_CHALLENGE) or pkt["authenticator"]
            clear_pwd = db.get_chap_password(username)
            if not clear_pwd:
                ok, reason = False, "用户未配置CHAP密码"
            else:
                ok = rp.chap_verify(chap_pwd, clear_pwd, challenge)
                reason = "" if ok else "CHAP密码错误"
            logger.info("CHAP认证 user=%s challenge=%s -> %s", username, challenge.hex(),
                        "OK" if ok else reason)
        elif enc_pwd and ma_ok:
            # PAP: 解密 User-Password
            password = rp.decrypt_password(enc_pwd, self.secret, pkt["authenticator"])
            ok, reason = db.verify_user(username, password)
        elif not ma_ok:
            ok, reason = False, "共享密钥不匹配"

        # ===== 2b. MAC 绑定校验：凭证正确仍须终端 MAC 匹配绑定值 =====
        # Calling-Station-Id 在 RADIUS 报文中就是终端 MAC。
        if ok:
            calling_mac = rp.get_str(attrs, rp.A_CALLING_STATION_ID)
            bind_ok, bind_reason = db.check_mac_binding(username, calling_mac)
            if not bind_ok:
                ok, reason = False, bind_reason
                self.stats["mac_bind_reject"] += 1
                logger.warning("MAC 绑定校验拒绝 user=%s mac=%s: %s",
                               username, calling_mac, bind_reason)

        db.add_log(username, user_ip, "radius_auth", "%s (%s)" % (reason or "成功", nas_ip or nas_id))

        # ===== 3. 构造响应（含 MA，保证 AC 能校验通过）=====
        import re
        is_mac_user = bool(re.fullmatch(r"[0-9a-fA-F]{12}", username))
        resp_attrs = []
        if ok:
            self.stats["access_accept"] += 1
            resp_code = rp.ACCESS_ACCEPT
            resp_attrs.append((rp.A_REPLY_MESSAGE, "Authentication successful"))
            # 下发实时计费周期(秒)：AC 据此定时发送 Interim-Update，
            # 后台会话的流量/在线时长才能持续增长。华为文档推荐用户<100时 3 分钟以内；
            # 这里默认 60 秒，兼顾实时性与设备负载。设为 0 则不下发。
            if self.interim_interval > 0:
                resp_attrs.append((rp.A_ACCT_INTERIM_INTERVAL, self.interim_interval))
            # 不下发 Filter-Id：AC 上无名为 portal-user 的 ACL，
            # 下发后 AC 授权失败并回 Portal ACK_AUTH ErrCode=4。
            # 如需限速/ACL，请先在 AC 创建对应 ACL 再按需开启。
        else:
            self.stats["access_reject"] += 1
            resp_code = rp.ACCESS_REJECT
            # MAC 认证请求(用户名=MAC)被拒时不带 Reply-Message，
            # 让 AC 走 Portal 重定向流程；中文 Reply-Message 可能导致 AC 解析异常
            if not is_mac_user:
                resp_attrs.append((rp.A_REPLY_MESSAGE, "Authentication failed"))

        if include_ma:
            ma = rp.message_authenticator(resp_code, pkt["ident"], b"\x00" * 16,
                                          resp_attrs, self.secret)
            resp_attrs.append((rp.A_MESSAGE_AUTHENTICATOR, ma))
        # Response Authenticator 必须基于最终属性（含MA）计算
        body = rp.encode_packet(resp_code, pkt["ident"], b"\x00" * 16, resp_attrs)[20:]
        auth = rp.response_authenticator(resp_code, pkt["ident"], body,
                                         pkt["authenticator"], self.secret)
        self._send_response(sock, resp_code, pkt["ident"], auth, resp_attrs, addr)
        logger.info("RADIUS 认证 %s user=%s ip=%s nas=%s ma=%s -> %s",
                    rp.CODE_NAMES.get(resp_code), username, user_ip, nas_ip,
                    "Y" if include_ma else "N", "OK" if ok else reason)

    def _handle_accounting(self, sock, pkt, addr):
        attrs = pkt["attrs"]
        status = rp.get_int(attrs, rp.A_ACCT_STATUS_TYPE)
        username = rp.get_str(attrs, rp.A_USER_NAME)
        user_ip = rp.get_ip(attrs, rp.A_FRAMED_IP_ADDRESS) or rp.get_str(attrs, rp.A_CALLING_STATION_ID)
        session_id = rp.get_str(attrs, rp.A_ACCT_SESSION_ID)
        nas_ip = rp.get_ip(attrs, rp.A_NAS_IP_ADDRESS)
        term_cause = rp.get_int(attrs, rp.A_ACCT_TERMINATE_CAUSE) if hasattr(rp, "A_ACCT_TERMINATE_CAUSE") else 0

        # 计费请求诊断：记录关键字段（含 AC 下线原因 cause）
        logger.info("计费详情 status=%s user=%s ip=%s cause=%s ident=%s from=%s",
                    rp.ACCT_STATUS_NAMES.get(status, status), username, user_ip,
                    term_cause, pkt["ident"], addr[0] if addr else "")

        if status == rp.ACCT_START:
            self.stats["acct_start"] += 1
            # MAC 绑定兜底校验：Web 阶段未携带 MAC 的绑定用户在这里用真实 MAC 复核。
            # 不符则不建立在线会话，并通知 AC 强制下线，确保"三要素全对才能接入"。
            calling_mac = rp.get_str(attrs, rp.A_CALLING_STATION_ID)
            bind_ok, bind_reason = db.check_mac_binding(username, calling_mac)
            if not bind_ok:
                self.stats["mac_bind_reject"] += 1
                db.add_log(username, user_ip, "mac_bind_fail",
                           "%s -> 拒绝上线并强制下线" % bind_reason)
                logger.warning("计费Start MAC绑定不符 user=%s mac=%s: %s",
                               username, calling_mac, bind_reason)
                if self.mac_violation_handler:
                    try:
                        self.mac_violation_handler(username, user_ip, calling_mac, bind_reason)
                    except Exception as e:  # noqa: BLE001
                        logger.exception("MAC违规下线回调失败: %s", e)
            else:
                db.upsert_accounting(username, user_ip, session_id, nas_ip, status, attrs)
        elif status == rp.ACCT_STOP:
            self.stats["acct_stop"] += 1
            # 停止计费 -> 会话下线；同时解除强制下线的计费抑制（会话已真正结束）
            db.offline_session(username, user_ip)
            db.clear_kick(username, user_ip)
            db.add_log(username, user_ip, "acct_stop", "session=%s 时长=%ss" % (
                session_id, rp.get_int(attrs, rp.A_ACCT_SESSION_TIME)))
        elif status == rp.ACCT_INTERIM_UPDATE:
            self.stats["acct_interim"] += 1
            db.upsert_accounting(username, user_ip, session_id, nas_ip, status, attrs)

        # Accounting-Response（RFC 2866）：验证字必须用请求报文头里的
        # Request Authenticator，不能全零；否则 AC 校验失败会重传并判定计费失败下线用户。
        resp_attrs = []
        body = rp.encode_packet(rp.ACCOUNTING_RESPONSE, pkt["ident"], b"\x00" * 16, resp_attrs)[20:]
        auth = rp.accounting_response_authenticator(
            rp.ACCOUNTING_RESPONSE, pkt["ident"], body,
            pkt["authenticator"], self.secret)
        self._send_response(sock, rp.ACCOUNTING_RESPONSE, pkt["ident"], auth, resp_attrs, addr)
        logger.info("RADIUS 计费 %s user=%s ip=%s session=%s",
                    rp.ACCT_STATUS_NAMES.get(status, status), username, user_ip, session_id)

    def _handle_coa(self, sock, pkt, addr):
        """CoA/Disconnect：强制用户下线。"""
        self.stats["coa"] += 1
        attrs = pkt["attrs"]
        username = rp.get_str(attrs, rp.A_USER_NAME)
        user_ip = rp.get_ip(attrs, rp.A_FRAMED_IP_ADDRESS) or rp.get_str(attrs, rp.A_CALLING_STATION_ID)
        db.offline_session(username, user_ip)
        db.add_log(username, user_ip, "coa_disconnect", "AC 发起强制下线")

        is_disconnect = pkt["code"] == rp.DISCONNECT_REQUEST
        resp_code = rp.DISCONNECT_ACK if is_disconnect else rp.COA_ACK
        resp_attrs = []
        auth = rp.accounting_authenticator(
            resp_code, pkt["ident"],
            rp.encode_packet(resp_code, pkt["ident"], b"\x00" * 16, resp_attrs)[20:],
            self.secret)
        self._send_response(sock, resp_code, pkt["ident"], auth, resp_attrs, addr)
        logger.info("RADIUS CoA/Disconnect ACK user=%s ip=%s", username, user_ip)
