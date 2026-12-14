# -*- coding: utf-8 -*-
"""本地模拟华为 AC（Portal V2.0），用于无真实设备时端到端自测。"""

import logging
import os
import secrets
import socket
import threading

from . import portal_protocol as pp

logger = logging.getLogger("portal.mock_ac")


class MockAC:
    def __init__(self, port: int = 2000, users: dict | None = None,
                 secret: str = "portal@2026"):
        self.port = port
        self.users = users or {"demo": "demo123", "test": "test123"}
        self.secret = secret.encode("utf-8")
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("0.0.0.0", port))
        self._sock.settimeout(0.5)
        self._running = False
        self._thread = None
        self.challenges: dict[int, bytes] = {}
        self.sessions: dict[str, str] = {}

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True, name="mock-ac")
        self._thread.start()
        logger.info("模拟AC启动 UDP %d 账号:%s", self.port, list(self.users))

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=2)
        self._sock.close()

    def _loop(self):
        while self._running:
            try:
                data, addr = self._sock.recvfrom(4096)
                threading.Thread(target=self._handle, args=(data, addr), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    def _reply(self, pkt: pp.PortalPacket, addr):
        self._sock.sendto(pp.encode(pkt, b"", None), addr)

    def _handle(self, data: bytes, addr):
        try:
            pkt = pp.decode(data)
        except Exception as e:  # noqa: BLE001
            logger.warning("非法报文: %s", e)
            return
        username = pp.get_str(pkt.attrs, pp.ATTR_USERNAME)
        logger.info("收到 %s user=%s ip=%s serial=%d",
                    pkt.type_name, username, pkt.user_ip, pkt.serial_no)

        if pkt.type == pp.REQ_CHALLENGE:
            challenge = secrets.token_bytes(16)
            self.challenges[pkt.serial_no] = challenge
            resp = pp.PortalPacket(
                type=pp.ACK_CHALLENGE, serial_no=pkt.serial_no,
                req_id=pkt.serial_no & 0xFF, user_ip=pkt.user_ip,
                attrs={pp.ATTR_CHALLENGE: challenge})

        elif pkt.type == pp.REQ_AUTH:
            chap_pwd = pkt.attrs.get(pp.ATTR_CHAPPASSWORD, b"")
            challenge = self.challenges.get(pkt.serial_no, b"")
            expected_pwd = self.users.get(username)
            ok = False
            if expected_pwd and len(chap_pwd) == 16 and challenge:
                chap_id = pkt.req_id & 0xFF  # 华为V2.0: ChapID取ReqID低8位
                expect = pp.chap_password(chap_id, expected_pwd, challenge)
                ok = secrets.compare_digest(chap_pwd, expect)
            err = 0 if ok else 4
            if ok:
                self.sessions[pkt.user_ip] = username
            resp = pp.PortalPacket(
                type=pp.ACK_AUTH, serial_no=pkt.serial_no,
                req_id=pkt.req_id, user_ip=pkt.user_ip, err_code=err)

        elif pkt.type == pp.REQ_LOGOUT:
            self.sessions.pop(pkt.user_ip, None)
            resp = pp.PortalPacket(
                type=pp.ACK_LOGOUT, serial_no=pkt.serial_no,
                req_id=pkt.req_id, user_ip=pkt.user_ip, err_code=0)

        elif pkt.type == pp.REQ_INFO:
            resp = pp.PortalPacket(
                type=pp.ACK_INFO, serial_no=pkt.serial_no,
                req_id=pkt.req_id, user_ip=pkt.user_ip, err_code=0)
        else:
            return
        self._reply(resp, addr)
