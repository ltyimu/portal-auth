# -*- coding: utf-8 -*-
"""SQLite 数据层：用户、会话、RADIUS 计费、认证日志。"""

import base64
import hashlib
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager

from .config import BASE_DIR
from . import radius_protocol as rp

DB_PATH = os.environ.get("PORTAL_DB_PATH") or os.path.join(BASE_DIR, "data", "portal.db")
_db_dir = os.path.dirname(DB_PATH)
if _db_dir:
    os.makedirs(_db_dir, exist_ok=True)
_local = threading.local()

# CHAP 需明文密码参与 MD5，使用可逆混淆存储（密钥来自 config，生产建议独立管理）
_CHAP_KEY = b"portal-chap-v2"


def hash_password(password: str, salt: str = "") -> str:
    salt = salt or "portalsalt"
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()


_MAC_RE = re.compile(r"[^0-9a-fA-F]")


def normalize_mac(mac: str) -> str:
    """规范化 MAC：接受 xx:xx:.. / xx-xx-.. / xxxx.xxxx.xxxx / 纯12位，统一为小写12位无分隔。"""
    if not mac:
        return ""
    raw = _MAC_RE.sub("", str(mac))
    return raw.lower() if len(raw) == 12 else ""


def format_mac(mac: str) -> str:
    """展示用：小写12位冒号分隔。"""
    n = normalize_mac(mac)
    return ":".join(n[i:i + 2] for i in range(0, 12, 2)) if n else ""


def encrypt_chap_password(password: str) -> str:
    """可逆混淆存储，仅供 CHAP 认证取明文使用。"""
    data = password.encode("utf-8")
    key = _CHAP_KEY
    enc = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return base64.b64encode(enc).decode("ascii")


def decrypt_chap_password(enc: str) -> str:
    if not enc:
        return ""
    try:
        data = base64.b64decode(enc)
        key = _CHAP_KEY
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data)).decode("utf-8", "ignore")
    except Exception:  # noqa: BLE001
        return ""


@contextmanager
def _conn():
    conn = getattr(_local, "conn", None)
    if conn is None:
        conn = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        _local.conn = conn
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def _ensure_columns(conn, table: str, columns: dict):
    """为旧表补充新列，保证升级不丢数据。"""
    existing = {r["name"] for r in conn.execute("PRAGMA table_info(%s)" % table).fetchall()}
    for name, decl in columns.items():
        if name not in existing:
            conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, decl))


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with _conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            chap_password TEXT DEFAULT '',
            real_name TEXT DEFAULT '',
            phone TEXT DEFAULT '',
            status INTEGER DEFAULT 1,
            expire_at INTEGER DEFAULT 0,
            max_concurrent INTEGER DEFAULT 0,
            speed_limit INTEGER DEFAULT 0,
            bind_mac TEXT DEFAULT '',
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            user_ip TEXT NOT NULL,
            session_id TEXT DEFAULT '',
            acct_session_id TEXT DEFAULT '',
            nas_ip TEXT DEFAULT '',
            auth_method TEXT DEFAULT 'portal',
            login_time INTEGER NOT NULL,
            last_update INTEGER NOT NULL,
            online_seconds INTEGER DEFAULT 0,
            input_octets INTEGER DEFAULT 0,
            output_octets INTEGER DEFAULT 0,
            status INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            user_ip TEXT,
            action TEXT,
            detail TEXT,
            created_at INTEGER NOT NULL
        );
        -- 强制下线抑制表：登记被管理员踢掉的计费会话，
        -- 阻止 AC 延迟发来的 Interim-Update 把用户重新插回在线列表。
        CREATE TABLE IF NOT EXISTS kicked_sessions (
            acct_session_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            user_ip TEXT NOT NULL,
            kicked_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username, user_ip);
        CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);
        CREATE INDEX IF NOT EXISTS idx_logs_time ON logs(created_at DESC);
        """)
        # 升级旧表结构
        _ensure_columns(conn, "users", {
            "max_concurrent": "INTEGER DEFAULT 0",
            "speed_limit": "INTEGER DEFAULT 0",
            "chap_password": "TEXT DEFAULT ''",
            "bind_mac": "TEXT DEFAULT ''",
        })
        # CHAP 明文副本由 verify_user 成功后自动同步（sync_chap_password），
        # 不再硬编码回填——硬编码会导致真实密码与 CHAP 副本不一致。
        _ensure_columns(conn, "sessions", {
            "acct_session_id": "TEXT DEFAULT ''",
            "nas_ip": "TEXT DEFAULT ''",
            "auth_method": "TEXT DEFAULT 'portal'",
            "last_update": "INTEGER DEFAULT 0",
            "online_seconds": "INTEGER DEFAULT 0",
            "input_octets": "INTEGER DEFAULT 0",
            "output_octets": "INTEGER DEFAULT 0",
            "mac": "TEXT DEFAULT ''",
        })

        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            now = int(time.time())
            conn.execute(
                "INSERT INTO users(username,password,real_name,status,created_at) VALUES(?,?,?,?,?)",
                ("admin", hash_password("admin123", "admin"), "系统管理员", 1, now))
            conn.execute(
                "INSERT INTO users(username,password,real_name,status,created_at) VALUES(?,?,?,?,?)",
                ("demo", hash_password("demo123"), "演示用户", 1, now))


def verify_user(username: str, password: str,
                client_mac: str = "") -> tuple[bool, str]:
    """校验用户凭证，返回 (成功与否, 原因)。

    client_mac 为终端 MAC（来自 AC 重定向 URL 参数）。若用户设置了 MAC 绑定，
    则要求 client_mac 与绑定值一致；未提供 MAC 时由调用方转交计费/RADIUS 阶段兜底校验。
    """
    with _conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if not row:
        return False, "用户不存在"
    if row["status"] != 1:
        return False, "账号已被禁用"
    if row["expire_at"] and row["expire_at"] < int(time.time()):
        return False, "账号已过期"
    salt = "admin" if row["username"] == "admin" else "portalsalt"
    if row["password"] != hash_password(password, salt):
        return False, "密码错误"
    # MAC 绑定校验（用户在后台填写了绑定 MAC 才强制）
    bind_mac = normalize_mac(row["bind_mac"] if "bind_mac" in row.keys() else "")
    if bind_mac:
        actual = normalize_mac(client_mac)
        if not actual:
            # Web 阶段拿不到 MAC：放行到 Portal 认证，由计费 Start / RADIUS 阶段兜底校验并踢下线
            return True, ""
        if actual != bind_mac:
            return False, "终端MAC与绑定不符（需 %s）" % format_mac(bind_mac)
    # 并发在线数检查
    max_conc = row["max_concurrent"] or 0
    if max_conc > 0:
        with _conn() as conn:
            online = conn.execute(
                "SELECT COUNT(*) FROM sessions WHERE username=? AND status=1",
                (username,)).fetchone()[0]
        if online >= max_conc:
            return False, "在线终端数已达上限(%d)" % max_conc
    return True, ""


def get_bind_mac(username: str) -> str:
    """取用户绑定的 MAC（规范化后的 12 位小写），未绑定返回空串。"""
    with _conn() as conn:
        row = conn.execute("SELECT bind_mac FROM users WHERE username=?",
                           (username,)).fetchone()
    return normalize_mac(row["bind_mac"]) if row else ""


def check_mac_binding(username: str, client_mac: str) -> tuple[bool, str]:
    """MAC 绑定校验，供 RADIUS 认证与计费阶段调用。

    返回 (是否允许, 原因)。未绑定用户恒允许；绑定用户必须 MAC 一致。
    """
    bind_mac = get_bind_mac(username)
    if not bind_mac:
        return True, ""
    actual = normalize_mac(client_mac)
    if not actual:
        return False, "终端MAC未获取，绑定用户拒绝接入"
    if actual != bind_mac:
        return False, "终端MAC不符(需%s/实%s)" % (format_mac(bind_mac), format_mac(actual))
    return True, ""


def set_bind_mac(uid: int, bind_mac: str) -> tuple[bool, str]:
    """设置/清除用户 MAC 绑定。空串表示取消绑定。"""
    mac = normalize_mac(bind_mac)
    if bind_mac and not mac:
        return False, "MAC 格式不正确（应为 12 位十六进制）"
    with _conn() as conn:
        conn.execute("UPDATE users SET bind_mac=? WHERE id=?", (mac, uid))
    return True, ""


def get_chap_password(username: str) -> str:
    """取用户明文密码（供 CHAP 认证使用）。"""
    with _conn() as conn:
        row = conn.execute(
            "SELECT chap_password FROM users WHERE username=?", (username,)).fetchone()
    return decrypt_chap_password(row["chap_password"]) if row else ""


def sync_chap_password(username: str, password: str):
    """PAP 校验通过后，用本次提交的明文密码同步 CHAP 副本。

    旧数据可能由硬编码回填了错误密码，导致 PAP 能过但 CHAP 失败。
    仅在不一致时写库，避免每次登录都产生写操作。
    """
    cached = get_chap_password(username)
    if cached == password:
        return
    with _conn() as conn:
        conn.execute("UPDATE users SET chap_password=? WHERE username=?",
                     (encrypt_chap_password(password), username))


def update_user_password(uid: int, password: str):
    """更新用户密码（同时更新 hash 与 CHAP 可逆密文）。"""
    salt = "admin" if uid == 1 else "portalsalt"
    with _conn() as conn:
        conn.execute("UPDATE users SET password=?, chap_password=? WHERE id=?",
                     (hash_password(password, salt), encrypt_chap_password(password), uid))


def add_log(username, user_ip, action, detail):
    with _conn() as conn:
        conn.execute(
            "INSERT INTO logs(username,user_ip,action,detail,created_at) VALUES(?,?,?,?,?)",
            (username, user_ip, action, detail, int(time.time())))


def set_session(username, user_ip, session_id, status=1, auth_method="portal"):
    now = int(time.time())
    with _conn() as conn:
        row = conn.execute(
            "SELECT id FROM sessions WHERE username=? AND user_ip=? AND status=1",
            (username, user_ip)).fetchone()
        if row:
            conn.execute(
                "UPDATE sessions SET session_id=?, last_update=?, status=?, auth_method=? WHERE id=?",
                (session_id, now, status, auth_method, row["id"]))
        else:
            conn.execute(
                "INSERT INTO sessions(username,user_ip,session_id,auth_method,login_time,last_update,status) "
                "VALUES(?,?,?,?,?,?,?)",
                (username, user_ip, session_id, auth_method, now, now, status))


# 强制下线后，抑制该会话的计费报文重新建立在线记录的时长（秒）
KICK_SUPPRESS_SECONDS = 600


def _kick_key(username: str, user_ip: str, acct_session_id: str) -> str:
    """无计费会话 ID 时退化为按 用户名+IP 抑制。"""
    return acct_session_id or ("__ip__:%s:%s" % (username, user_ip))


def get_session_identity(username: str, user_ip: str) -> tuple[str, str]:
    """取在线会话的 MAC 与计费会话 ID，用于强制下线时精确定位 AC 上的用户表项。"""
    with _conn() as conn:
        row = conn.execute(
            "SELECT mac, acct_session_id FROM sessions "
            "WHERE username=? AND user_ip=? AND status=1 "
            "ORDER BY login_time DESC LIMIT 1", (username, user_ip)).fetchone()
    if not row:
        return "", ""
    return (row["mac"] or ""), (row["acct_session_id"] or "")


def mark_kicked(username: str, user_ip: str) -> tuple[str, str]:
    """管理员强制下线：本地立即置为离线，并登记抑制记录。

    返回 (mac, acct_session_id)，供通知 AC 时精确匹配用户。
    若不登记抑制，AC 未及时停止计费时持续发来的 Interim-Update 会
    让 upsert_accounting 把已下线用户重新 INSERT 回在线列表（表现为「踢不掉」）。
    """
    import logging
    now = int(time.time())
    mac, sid = "", ""
    with _conn() as conn:
        rows = conn.execute(
            "SELECT mac, acct_session_id FROM sessions "
            "WHERE username=? AND user_ip=? AND status=1",
            (username, user_ip)).fetchall()
        for r in rows:
            mac = mac or (r["mac"] or "")
            sid = sid or (r["acct_session_id"] or "")
            conn.execute(
                "INSERT OR REPLACE INTO kicked_sessions"
                "(acct_session_id, username, user_ip, kicked_at) VALUES(?,?,?,?)",
                (_kick_key(username, user_ip, sid), username, user_ip, now))
        if not rows:
            # 列表里没有对应在线记录也登记，防止稍后到达的计费报文「复活」用户
            conn.execute(
                "INSERT OR REPLACE INTO kicked_sessions"
                "(acct_session_id, username, user_ip, kicked_at) VALUES(?,?,?,?)",
                (_kick_key(username, user_ip, ""), username, user_ip, now))
        conn.execute(
            "UPDATE sessions SET status=0, last_update=? "
            "WHERE username=? AND user_ip=? AND status=1", (now, username, user_ip))
        conn.execute("DELETE FROM kicked_sessions WHERE kicked_at < ?",
                     (now - KICK_SUPPRESS_SECONDS,))
    logging.getLogger(__name__).info(
        "已登记强制下线抑制 user=%s ip=%s mac=%s sid=%s", username, user_ip, mac, sid)
    return mac, sid


def clear_kick(username: str, user_ip: str):
    """AC 已发送计费 Stop 或用户重新上线，解除下线抑制。"""
    with _conn() as conn:
        conn.execute("DELETE FROM kicked_sessions WHERE username=? AND user_ip=?",
                     (username, user_ip))


def _is_kicked(conn, username: str, user_ip: str,
               acct_session_id: str, now: int) -> bool:
    keys = [_kick_key(username, user_ip, acct_session_id),
            _kick_key(username, user_ip, "")]
    if keys[0] == keys[1]:
        keys = keys[:1]
    sql = ("SELECT 1 FROM kicked_sessions WHERE username=? AND user_ip=? "
           "AND kicked_at > ? AND acct_session_id IN (%s) LIMIT 1" %
           ",".join("?" for _ in keys))
    return conn.execute(
        sql, [username, user_ip, now - KICK_SUPPRESS_SECONDS] + keys).fetchone() is not None


def upsert_accounting(username, user_ip, acct_session_id, nas_ip, status, attrs: dict):
    """处理 RADIUS 计费 Start/Interim，写入或更新会话。"""
    import logging
    now = int(time.time())
    with _conn() as conn:
        if status == rp.ACCT_START and not _is_kicked(
                conn, username, user_ip, acct_session_id, now):
            # 只有「全新计费会话 ID」才代表用户真正重新上线，解除下线抑制。
            conn.execute("DELETE FROM kicked_sessions WHERE username=? AND user_ip=?",
                         (username, user_ip))
        elif _is_kicked(conn, username, user_ip, acct_session_id, now):
            # 已被强制下线的旧会话：AC 重传的 Start 或延迟到达的 Interim
            # 一律忽略，避免用户被重新插回在线列表（表现为「踢不掉」）
            logging.getLogger(__name__).info(
                "忽略已强制下线会话的计费报文 status=%s user=%s ip=%s sid=%s",
                status, username, user_ip, acct_session_id)
            return
        row = conn.execute(
            "SELECT * FROM sessions WHERE username=? AND user_ip=? AND status=1",
            (username, user_ip)).fetchone()
        in_oct = rp.get_int(attrs, rp.A_ACCT_INPUT_OCTETS)
        out_oct = rp.get_int(attrs, rp.A_ACCT_OUTPUT_OCTETS)
        duration = rp.get_int(attrs, rp.A_ACCT_SESSION_TIME)
        # 终端 MAC（Calling-Station-Id），强制下线时需要用它精确匹配 AC 用户表项
        mac = rp.get_str(attrs, rp.A_CALLING_STATION_ID, "")
        if row:
            # 保留 Portal 登录时记录的 auth_method，避免计费更新把它覆盖成 radius，
            # 否则后台「Portal 在线」永远为 0。
            # 计费报文不一定携带 MAC，空值时保留此前记录的值，避免被覆盖成空
            conn.execute(
                "UPDATE sessions SET acct_session_id=?, nas_ip=?, "
                "mac=CASE WHEN ?<>'' THEN ? ELSE mac END, "
                "last_update=?, online_seconds=?, input_octets=?, output_octets=? WHERE id=?",
                (acct_session_id, nas_ip, mac, mac, now, duration, in_oct, out_oct, row["id"]))
        else:
            conn.execute(
                "INSERT INTO sessions(username,user_ip,acct_session_id,nas_ip,mac,auth_method,"
                "login_time,last_update,online_seconds,input_octets,output_octets,status) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,1)",
                (username, user_ip, acct_session_id, nas_ip, mac, "radius",
                 now, now, duration, in_oct, out_oct))


def get_online(username: str = "", ip: str = ""):
    clauses, params = ["s.status=1"], []
    if username:
        clauses.append("s.username LIKE ?")
        params.append("%" + username + "%")
    if ip:
        clauses.append("s.user_ip LIKE ?")
        params.append("%" + ip + "%")
    with _conn() as conn:
        rows = conn.execute(
            "SELECT s.*, COALESCE(u.real_name,'') AS real_name, "
            "COALESCE(u.bind_mac,'') AS bind_mac "
            "FROM sessions s LEFT JOIN users u ON u.username=s.username "
            "WHERE " + " AND ".join(clauses) +
            " ORDER BY s.login_time DESC", params).fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["duration"] = max(0, int(time.time()) - d["login_time"])
        d["mac_display"] = format_mac(d.get("mac", ""))
        result.append(d)
    return result


def offline_session(username, user_ip):
    """会话下线。AC 的 NTF_LOGOUT 常不带用户名，此时按终端 IP 下线。"""
    now = int(time.time())
    with _conn() as conn:
        if username and user_ip:
            conn.execute(
                "UPDATE sessions SET status=0, last_update=? WHERE username=? AND user_ip=? AND status=1",
                (now, username, user_ip))
        elif user_ip:
            conn.execute(
                "UPDATE sessions SET status=0, last_update=? WHERE user_ip=? AND status=1",
                (now, user_ip))
        elif username:
            conn.execute(
                "UPDATE sessions SET status=0, last_update=? WHERE username=? AND status=1",
                (now, username))


def get_stats():
    with _conn() as conn:
        users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        online = conn.execute("SELECT COUNT(*) FROM sessions WHERE status=1").fetchone()[0]
        portal_online = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE status=1 AND auth_method='portal'").fetchone()[0]
        # RADIUS 在线 = 有 AC 计费会话的在线终端（acct_session_id 非空）
        radius_online = conn.execute(
            "SELECT COUNT(*) FROM sessions WHERE status=1 AND acct_session_id<>''").fetchone()[0]
        today = conn.execute(
            "SELECT COUNT(*) FROM logs WHERE created_at>?", (int(time.time()) - 86400,)).fetchone()[0]
        total_traffic = conn.execute(
            "SELECT COALESCE(SUM(input_octets+output_octets),0) FROM sessions").fetchone()[0]
    return {"users": users, "online": online, "portal_online": portal_online,
            "radius_online": radius_online, "today_logs": today, "total_traffic": total_traffic}


def get_logs(limit=50, action=""):
    clauses, params = [], []
    if action:
        clauses.append("action=?")
        params.append(action)
    sql = "SELECT * FROM logs" + (" WHERE " + " AND ".join(clauses) if clauses else "")
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with _conn() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def get_all_users():
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id,username,real_name,phone,status,expire_at,max_concurrent,speed_limit,"
            "bind_mac,created_at FROM users ORDER BY id").fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["bind_mac_display"] = format_mac(d.get("bind_mac", ""))
        result.append(d)
    return result
