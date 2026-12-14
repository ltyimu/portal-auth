# -*- coding: utf-8 -*-
"""外置 Portal 认证系统 - Web 入口。"""

import html
import logging
import os
import re
import struct
import sys
import time

from fastapi import FastAPI, Request, Form
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import database as db
from .config import settings, BASE_DIR
from .portal_client import PortalClient
from .mock_ac import MockAC
from .radius_server import RadiusServer

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)])
logger = logging.getLogger("portal")

db.init_db()

app = FastAPI(title="Portal 认证系统", docs_url=None, redoc_url=None)
templates = Jinja2Templates(directory=os.path.join(BASE_DIR, "app", "templates"))
static_dir = os.path.join(BASE_DIR, "app", "static")
os.makedirs(static_dir, exist_ok=True)
app.mount("/static", StaticFiles(directory=static_dir), name="static")
# 上传图片目录：容器部署时指向数据卷，/media 路由从这里读取
UPLOAD_DIR = os.environ.get("PORTAL_UPLOAD_DIR") or os.path.join(static_dir, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# 全局客户端（延迟初始化，便于配置热更新）
_client: PortalClient | None = None
_mock_ac: MockAC | None = None
_radius_server: RadiusServer | None = None


def get_client() -> PortalClient:
    global _client
    if _client is None:
        _client = PortalClient(
            settings.ac_ip, settings.ac_port, settings.local_port,
            settings.secret, settings.ac_timeout, settings.ac_retry)
    return _client


def reset_client():
    global _client
    if _client:
        _client.close()
    _client = None


@app.on_event("startup")
def on_startup():
    global _mock_ac, _radius_server, _client
    if settings.radius_enabled:
        _radius_server = RadiusServer(
            settings.radius_secret, settings.radius_auth_port,
            settings.radius_acct_port, settings.radius_coa_port,
            settings.radius_interim_interval)
        # 计费 Start 发现 MAC 绑定不符时，强制把用户从 AC 下线（双通道）
        _radius_server.mac_violation_handler = _on_mac_bind_violation
        _radius_server.start()
    # 启动时即初始化 Portal 客户端，监听 local_port（如 50100），
    # 保证 AC 主动发来的 Portal 报文能被接收而非丢弃
    _client = get_client()
    logger.info("Portal 协议本地监听 UDP %d，目标 AC %s:%d",
                settings.local_port, settings.ac_ip, settings.ac_port)
    if settings.mock_ac_enabled:
        # 模拟 AC 使用演示账号；真实环境请关闭并配置 AC 参数
        _mock_ac = MockAC(port=settings.mock_ac_port, users={"demo": "demo123", "test": "test123"})
        _mock_ac.start()


@app.on_event("shutdown")
def on_shutdown():
    global _mock_ac, _radius_server, _client
    if _radius_server:
        _radius_server.stop()
    if _mock_ac:
        _mock_ac.stop()
    if _client:
        _client.close()


@app.get("/health")
def health():
    return {"status": "ok", "ts": int(time.time()),
            "radius": settings.radius_enabled and _radius_server is not None}


def _safe_url(v: str) -> str:
    """图片地址白名单：仅本地路径 / http(s) / data:image，避免误填造成注入。"""
    v = (v or "").strip()
    if not v or v.startswith("//"):
        return ""
    # 过滤可能闭合 HTML 属性 / CSS url() 的字符
    if any(ch in v for ch in ("'", '"', "(", ")", "\\", "<", ">", "\n", "\r")):
        return ""
    return v if v.startswith(("/", "http://", "https://", "data:image/")) else ""


def _appearance() -> dict:
    """门户外观配置，登录页与成功页共用（管理后台可自定义）。"""
    theme = settings.portal_theme
    if theme not in ("blue", "indigo", "teal", "purple", "sunset"):
        theme = "blue"
    return {
        "title": settings.portal_title,
        "org": settings.portal_org,
        "subtitle": settings.portal_subtitle,
        "logo": _safe_url(settings.portal_logo),
        "bg": _safe_url(settings.portal_bg),
        "theme": theme,
        "footer": settings.portal_footer,
        "notice": settings.portal_notice,
        "custom_link_name": settings.custom_link_name,
        "custom_link_url": settings.custom_link_url,
    }


_MOBILE_UA = re.compile(
    r"(android|iphone|ipod|ipad|windows\s?phone|blackberry|mobile|iemobile|opera\s?mini)",
    re.IGNORECASE)


def _detect_device(request: Request, force: str = "") -> str:
    """识别终端类型：pc / mobile。URL 参数 device 可强制指定（供预览与调试）。"""
    f = (force or "").strip().lower()
    if f in ("pc", "desktop", "computer"):
        return "pc"
    if f in ("mobile", "phone", "android", "iphone", "pad"):
        return "mobile"
    return "mobile" if _MOBILE_UA.search(request.headers.get("user-agent", "")) else "pc"


@app.get("/", response_class=HTMLResponse)
def portal_login(request: Request,
                 wlanuserip: str = "", wlanacip: str = "",
                 ssid: str = "", wlanacname: str = "", url: str = "",
                 preview: str = "", device: str = "",
                 wlanusermac: str = "", usermac: str = "", clientmac: str = ""):
    """Portal 认证入口：AC 重定向用户浏览器到此页面，按终端类型自动选布局。

    MAC 绑定校验需要终端 MAC；部分 AC 会在重定向 URL 中携带 wlanusermac/usermac/clientmac，
    这里统一收集并透传给前端。未携带时由计费/RADIUS 阶段的 Calling-Station-Id 兜底校验。
    """
    client_mac = (wlanusermac or usermac or clientmac or "").strip()
    ctx = {
        "request": request,
        "wlanuserip": wlanuserip, "wlanacip": wlanacip,
        "ssid": ssid, "wlanacname": wlanacname, "url": url,
        "preview": bool(preview),
        "device": _detect_device(request, device),
        "client_mac": client_mac,
        "error": "",
    }
    ctx.update(_appearance())
    return templates.TemplateResponse(request, "login.html", ctx)


@app.post("/api/auth/login")
async def api_login(request: Request):
    data = await request.json()
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    user_ip = str(data.get("user_ip", "")).strip()
    redirect_url = str(data.get("redirect_url", "")).strip()
    client_mac = str(data.get("client_mac", "")).strip()

    if not username or not password:
        return JSONResponse({"ok": False, "msg": "请输入账号和密码"})
    if not user_ip:
        # Nginx反代后需从 X-Real-IP / X-Forwarded-For 取终端真实IP
        user_ip = (request.headers.get("x-real-ip", "").strip()
                   or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
                   or (request.client.host if request.client else "127.0.0.1"))
        logger.info("从请求头推断终端IP: %s", user_ip)

    ok, reason = db.verify_user(username, password, client_mac)
    if not ok:
        db.add_log(username, user_ip, "login_fail", reason)
        return JSONResponse({"ok": False, "msg": reason})

    # PAP 已确认密码正确，用本次明文同步 CHAP 副本，避免旧回填值错误导致 CHAP 失败
    db.sync_chap_password(username, password)

    # 绑定用户透传 MAC 给 AC 做交叉校验（未绑定时为空，不影响普通用户）
    auth_mac = db.get_bind_mac(username) or client_mac
    try:
        success, err, sid = get_client().authenticate(username, password, user_ip, auth_mac)
    except Exception as e:  # noqa: BLE001
        logger.exception("认证异常")
        success, err, sid = False, "AC 通信异常: %s" % e, ""

    if not success:
        db.add_log(username, user_ip, "login_fail", err)
        return JSONResponse({"ok": False, "msg": err})

    db.set_session(username, user_ip, sid, 1)
    db.add_log(username, user_ip, "login_ok", "session=%s" % sid)
    return JSONResponse({"ok": True, "msg": "认证成功，已接入网络",
                         "redirect_url": redirect_url, "session_id": sid})


@app.post("/api/auth/logout")
async def api_logout(request: Request):
    data = await request.json()
    username = str(data.get("username", "")).strip()
    user_ip = str(data.get("user_ip", "")).strip()
    if not username or not user_ip:
        return JSONResponse({"ok": False, "msg": "参数不完整"})
    try:
        mac, _ = db.get_session_identity(username, user_ip)
        success, err = get_client().logout(username, user_ip, "", mac)
    except Exception as e:  # noqa: BLE001
        success, err = False, str(e)
    db.offline_session(username, user_ip)
    db.clear_kick(username, user_ip)
    db.add_log(username, user_ip, "logout", err or "用户主动下线")
    return JSONResponse({"ok": success, "msg": err or "已断开网络"})


@app.get("/success", response_class=HTMLResponse)
def success_page(request: Request, username: str = "", user_ip: str = "",
                 url: str = "", device: str = ""):
    ctx = {"request": request, "username": username, "user_ip": user_ip, "url": url,
           "device": _detect_device(request, device)}
    ctx.update(_appearance())
    return templates.TemplateResponse(request, "success.html", ctx)


# ---------------- 管理后台 ----------------

# 支持 Docker 环境变量覆盖；未设置时保持原有默认值
ADMIN_USER = os.environ.get("PORTAL_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("PORTAL_ADMIN_PASS", "admin123")


def _check_credential(u: str, p: str) -> bool:
    return u == ADMIN_USER and p == ADMIN_PASS


def _admin_auth(request: Request) -> bool:
    """API 请求：仅接受 Authorization: Basic 头。"""
    import base64
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Basic "):
        try:
            raw = base64.b64decode(auth[6:]).decode("utf-8")
            u, p = raw.split(":", 1)
            return _check_credential(u, p)
        except Exception:  # noqa: BLE001
            return False
    return False


@app.get("/admin", response_class=HTMLResponse)
def admin_page(request: Request, u: str = "", p: str = ""):
    """管理后台入口：首次通过 URL 参数登录，成功后前端用 Basic 头访问 API。"""
    if not (_check_credential(u, p) or _admin_auth(request)):
        return HTMLResponse("""<!doctype html><html><head><meta charset="utf-8">
        <title>管理员登录</title><style>
        body{font-family:system-ui;background:#0f172a;color:#e2e8f0;display:flex;
        align-items:center;justify-content:center;height:100vh;margin:0}
        form{background:#1e293b;padding:32px;border-radius:12px;width:320px}
        input{width:100%;padding:10px;margin:8px 0;box-sizing:border-box;
        background:#0f172a;color:#fff;border:1px solid #475569;border-radius:6px}
        button{width:100%;padding:10px;background:#3b82f6;color:#fff;border:0;
        border-radius:6px;cursor:pointer;margin-top:12px}</style></head><body>
        <form method="get" action="/admin"><h2>管理后台登录</h2>
        <input name="u" placeholder="管理员账号" required>
        <input name="p" type="password" placeholder="密码" required>
        <button type="submit">登录</button></form></body></html>""")
    import base64
    token = base64.b64encode(f"{ADMIN_USER}:{ADMIN_PASS}".encode()).decode()
    return templates.TemplateResponse(request, "admin.html", {
        "request": request, "title": "Portal 管理后台", "org": settings.portal_org,
        "admin_token": token,
    })


@app.get("/admin/api/overview")
def admin_overview(request: Request):
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    stats = db.get_stats()
    stats["ok"] = True
    stats["logs"] = db.get_logs(20)
    stats["radius_stats"] = dict(_radius_server.stats) if _radius_server else {}
    return stats


@app.get("/admin/api/users")
def admin_users(request: Request):
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    return {"ok": True, "data": db.get_all_users()}


@app.get("/admin/api/users/export")
def admin_export_users(request: Request, ids: str = ""):
    """导出用户为 CSV（UTF-8 BOM，Excel 直接打开不乱码）。

    ids 为逗号分隔的用户 ID；留空导出全部用户，指定则仅导出选中用户。
    """
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    import csv
    import io

    all_users = db.get_all_users()
    selected = None
    if ids.strip():
        try:
            id_set = {int(x) for x in ids.split(",") if x.strip().isdigit()}
            if id_set:
                selected = id_set
        except ValueError:
            selected = None
    users = [u for u in all_users if u["id"] in selected] if selected is not None else all_users

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["用户名", "密码", "姓名", "手机", "状态", "到期天数", "并发上限", "限速Mbps", "MAC绑定"])
    now = int(time.time())
    for u in users:
        # 到期天数：永久=0；否则按剩余天数向上取整（导入时再换算回时间戳）
        expire_at = int(u.get("expire_at", 0) or 0)
        days = 0 if expire_at <= 0 or expire_at <= now else max(1, (expire_at - now + 86399) // 86400)
        w.writerow([u["username"], "", u.get("real_name", ""), u.get("phone", ""),
                    u.get("status", 1), days, u.get("max_concurrent", 0),
                    u.get("speed_limit", 0), db.format_mac(u.get("bind_mac", ""))])
    data = "\ufeff" + buf.getvalue()  # BOM 兼容 Excel
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(
        data, media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="portal_users.csv"'})


@app.post("/admin/api/users/import")
async def admin_import_users(request: Request):
    """批量导入用户：接收 CSV 文本，逐行校验，返回成功/失败明细。

    列顺序：用户名,密码,姓名,手机,状态(1/0),到期天数(0=永久),并发上限,限速Mbps,MAC绑定
    首行表头会自动跳过；密码列留空则自动生成随机密码。
    """
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    import csv
    import io
    import secrets

    try:
        d = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"ok": False, "msg": "请求格式错误"}, status_code=400)
    text = str(d.get("csv", ""))
    if not text.strip():
        return {"ok": False, "msg": "CSV 内容为空"}

    reader = csv.reader(io.StringIO(text.lstrip("\ufeff")))
    rows = list(reader)
    if not rows:
        return {"ok": False, "msg": "CSV 为空"}

    # 解析表头：识别是否是表头行（首格为"用户名"或 "username"）
    start = 0
    head = [c.strip() for c in rows[0]]
    if head and head[0] in ("用户名", "username", "user"):
        start = 1

    added, failed = 0, []
    seen = set()
    with db._conn() as conn:
        for idx, row in enumerate(rows[start:], start=start + 1):
            if not row or not any(str(x).strip() for x in row):
                continue
            cells = [str(x).strip() for x in row] + [""] * 9
            username, password = cells[0], cells[1]
            real_name, phone = cells[2], cells[3]
            if not username or not password:
                failed.append({"line": idx, "reason": "用户名或密码为空"})
                continue
            if username in seen:
                failed.append({"line": idx, "reason": "用户名在本文件中重复"})
                continue
            seen.add(username)
            try:
                status = int(cells[4] or 1)
                expire_days = int(cells[5] or 0)
                max_conc = int(cells[6] or 0)
                speed = int(cells[7] or 0)
            except ValueError:
                failed.append({"line": idx, "reason": "状态/有效期/并发/限速必须为数字"})
                continue
            if not password:
                password = secrets.token_urlsafe(8)
            bind_raw = cells[8]
            bind_mac = db.normalize_mac(bind_raw) if bind_raw else ""
            if bind_raw and not bind_mac:
                failed.append({"line": idx, "reason": "MAC 格式不正确"})
                continue
            expire_at = int(time.time()) + expire_days * 86400 if expire_days > 0 else 0
            try:
                conn.execute(
                    "INSERT INTO users(username,password,chap_password,real_name,phone,status,"
                    "expire_at,max_concurrent,speed_limit,bind_mac,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (username, db.hash_password(password), db.encrypt_chap_password(password),
                     real_name, phone, status, expire_at, max_conc, speed, bind_mac, int(time.time())))
                added += 1
            except Exception as e:  # noqa: BLE001
                failed.append({"line": idx, "reason": "已存在或写入失败: %s" % e})

    db.add_log("admin", "", "import_users", "导入成功%d条 失败%d条" % (added, len(failed)))
    return {"ok": True, "added": added, "failed_count": len(failed), "failures": failed}


@app.post("/admin/api/users")
async def admin_add_user(request: Request):
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    d = await request.json()
    username = str(d.get("username", "")).strip()
    password = str(d.get("password", ""))
    bind_mac_raw = str(d.get("bind_mac", "")).strip()
    bind_mac = db.normalize_mac(bind_mac_raw) if bind_mac_raw else ""
    if bind_mac_raw and not bind_mac:
        return {"ok": False, "msg": "MAC 格式不正确（应为 12 位十六进制）"}
    if not username or not password:
        return {"ok": False, "msg": "账号和密码不能为空"}
    try:
        with db._conn() as conn:
            conn.execute(
                "INSERT INTO users(username,password,chap_password,real_name,phone,status,expire_at,"
                "max_concurrent,speed_limit,bind_mac,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (username, db.hash_password(password), db.encrypt_chap_password(password),
                 str(d.get("real_name", "")),
                 str(d.get("phone", "")), int(d.get("status", 1)),
                 int(d.get("expire_at", 0)), int(d.get("max_concurrent", 0)),
                 int(d.get("speed_limit", 0)), bind_mac, int(time.time())))
        db.add_log("admin", "", "create_user", "创建用户 %s" % username)
        return {"ok": True, "msg": "用户已创建"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "msg": "创建失败: %s" % e}


@app.post("/admin/api/users/{uid}/bindmac")
async def admin_set_bindmac(uid: int, request: Request):
    """设置/取消用户终端 MAC 绑定。空 MAC 表示取消绑定。"""
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    d = await request.json()
    mac = str(d.get("bind_mac", "")).strip()
    ok, reason = db.set_bind_mac(uid, mac)
    if ok:
        db.add_log("admin", "", "bind_mac", "用户ID=%s 绑定MAC=%s" % (
            uid, db.format_mac(mac) or "(取消)"))
    return {"ok": ok, "msg": "已保存 MAC 绑定" if ok else reason}


@app.post("/admin/api/users/batch-delete")
async def admin_batch_del_users(request: Request):
    """批量删除用户：接收 id 列表，逐条删除并返回实际删除条数。"""
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    try:
        d = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"ok": False, "msg": "请求格式错误"}, status_code=400)
    ids = d.get("ids", [])
    if not isinstance(ids, list) or not ids:
        return {"ok": False, "msg": "未选择要删除的用户"}
    valid_ids = []
    for x in ids:
        try:
            valid_ids.append(int(x))
        except (ValueError, TypeError):
            continue
    if not valid_ids:
        return {"ok": False, "msg": "用户 ID 无效"}

    deleted = 0
    with db._conn() as conn:
        for uid in valid_ids:
            cur = conn.execute("DELETE FROM users WHERE id=?", (uid,))
            deleted += cur.rowcount
    db.add_log("admin", "", "batch_delete_users", "请求删除%d条 实际删除%d条" % (
        len(valid_ids), deleted))
    return {"ok": True, "deleted": deleted, "msg": "已删除 %d 个用户" % deleted}


@app.delete("/admin/api/users/{uid}")
def admin_del_user(uid: int, request: Request):
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    with db._conn() as conn:
        conn.execute("DELETE FROM users WHERE id=?", (uid,))
    return {"ok": True, "msg": "已删除"}


@app.get("/admin/api/sessions")
def admin_sessions(request: Request):
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    return {"ok": True, "data": db.get_online()}


@app.post("/admin/api/kick")
async def admin_kick(request: Request):
    """强制下线：Portal 协议通知 AC + 可选 CoA 下发，双通道保证生效。

    注意：两者都是同步 UDP 收发，必须放线程池执行，否则会阻塞事件循环导致前端 timeout。
    Portal 通知成功即视为下线成功；CoA 仅作补充，超时不影响结果。
    """
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    d = await request.json()
    username = str(d.get("username", "")).strip()
    user_ip = str(d.get("user_ip", "")).strip()
    method = str(d.get("method", "all")).strip()  # portal / coa / all

    import asyncio

    # 取在线会话的 MAC / 计费会话 ID：AC 靠这些字段精确定位要下线的用户表项
    mac, acct_session_id = db.get_session_identity(username, user_ip)

    results, msgs = [], []
    portal_ok = False

    if method in ("portal", "all"):
        try:
            ok, err = await asyncio.to_thread(
                get_client().logout, username, user_ip, "", mac)
            portal_ok = bool(ok)
            results.append(ok)
            msgs.append("Portal:%s" % ("OK" if ok else err))
        except Exception as e:  # noqa: BLE001
            results.append(False)
            msgs.append("Portal:%s" % e)

    if method in ("coa", "all"):
        if portal_ok and method == "all":
            # Portal 通道已成功下线用户，CoA 仅作后台补充，不阻塞响应
            asyncio.create_task(asyncio.to_thread(
                _coa_best_effort, username, user_ip, mac, acct_session_id))
            msgs.append("CoA:后台尝试")
        else:
            try:
                coa_ok, coa_msg = await asyncio.wait_for(
                    asyncio.to_thread(send_coa_disconnect, username, user_ip,
                                      mac, acct_session_id),
                    timeout=4.0)
                results.append(coa_ok)
                msgs.append("CoA:%s" % ("OK" if coa_ok else coa_msg))
            except asyncio.TimeoutError:
                results.append(False)
                msgs.append("CoA:超时(AC未响应3799)")
            except Exception as e:  # noqa: BLE001
                results.append(False)
                msgs.append("CoA:%s" % e)

    # 本地立即下线并登记抑制，防止 AC 延迟发来的计费报文把用户重新插回在线列表
    db.mark_kicked(username, user_ip)
    detail = "; ".join(msgs)
    db.add_log("admin", user_ip, "kick", "%s %s: %s [mac=%s sid=%s]" % (
        username, user_ip, detail, mac or "-", acct_session_id or "-"))
    # 本地会话已强制下线即视为成功；AC 通知失败仅作提示
    return {"ok": True, "msg": "已强制下线（%s）" % detail}


def _on_mac_bind_violation(username: str, user_ip: str, mac: str, reason: str):
    """计费 Start 检测到 MAC 绑定不符：本地立即下线 + 通知 AC 双通道踢下线。

    运行在 RADIUS 的计费线程（普通线程，无 asyncio 事件循环），因此这里用同步调用；
    每个计费报文独立线程，且协议层有超时控制，不会阻塞 Web 服务主线程。
    """
    db.mark_kicked(username, user_ip)
    logger.warning("MAC 绑定违规强制下线 user=%s ip=%s mac=%s reason=%s",
                   username, user_ip, mac, reason)
    try:
        acct_sid = db.get_session_identity(username, user_ip)[1]
    except Exception:  # noqa: BLE001
        acct_sid = ""
    try:
        get_client().logout(username, user_ip, "", mac)
    except Exception:  # noqa: BLE001
        logger.debug("MAC 违规 Portal 下线通知未成功", exc_info=True)
    _coa_best_effort(username, user_ip, mac, acct_sid)


def _coa_best_effort(username: str, user_ip: str, mac: str = "",
                     acct_session_id: str = ""):
    """后台静默尝试 CoA，不影响接口响应。"""
    try:
        ok, msg = send_coa_disconnect(username, user_ip, mac, acct_session_id)
        if not ok:
            logger.info("CoA 后台尝试未成功 user=%s ip=%s: %s", username, user_ip, msg)
    except Exception as e:  # noqa: BLE001
        logger.debug("CoA 后台尝试异常: %s", e)


def send_coa_disconnect(username: str, user_ip: str, mac: str = "",
                        acct_session_id: str = "") -> tuple[bool, str]:
    """向 AC 发送 RADIUS Disconnect-Request（RFC 3579），强制下线。

    注意：华为 AC 需在 radius-server 模板下开启授权/下线能力才会响应 3799。
    未开启时本函数会超时，调用方应容忍该失败（Portal 通道已单独生效）。
    mac / acct_session_id 用于让 AC 精确匹配在线用户表项，缺一都可能只回 ACK 不真下线。
    """
    import socket
    from . import radius_protocol as rp
    sock = None
    try:
        secret = settings.radius_secret.encode("utf-8")
        # CoA/Disconnect 目标：AC 的 RADIUS 源地址（即 AC 管理口 IP）
        target = settings.ac_ip
        # Acct-Session-Id 是 AC 定位用户最可靠的键；
        # Calling-Station-Id 语义是终端 MAC，绝不能填用户 IP（之前填错导致匹配失败）
        attrs = [(rp.A_USER_NAME, username)]
        if acct_session_id:
            attrs.append((rp.A_ACCT_SESSION_ID, acct_session_id))
        mac_clean = (mac or "").replace(":", "").replace("-", "").lower()
        if mac_clean:
            attrs.append((rp.A_CALLING_STATION_ID, mac_clean))
        if user_ip and "." in user_ip:
            attrs.append((rp.A_FRAMED_IP_ADDRESS, user_ip))
        raw = rp.encode_packet(rp.DISCONNECT_REQUEST, 1, b"\x00" * 16, attrs)
        digest = rp._md5(bytes([rp.DISCONNECT_REQUEST, 1]) +
                         struct.pack("!H", len(raw)) + b"\x00" * 16 +
                         raw[20:] + secret)
        raw = raw[:4] + digest + raw[20:]
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # 缩短到 2 秒，避免前端长时间等待
        sock.settimeout(min(2.0, float(settings.ac_timeout or 2.0)))
        sock.sendto(raw, (target, 3799))
        resp, _ = sock.recvfrom(4096)
        r = rp.decode_packet(resp)
        if r["code"] in (rp.DISCONNECT_ACK, rp.COA_ACK):
            return True, ""
        return False, "AC拒绝CoA(Code=%d)" % r["code"]
    except socket.timeout:
        return False, "超时(AC未响应3799)"
    except Exception as e:  # noqa: BLE001
        return False, str(e)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


@app.get("/admin/api/logs")
def admin_logs(request: Request, action: str = "", limit: int = 50):
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    return {"ok": True, "data": db.get_logs(limit, action)}


@app.get("/admin/api/radius")
def admin_radius(request: Request):
    """RADIUS 服务运行状态与统计。"""
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    return {"ok": True, "running": _radius_server is not None,
            "stats": dict(_radius_server.stats) if _radius_server else {},
            "config": {"auth_port": settings.radius_auth_port,
                       "acct_port": settings.radius_acct_port,
                       "coa_port": settings.radius_coa_port}}


@app.get("/admin/api/config")
def admin_get_config(request: Request):
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    return {"ok": True, "data": settings.public_dict()}


@app.post("/admin/api/config")
async def admin_set_config(request: Request):
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    d = await request.json()
    mapping = {"ac_ip": "ac_ip", "ac_port": "ac_port", "local_port": "local_port",
               "secret": "secret", "ac_timeout": "ac_timeout", "ac_retry": "ac_retry",
               "portal_title": "portal_title", "portal_org": "portal_org",
               "portal_subtitle": "portal_subtitle", "portal_logo": "portal_logo",
               "portal_bg": "portal_bg", "portal_theme": "portal_theme",
               "portal_footer": "portal_footer", "portal_notice": "portal_notice",
               "custom_link_name": "custom_link_name", "custom_link_url": "custom_link_url",
               "radius_enabled": "radius_enabled", "radius_secret": "radius_secret",
               "radius_auth_port": "radius_auth_port", "radius_acct_port": "radius_acct_port",
               "radius_coa_port": "radius_coa_port",
               "radius_interim_interval": "radius_interim_interval"}
    for k, v in d.items():
        if k in mapping and str(v) != "******":
            cur = getattr(settings, mapping[k])
            try:
                if isinstance(cur, bool):
                    setattr(settings, mapping[k], str(v).lower() in ("1", "true", "on"))
                else:
                    setattr(settings, mapping[k], type(cur)(v))
            except (ValueError, TypeError):
                pass
    from .config import save_settings
    save_settings(settings)
    reset_client()
    # 实时计费周期等 RADIUS 参数即时生效，无需重启容器
    if _radius_server is not None:
        _radius_server.interim_interval = max(0, int(settings.radius_interim_interval or 0))
    return {"ok": True, "msg": "配置已保存并生效"}


@app.post("/admin/api/upload")
async def admin_upload(request: Request):
    """上传门户图片（Logo / 背景图）。

    采用 base64 JSON 传输，无需 python-multipart 依赖；校验 MIME + 文件头，
    随机文件名 + 严格白名单，杜绝路径穿越与脚本文件落入静态目录。
    """
    if not _admin_auth(request):
        return JSONResponse({"ok": False, "msg": "未授权"}, status_code=401)
    import base64
    import re
    import secrets

    try:
        d = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"ok": False, "msg": "请求格式错误"}, status_code=400)
    data = str(d.get("data", ""))
    kind = str(d.get("kind", "logo")).lower()
    if kind not in ("logo", "bg"):
        kind = "logo"

    m = re.match(r"^data:image/([a-zA-Z0-9.+_-]+);base64,([A-Za-z0-9+/=\s]+)$",
                 data, re.S)
    if not m:
        return {"ok": False, "msg": "请选择 PNG / JPG / WebP / GIF 图片"}
    ext = m.group(1).lower()
    if ext == "jpeg":
        ext = "jpg"
    magic = {"png": b"\x89PNG", "jpg": b"\xff\xd8\xff",
             "gif": b"GIF8", "webp": b"RIFF"}
    if ext not in magic:
        return {"ok": False, "msg": "不支持的图片格式（仅 PNG/JPG/WebP/GIF）"}
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", m.group(2)), validate=True)
    except Exception:  # noqa: BLE001
        return {"ok": False, "msg": "图片数据损坏"}
    if not raw:
        return {"ok": False, "msg": "图片为空"}
    if len(raw) > 5 * 1024 * 1024:
        return {"ok": False, "msg": "图片不能超过 5MB"}
    if not raw.startswith(magic[ext]) or (ext == "webp" and raw[8:12] != b"WEBP"):
        return {"ok": False, "msg": "图片内容与格式不符"}

    upload_dir = UPLOAD_DIR
    os.makedirs(upload_dir, exist_ok=True)
    name = "%s_%s.%s" % (kind, secrets.token_hex(8), ext)
    try:
        with open(os.path.join(upload_dir, name), "wb") as f:
            f.write(raw)
    except OSError as e:  # noqa: BLE001
        return {"ok": False, "msg": "写入失败: %s" % e}

    # 同类图片最多保留 8 张，避免长期堆积
    try:
        old = [os.path.join(upload_dir, x) for x in os.listdir(upload_dir)
               if x.startswith(kind + "_")]
        old.sort(key=lambda p: os.path.getmtime(p), reverse=True)
        for p in old[8:]:
            os.remove(p)
    except OSError:
        pass
    return {"ok": True, "url": "/media/" + name, "msg": "图片已上传"}


@app.get("/media/{name}")
def portal_media(name: str):
    """匿名提供上传的门户图片（登录页无需认证即可加载）。

    文件名严格白名单，避免依赖 Nginx 是否放行 /static 目录。
    """
    import re
    from fastapi.responses import FileResponse
    if not re.fullmatch(r"(logo|bg)_[0-9a-f]{16}\.(png|jpg|gif|webp)", name):
        return JSONResponse({"ok": False, "msg": "图片不存在"}, status_code=404)
    path = os.path.join(UPLOAD_DIR, name)
    if not os.path.isfile(path):
        return JSONResponse({"ok": False, "msg": "图片不存在"}, status_code=404)
    return FileResponse(path)
