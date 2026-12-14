# -*- coding: utf-8 -*-
"""配置管理：从 config.ini 读取，支持热更新部分字段。"""

import configparser
import os
from dataclasses import dataclass, asdict

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 容器部署时由环境变量指向数据卷；未设置则沿用项目内路径（兼容原有部署）
CONFIG_PATH = os.environ.get("PORTAL_CONFIG_PATH") or os.path.join(BASE_DIR, "config.ini")


@dataclass
class Settings:
    # AC 对接
    ac_ip: str = "127.0.0.1"
    ac_port: int = 2000
    local_port: int = 2001
    secret: str = "portal@2026"
    ac_timeout: float = 3.0
    ac_retry: int = 2
    # 认证
    auth_mode: str = "local"
    # RADIUS 服务
    radius_enabled: bool = True
    radius_secret: str = "radius@2026"
    radius_auth_port: int = 1812
    radius_acct_port: int = 1813
    radius_coa_port: int = 3799
    # 实时计费上报周期(秒)：在 Access-Accept 下发 Acct-Interim-Interval，0=不启用
    radius_interim_interval: int = 60
    # 服务
    bind_host: str = "0.0.0.0"
    bind_port: int = 8000
    # 门户
    portal_title: str = "WLAN 认证门户"
    portal_org: str = "网络服务中心"
    # 门户外观（管理后台可自定义）
    portal_subtitle: str = "安全、便捷的无线网络接入服务"
    portal_logo: str = ""          # /static/uploads/xxx 或外链 URL
    portal_bg: str = ""            # 背景图 URL，留空用渐变
    portal_theme: str = "blue"     # blue / indigo / teal / purple / sunset
    portal_footer: str = "认证由外置 Portal 系统提供 · 账号安全受保护"
    portal_notice: str = ""        # 登录页公告，留空不显示
    # 自定义跳转链接（登录页 / 成功页按钮，后台可配置）
    custom_link_name: str = "自定义链接"
    custom_link_url: str = ""
    # 模拟 AC
    mock_ac_enabled: bool = False
    mock_ac_port: int = 2000

    def public_dict(self):
        d = asdict(self)
        # 密钥不暴露给前端
        d["secret"] = "******" if self.secret else ""
        d["radius_secret"] = "******" if self.radius_secret else ""
        return d


def _get(cfg, section, key, default=None, cast=str):
    try:
        raw = cfg.get(section, key)
    except (configparser.NoSectionError, configparser.NoOptionError):
        return default
    if raw is None:
        return default
    try:
        return cast(raw)
    except (ValueError, TypeError):
        return default


def _as_bool(v):
    return str(v).lower() in ("1", "true", "yes", "on")


def load_settings(path: str = CONFIG_PATH) -> Settings:
    cfg = configparser.ConfigParser()
    if os.path.exists(path):
        cfg.read(path, encoding="utf-8")
    s = Settings()
    s.ac_ip = _get(cfg, "ac", "ip", s.ac_ip)
    s.ac_port = _get(cfg, "ac", "port", s.ac_port, int)
    s.local_port = _get(cfg, "ac", "local_port", s.local_port, int)
    s.secret = _get(cfg, "ac", "secret", s.secret)
    s.ac_timeout = _get(cfg, "ac", "timeout", s.ac_timeout, float)
    s.ac_retry = _get(cfg, "ac", "retry", s.ac_retry, int)
    s.auth_mode = _get(cfg, "auth", "mode", s.auth_mode)
    s.radius_enabled = _get(cfg, "radius", "enabled", s.radius_enabled, _as_bool)
    s.radius_secret = _get(cfg, "radius", "secret", s.radius_secret)
    s.radius_auth_port = _get(cfg, "radius", "auth_port", s.radius_auth_port, int)
    s.radius_acct_port = _get(cfg, "radius", "acct_port", s.radius_acct_port, int)
    s.radius_coa_port = _get(cfg, "radius", "coa_port", s.radius_coa_port, int)
    s.radius_interim_interval = _get(cfg, "radius", "interim_interval", s.radius_interim_interval, int)
    s.bind_host = _get(cfg, "server", "host", s.bind_host)
    s.bind_port = _get(cfg, "server", "port", s.bind_port, int)
    s.portal_title = _get(cfg, "portal", "title", s.portal_title)
    s.portal_org = _get(cfg, "portal", "org", s.portal_org)
    s.portal_subtitle = _get(cfg, "portal", "subtitle", s.portal_subtitle)
    s.portal_logo = _get(cfg, "portal", "logo", s.portal_logo)
    s.portal_bg = _get(cfg, "portal", "bg", s.portal_bg)
    s.portal_theme = _get(cfg, "portal", "theme", s.portal_theme)
    s.portal_footer = _get(cfg, "portal", "footer", s.portal_footer)
    s.portal_notice = _get(cfg, "portal", "notice", s.portal_notice)
    s.custom_link_name = _get(cfg, "portal", "custom_link_name", s.custom_link_name)
    s.custom_link_url = _get(cfg, "portal", "custom_link_url", s.custom_link_url)
    s.mock_ac_enabled = _get(cfg, "mock_ac", "enabled", s.mock_ac_enabled, _as_bool)
    s.mock_ac_port = _get(cfg, "mock_ac", "port", s.mock_ac_port, int)
    return s


def save_settings(s: Settings, path: str = CONFIG_PATH):
    cfg = configparser.ConfigParser()
    cfg["ac"] = {
        "ip": s.ac_ip, "port": str(s.ac_port), "local_port": str(s.local_port),
        "secret": s.secret, "timeout": str(s.ac_timeout), "retry": str(s.ac_retry),
    }
    cfg["auth"] = {"mode": s.auth_mode}
    cfg["radius"] = {
        "enabled": str(s.radius_enabled).lower(), "secret": s.radius_secret,
        "auth_port": str(s.radius_auth_port), "acct_port": str(s.radius_acct_port),
        "coa_port": str(s.radius_coa_port), "interim_interval": str(s.radius_interim_interval),
    }
    cfg["server"] = {"host": s.bind_host, "port": str(s.bind_port)}
    cfg["portal"] = {"title": s.portal_title, "org": s.portal_org,
                     "subtitle": s.portal_subtitle, "logo": s.portal_logo,
                     "bg": s.portal_bg, "theme": s.portal_theme,
                     "footer": s.portal_footer, "notice": s.portal_notice,
                     "custom_link_name": s.custom_link_name,
                     "custom_link_url": s.custom_link_url}
    cfg["mock_ac"] = {"enabled": str(s.mock_ac_enabled).lower(), "port": str(s.mock_ac_port)}
    with open(path, "w", encoding="utf-8") as f:
        cfg.write(f)


settings = load_settings()
