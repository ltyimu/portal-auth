#!/bin/bash
# 外置 Portal 认证系统 - Ubuntu 部署脚本（在目标服务器 root 下执行）
set -e

APP_DIR=/opt/portal-auth
echo "[1/6] 创建应用目录 $APP_DIR"
mkdir -p "$APP_DIR"

echo "[2/6] 安装系统依赖"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv python3-pip nginx curl >/dev/null

echo "[3/6] 创建 Python 虚拟环境并安装依赖"
python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install -q -i https://mirrors.aliyun.com/pypi/simple/ --trusted-host mirrors.aliyun.com --upgrade pip
"$APP_DIR/venv/bin/pip" install -q -i https://mirrors.aliyun.com/pypi/simple/ --trusted-host mirrors.aliyun.com -r "$APP_DIR/requirements.txt"

echo "[4/6] 初始化配置（升级时若缺少 [radius] 段则用生产模板覆盖）"
if [ ! -f "$APP_DIR/config.ini" ] || ! grep -q '^\[radius\]' "$APP_DIR/config.ini"; then
  cp "$APP_DIR/config.prod.ini" "$APP_DIR/config.ini"
fi
mkdir -p "$APP_DIR/data"
# 数据库升级由 init_db() 自动迁移（保留用户数据）

echo "[5/6] 安装 systemd 服务"
cp "$APP_DIR/deploy/portal-auth.service" /etc/systemd/system/portal-auth.service
systemctl daemon-reload
systemctl enable portal-auth
systemctl restart portal-auth

echo "[6/6] 配置 Nginx 反向代理"
cp "$APP_DIR/deploy/nginx-portal.conf" /etc/nginx/sites-available/portal-auth
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/portal-auth /etc/nginx/sites-enabled/portal-auth
nginx -t && systemctl restart nginx

echo "========== 部署完成 =========="
systemctl is-active portal-auth && echo "portal-auth 服务运行中"
curl -s http://127.0.0.1/health || true
echo ""
echo "访问地址: http://192.168.4.6/"
echo "管理后台: http://192.168.4.6/admin  (admin / admin123)"
