#!/bin/bash
# 外置 Portal 认证系统 - Docker 一键安装
# 用法：sudo bash install.sh
# 可选环境变量：HTTP_PORT / RADIUS_*_PORT / PORTAL_UDP_PORT / DATA_DIR /
#               STOP_LEGACY / PORTAL_ADMIN_USER / PORTAL_ADMIN_PASS / BASE_IMAGE / PIP_INDEX_URL
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${IMAGE:-portal-auth:latest}"
CONTAINER="${CONTAINER:-portal-auth}"
DATA_DIR="${DATA_DIR:-/opt/portal-auth-data}"
LEGACY_DIR="${LEGACY_DIR:-/opt/portal-auth}"
HTTP_PORT="${HTTP_PORT:-80}"
RADIUS_AUTH_PORT="${RADIUS_AUTH_PORT:-1812}"
RADIUS_ACCT_PORT="${RADIUS_ACCT_PORT:-1813}"
RADIUS_COA_PORT="${RADIUS_COA_PORT:-3799}"
PORTAL_UDP_PORT="${PORTAL_UDP_PORT:-50100}"
STOP_LEGACY="${STOP_LEGACY:-1}"
BASE_IMAGE="${BASE_IMAGE:-python:3.12-slim}"
PIP_INDEX_URL="${PIP_INDEX_URL:-https://mirrors.aliyun.com/pypi/simple/}"
ADMIN_USER="${PORTAL_ADMIN_USER:-admin}"
ADMIN_PASS="${PORTAL_ADMIN_PASS:-admin123}"

log(){ echo "[install] $*"; }

[ "$(id -u)" -eq 0 ] || { echo "请用 root 执行：sudo bash install.sh" >&2; exit 1; }

# 1) Docker 引擎
if ! command -v docker >/dev/null 2>&1; then
  log "未检测到 Docker，正在安装 docker.io ..."
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io
  systemctl enable --now docker >/dev/null
fi
docker info >/dev/null 2>&1 || { echo "Docker 守护进程不可用，请检查 docker 服务" >&2; exit 1; }
log "Docker: $(docker --version)"

# 1b) 基础镜像：内网直连 Docker Hub 失败时自动配置国内加速器并重试
if [ "${SKIP_BUILD:-0}" != "1" ] && ! docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
  if ! timeout 60 docker pull "$BASE_IMAGE" >/dev/null 2>&1; then
    log "无法直连拉取 $BASE_IMAGE，改用默认国内镜像加速器（替换失效配置）"
    MIRRORS="${REGISTRY_MIRRORS:-https://docker.m.daocloud.io,https://docker.1ms.run}"
    python3 -c "
import json, os, sys
p = '/etc/docker/daemon.json'
d = json.load(open(p)) if os.path.exists(p) else {}
# 直连失败说明现有镜像源不可用：替换为默认加速器，保留 daemon.json 其它配置。
# 注意不能简单追加——若排在首位的节点返回业务错误（如节点繁忙），Docker 不会回退到后续节点。
d['registry-mirrors'] = [x.strip() for x in sys.argv[1].split(',') if x.strip()]
json.dump(d, open(p, 'w'), indent=2)
" "$MIRRORS"
    systemctl restart docker >/dev/null 2>&1
    sleep 3
    if ! timeout 180 docker pull "$BASE_IMAGE" >/dev/null 2>&1; then
      echo "仍无法拉取基础镜像 $BASE_IMAGE。" >&2
      echo "请配置可用的镜像加速器，或设置 BASE_IMAGE 指向内网可访问的仓库。" >&2
      exit 1
    fi
  fi
fi

# 2) 停止旧部署（务必先停服务再复制数据库，避免 SQLite WAL 不一致）
if [ "$STOP_LEGACY" = "1" ]; then
  if systemctl is-active --quiet portal-auth 2>/dev/null; then
    log "停止并禁用旧 systemd 服务 portal-auth（端口由容器接管）"
    systemctl stop portal-auth
    systemctl disable portal-auth >/dev/null 2>&1 || true
  fi
  if [ "$HTTP_PORT" = "80" ] && systemctl is-active --quiet nginx 2>/dev/null; then
    SITES=$(ls -1 /etc/nginx/sites-enabled/ 2>/dev/null | wc -l)
    if [ "$SITES" -le 1 ]; then
      log "停止宿主机 Nginx（站点数=$SITES，容器直接提供 80 端口）"
      systemctl stop nginx
      systemctl disable nginx >/dev/null 2>&1 || true
    else
      echo "Nginx 上配置了 $SITES 个站点，未自动停止。" >&2
      echo "请改用 HTTP_PORT=8080 启动容器，或手动停止 Nginx 后重试。" >&2
      exit 1
    fi
  fi
fi

# 3) 数据卷初始化：优先迁移现有配置与数据
mkdir -p "$DATA_DIR/uploads"
if [ ! -f "$DATA_DIR/config.ini" ]; then
  if [ -f "$LEGACY_DIR/config.ini" ]; then
    cp "$LEGACY_DIR/config.ini" "$DATA_DIR/config.ini"
    log "已迁移现有 config.ini（AC 参数与密钥保留）"
  else
    cp "$SRC_DIR/docker/config.docker.ini" "$DATA_DIR/config.ini"
    log "已生成默认配置 $DATA_DIR/config.ini"
  fi
fi
if [ ! -f "$DATA_DIR/portal.db" ] && [ -f "$LEGACY_DIR/data/portal.db" ]; then
  cp "$LEGACY_DIR/data/portal.db" "$DATA_DIR/portal.db"
  log "已迁移现有数据库（用户、会话、日志保留）"
fi
if [ -d "$LEGACY_DIR/app/static/uploads" ]; then
  cp -rn "$LEGACY_DIR/app/static/uploads/." "$DATA_DIR/uploads/" 2>/dev/null || true
  log "已迁移已上传的门户图片"
fi
chown -R 1000:1000 "$DATA_DIR"
log "数据目录: $DATA_DIR"

# 4) 构建镜像（SKIP_BUILD=1 时用 docker load 导入的现成镜像，适用于完全离线环境）
if [ "${SKIP_BUILD:-0}" != "1" ]; then
  log "构建镜像 $IMAGE（基础镜像 $BASE_IMAGE）..."
  docker build \
    --build-arg "BASE_IMAGE=$BASE_IMAGE" \
    --build-arg "PIP_INDEX_URL=$PIP_INDEX_URL" \
    -t "$IMAGE" "$SRC_DIR"
else
  docker image inspect "$IMAGE" >/dev/null 2>&1 || {
    echo "镜像 $IMAGE 不存在，请先执行 docker load -i <镜像tar>" >&2; exit 1; }
  log "跳过构建，使用已有镜像 $IMAGE"
fi

# 5) 启动容器
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
log "启动容器 ..."
docker run -d --name "$CONTAINER" --restart unless-stopped \
  -p "${HTTP_PORT}:8000/tcp" \
  -p "${RADIUS_AUTH_PORT}:1812/udp" \
  -p "${RADIUS_ACCT_PORT}:1813/udp" \
  -p "${RADIUS_COA_PORT}:3799/udp" \
  -p "${PORTAL_UDP_PORT}:50100/udp" \
  -v "${DATA_DIR}:/data" \
  -e PORTAL_CONFIG_PATH=/data/config.ini \
  -e PORTAL_DB_PATH=/data/portal.db \
  -e PORTAL_UPLOAD_DIR=/data/uploads \
  -e "PORTAL_ADMIN_USER=$ADMIN_USER" \
  -e "PORTAL_ADMIN_PASS=$ADMIN_PASS" \
  -e TZ=Asia/Shanghai \
  "$IMAGE"

# 6) 健康检查
URL="http://127.0.0.1:${HTTP_PORT}"
OK=0
for i in $(seq 1 30); do
  if curl -fsS "$URL/health" >/dev/null 2>&1; then OK=1; break; fi
  sleep 1
done
echo
if [ "$OK" = "1" ]; then
  IP=$(hostname -I 2>/dev/null | awk '{print $1}')
  [ -z "$IP" ] && IP="<服务器IP>"
  SUFFIX=""; [ "$HTTP_PORT" != "80" ] && SUFFIX=":${HTTP_PORT}"
  echo "========== 安装完成 =========="
  curl -s "$URL/health"; echo
  echo "门户地址 : http://${IP}${SUFFIX}/"
  echo "管理后台 : http://${IP}${SUFFIX}/admin  (${ADMIN_USER} / ${ADMIN_PASS})"
  echo "数据目录 : $DATA_DIR"
  echo "查看日志 : docker logs -f $CONTAINER"
  echo "重启服务 : docker restart $CONTAINER"
  echo "停止服务 : docker stop $CONTAINER"
else
  echo "服务未就绪，请查看日志：docker logs $CONTAINER" >&2
  docker logs --tail 30 "$CONTAINER" >&2 || true
  exit 1
fi
