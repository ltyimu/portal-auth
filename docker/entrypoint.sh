#!/bin/sh
set -e

mkdir -p /data/uploads

if ! touch /data/.write_test 2>/dev/null; then
  echo "[entrypoint] 错误：/data 不可写，请在宿主机执行 chown -R 1000:1000 <数据目录>" >&2
  exit 1
fi
rm -f /data/.write_test

if [ ! -f /data/config.ini ]; then
  cp /app/config.docker.ini /data/config.ini
  echo "[entrypoint] 首次启动：已生成 /data/config.ini，请按实际 AC 参数修改"
fi

if [ ! -f /data/portal.db ]; then
  echo "[entrypoint] 首次启动：SQLite 数据库将由应用自动初始化"
fi

exec "$@"
