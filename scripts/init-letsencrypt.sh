#!/bin/sh
# 首次签发 Let's Encrypt 证书。
# 用法: sh scripts/init-letsencrypt.sh
# 依赖: openssl（用于生成一天期的占位自签证书）
set -eu

if [ ! -f .env ]; then
  echo "缺少 .env，请先 cp .env.example .env 并填写" >&2
  exit 1
fi

# shellcheck disable=SC1091
. ./.env

: "${DOMAIN:?请在 .env 中设置 DOMAIN}"
: "${CERTBOT_EMAIL:?请在 .env 中设置 CERTBOT_EMAIL}"

CONF_DIR=./certbot/conf
WWW_DIR=./certbot/www
LIVE_DIR="$CONF_DIR/live/$DOMAIN"

mkdir -p "$LIVE_DIR" "$WWW_DIR"

if [ ! -s "$LIVE_DIR/fullchain.pem" ]; then
  echo "[init] 生成占位自签证书，供 Nginx 首次启动使用..."
  openssl req -x509 -nodes -newkey rsa:2048 -days 1 \
    -keyout "$LIVE_DIR/privkey.pem" \
    -out "$LIVE_DIR/fullchain.pem" \
    -subj "/CN=$DOMAIN" >/dev/null 2>&1
fi

echo "[init] 启动 Nginx..."
docker compose up -d nginx
sleep 3

echo "[init] 申请证书..."
EXTRA=""
if [ "${STAGING:-0}" = "1" ]; then
  EXTRA="--staging"
fi
# shellcheck disable=SC2086
docker compose --profile tools run --rm certbot certonly \
  --webroot -w /var/www/certbot \
  -d "$DOMAIN" \
  --email "$CERTBOT_EMAIL" \
  --agree-tos --no-eff-email \
  --force-renewal $EXTRA

echo "[init] 重载 Nginx..."
docker compose exec nginx nginx -s reload

echo "[init] 完成。现在可运行: docker compose up -d"
