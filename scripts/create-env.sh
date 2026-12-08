#!/bin/sh
# 从 .env.example 生成生产 .env；全程不打印任何密钥/密码。
# 用法: sh scripts/create-env.sh <DOMAIN> <CERTBOT_EMAIL> [OUTPUT=.env]
set -eu

usage() {
  printf '%s\n' \
    '用法: sh scripts/create-env.sh <DOMAIN> <CERTBOT_EMAIL> [OUTPUT=.env]' \
    '示例: sh scripts/create-env.sh vault.example.com ops@example.com .env'
}

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  usage >&2
  exit 2
fi

DOMAIN=$1
CERTBOT_EMAIL=$2
OUTPUT=${3:-.env}

if [ -z "$DOMAIN" ] || [ -z "$CERTBOT_EMAIL" ]; then
  printf '[FAIL] DOMAIN 与 CERTBOT_EMAIL 均不能为空。\n' >&2
  usage >&2
  exit 2
fi

# 空白与 # 会破坏 .env 的键值解析，提前拒绝（仅校验，不回显内容）。
case "$DOMAIN$CERTBOT_EMAIL" in
  *[[:space:]]*|*'#'*)
    printf '[FAIL] 参数不能包含空白或 # 字符（会破坏 .env 解析）。\n' >&2
    exit 2
    ;;
esac

if [ -e "$OUTPUT" ]; then
  printf '[FAIL] 目标文件已存在，拒绝覆盖: %s\n' "$OUTPUT" >&2
  printf '[FIX] 请先人工离线备份旧文件，确认不再需要后手动移除，再重新运行本脚本。\n' >&2
  exit 3
fi

OUTPUT_DIR=$(dirname -- "$OUTPUT")
if [ ! -d "$OUTPUT_DIR" ]; then
  printf '[FAIL] 输出目录不存在: %s\n' "$OUTPUT_DIR" >&2
  exit 3
fi

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TEMPLATE="$ROOT_DIR/.env.example"
if [ ! -f "$TEMPLATE" ]; then
  printf '[FAIL] 找不到环境变量模板: %s\n' "$TEMPLATE" >&2
  exit 4
fi

if ! command -v openssl >/dev/null 2>&1; then
  printf '[FAIL] 需要 openssl 生成随机密钥，请先安装。\n' >&2
  exit 4
fi

# 仅使用十六进制字符，避免 URL 中的 @ : / # % 等需要百分号编码。
SECRET_KEY=$(openssl rand -hex 32)
PG_PASSWORD=$(openssl rand -hex 24)
REDIS_PASSWORD=$(openssl rand -hex 24)

# 从模板继承数据库用户/库名；模板缺失时使用仓库默认值。
POSTGRES_USER=$(sed -n 's/^POSTGRES_USER=//p' "$TEMPLATE" | head -n 1)
POSTGRES_DB=$(sed -n 's/^POSTGRES_DB=//p' "$TEMPLATE" | head -n 1)
[ -n "$POSTGRES_USER" ] || POSTGRES_USER=vault
[ -n "$POSTGRES_DB" ] || POSTGRES_DB=vault

DB_URL="postgresql+asyncpg://${POSTGRES_USER}:${PG_PASSWORD}@db:5432/${POSTGRES_DB}"
REDIS_URL="redis://:${REDIS_PASSWORD}@redis:6379/0"

TMP_OUTPUT="${OUTPUT}.tmp.$$"
cleanup() {
  if [ -e "$TMP_OUTPUT" ]; then
    rm -f "$TMP_OUTPUT"
  fi
}
trap cleanup EXIT HUP INT TERM

# 逐行透传模板，仅替换 7 个键；这里是对文件流的读取，不是交互式输入。
while IFS= read -r line || [ -n "$line" ]; do
  key=${line%%=*}
  case "$key" in
    SECRET_KEY)        printf 'SECRET_KEY=%s\n' "$SECRET_KEY" ;;
    DOMAIN)            printf 'DOMAIN=%s\n' "$DOMAIN" ;;
    CERTBOT_EMAIL)     printf 'CERTBOT_EMAIL=%s\n' "$CERTBOT_EMAIL" ;;
    POSTGRES_PASSWORD) printf 'POSTGRES_PASSWORD=%s\n' "$PG_PASSWORD" ;;
    REDIS_PASSWORD)    printf 'REDIS_PASSWORD=%s\n' "$REDIS_PASSWORD" ;;
    DB_URL)            printf 'DB_URL=%s\n' "$DB_URL" ;;
    REDIS_URL)         printf 'REDIS_URL=%s\n' "$REDIS_URL" ;;
    *)                 printf '%s\n' "$line" ;;
  esac
done < "$TEMPLATE" > "$TMP_OUTPUT"

chmod 600 "$TMP_OUTPUT"
mv -f "$TMP_OUTPUT" "$OUTPUT"
trap - EXIT HUP INT TERM

printf '[OK] 已生成环境变量文件: %s\n' "$OUTPUT"
printf '[提醒] 该文件含生产密钥，请立即离线加密备份（密码管理器 / 加密U盘）；不要提交 Git，不要通过聊天或邮件传输。\n'
