#!/bin/sh
# 部署前检查：--local 只做仓库静态检查；默认模式在目标机做完整 preflight。
# 用法: sh scripts/preflight-target.sh [--local]
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
COMPOSE="$ROOT_DIR/docker-compose.yml"
ENV_FILE="$ROOT_DIR/.env"
ENV_EXAMPLE="$ROOT_DIR/.env.example"
NGINX_CONF="$ROOT_DIR/nginx/vault.conf"
README="$ROOT_DIR/README.md"
CHECKLIST="$ROOT_DIR/docs/deployment-checklist.md"
DOMAIN=''
MODE='target'

usage() {
  printf '%s\n' \
    '用法: sh scripts/preflight-target.sh [--local]' \
    '  --local  只做仓库静态检查（无 Docker / 不读取 .env / 不联网）' \
    '  默认      在目标机按顺序执行完整 preflight'
}

pass() { printf '[PASS] %s\n' "$1"; }
skip() { printf '[SKIP] %s；原因: %s\n' "$1" "$2"; }
fail() {
  printf '[FAIL] %s\n' "$1" >&2
  printf '[FIX] %s\n' "$2" >&2
  exit 1
}

require_file() {
  if [ ! -f "$1" ]; then
    fail "缺少文件: $1" "请 checkout 完整仓库或补齐该文件后再运行。"
  fi
}

grep_file() {
  # $1=文件  $2=固定字符串  $3=描述
  if ! grep -Fq "$2" "$1"; then
    fail "静态检查失败: $3" "请在 $1 中补齐: $2"
  fi
}

env_value() {
  # 读取 .env 中的键；返回值仅在脚本内部用于判断，调用方禁止打印。
  sed -n "s/^${1}=//p" "$ENV_FILE" | head -n 1 \
    | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"
}

if [ "$#" -gt 1 ]; then
  usage >&2
  exit 2
fi
case "${1:-}" in
  '')        MODE='target' ;;
  --local)   MODE='local' ;;
  -h|--help) usage; exit 0 ;;
  *) printf '[FAIL] 未知参数: %s\n' "$1" >&2; usage >&2; exit 2 ;;
esac

local_static_checks() {
  printf '[INFO] 本地静态检查开始（不连接目标机、不读取真实 .env）...\n'

  require_file "$COMPOSE" "docker-compose.yml"
  require_file "$ENV_EXAMPLE" ".env.example"
  require_file "$NGINX_CONF" "nginx/vault.conf"
  require_file "$ROOT_DIR/alembic/versions/0001_initial.py" "alembic/versions/0001_initial.py"
  require_file "$ROOT_DIR/alembic/versions/0002_hardening.py" "alembic/versions/0002_hardening.py"
  require_file "$README" "README.md"
  require_file "$CHECKLIST" "docs/deployment-checklist.md"
  pass "仓库必需文件齐全"

  PY=''
  for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1; then
      PY=$candidate
      break
    fi
  done

  if [ -n "$PY" ] && "$PY" -c 'import yaml' >/dev/null 2>&1; then
    if "$PY" -c 'import sys, yaml; yaml.safe_load(open(sys.argv[1], encoding="utf-8"))' "$COMPOSE" >/dev/null 2>&1; then
      pass "docker-compose.yml 通过 yaml.safe_load 解析"
    else
      fail "docker-compose.yml YAML 解析失败" "修正 YAML 缩进 / 语法后重试。"
    fi
  else
    skip "docker-compose.yml 的 PyYAML 解析" "未找到可用的 Python + PyYAML，改用关键字段文本检查"
    for token in 'services:' 'app:' 'db:' 'redis:' 'nginx:' 'certbot:' 'vaultnet:' '172.28.0.0/16'; do
      grep_file "$COMPOSE" "$token" "compose 缺少关键字段: $token"
    done
    pass "docker-compose.yml 关键字段文本检查通过"
  fi

  for key in SECRET_KEY DOMAIN CERTBOT_EMAIL POSTGRES_PASSWORD REDIS_PASSWORD DB_URL REDIS_URL COOKIE_SECURE FORWARDED_ALLOW_IPS MAX_IMPORT_BYTES; do
    if ! grep -Eq "^${key}=" "$ENV_EXAMPLE"; then
      fail ".env.example 缺少配置项: $key" "补齐模板项后重新生成 .env。"
    fi
  done
  pass ".env.example 必备配置项齐全"

  for directive in \
    'client_max_body_size 64m;' \
    'error_page 413 = @too_large;' \
    '备份文件超过 64MB 上限' \
    'X-Real-IP $remote_addr;' \
    'X-Forwarded-For $remote_addr;' \
    'X-Forwarded-Proto $scheme;' \
    'ssl_protocols TLSv1.2 TLSv1.3;' \
    'limit_req_zone' \
    'return 301 https://' \
    'server_name ${DOMAIN}'; do
    grep_file "$NGINX_CONF" "$directive" "nginx 配置缺少关键指令: $directive"
  done
  pass "nginx/vault.conf 关键指令齐全"

  grep_file "$ROOT_DIR/alembic/versions/0001_initial.py" '0001_initial' "0001 初始 revision"
  grep_file "$ROOT_DIR/alembic/versions/0002_hardening.py" '0002_hardening' "0002 加固 revision"
  grep_file "$ROOT_DIR/alembic/versions/0002_hardening.py" 'idx_entries_tags_hmac_gin' "0002 中的 GIN 表达式索引定义"
  pass "0001 / 0002 迁移与 GIN 索引定义存在"

  digest_line=$(grep -E '^[[:space:]]*image:[[:space:]]*certbot/certbot:' "$COMPOSE" | head -n 1 || true)
  digest=$(printf '%s\n' "$digest_line" | sed -n 's/.*@sha256:\([0-9a-fA-F]\{64\}\).*/\1/p' | head -n 1)
  if [ -z "$digest" ]; then
    fail "certbot digest 格式检查失败" "将 certbot 镜像改为 @sha256:<64位十六进制> 固定版本。"
  fi
  pass "certbot digest 格式正确（在线核验由 verify-certbot-digest.sh 完成）"

  for ref in 'scripts/create-env.sh' 'scripts/verify-certbot-digest.sh' 'scripts/preflight-target.sh' 'docs/deployment-checklist.md'; do
    grep_file "$README" "$ref" "README 缺少引用: $ref"
  done
  for ref in '硬门槛' 'X-Forwarded-For' 'pg_dump' 'alembic upgrade head' 'docker compose config' 'nginx -t' '413' 'CI'; do
    grep_file "$CHECKLIST" "$ref" "部署清单缺少覆盖项: $ref"
  done
  pass "README 与部署清单引用齐全"

  skip "docker / compose 版本与 config -q 检查" "--local 静态模式不连接目标机 Docker"
  skip ".env 必填项检查" "--local 静态模式不读取真实 .env，避免泄露密钥"
  skip "宿主机 172.28.0.0/16 路由冲突检查" "--local 静态模式不检查宿主机网络"
  skip "nginx -t / alembic / GIN 索引 SQL 检查" "--local 静态模式不连接运行中的容器"
  skip "certbot 官方 digest 在线二次核验" "--local 静态模式不联网，由 verify-certbot-digest.sh 在目标机执行"
  skip "HTTPS /api/health 与 413 网关实测" "--local 静态模式不发起外网请求"

  printf '[PASS] 本地静态检查全部通过。\n'
  exit 0
}

target_checks() {
  printf '[INFO] 目标机 preflight 开始（不会打印任何密钥/密码）...\n'

  # a. Docker 与 Compose Plugin
  if ! command -v docker >/dev/null 2>&1; then
    fail "未找到 docker 命令" "在目标机安装 Docker Engine 后重试。"
  fi
  if ! docker compose version >/dev/null 2>&1; then
    fail "docker compose plugin 不可用" "安装 Docker Compose Plugin，使 docker compose version 可执行。"
  fi
  pass "docker 与 compose plugin 可用"

  # b. .env 必填项（只判断长度/非空/占位符，绝不打印值）
  if [ ! -f "$ENV_FILE" ]; then
    fail "缺少 .env" "运行 sh scripts/create-env.sh <DOMAIN> <EMAIL> .env 生成，并离线加密备份。"
  fi
  for key in SECRET_KEY DOMAIN CERTBOT_EMAIL POSTGRES_PASSWORD REDIS_PASSWORD DB_URL REDIS_URL; do
    value=$(env_value "$key")
    if [ -z "$value" ]; then
      fail ".env 中 $key 为空或缺失" "用 create-env.sh 重新生成 .env，或人工补齐该项。"
    fi
    case "$value" in
      *change-me*|*CHANGE_ME*|*example.com*)
        fail ".env 中 $key 仍为模板占位符" "替换为真实值；不要使用 .env.example 的默认值。"
        ;;
    esac
  done
  secret_key=$(env_value SECRET_KEY)
  pg_password=$(env_value POSTGRES_PASSWORD)
  redis_password=$(env_value REDIS_PASSWORD)
  db_url=$(env_value DB_URL)
  redis_url=$(env_value REDIS_URL)
  if [ "${#secret_key}" -lt 32 ]; then
    fail "SECRET_KEY 长度不足" "使用 openssl rand -hex 32 生成 64 位十六进制字符串。"
  fi
  if [ "${#pg_password}" -lt 16 ] || [ "${#redis_password}" -lt 16 ]; then
    fail "数据库或 Redis 密码长度不足" "使用 openssl rand -hex 24 重新生成并同步 URL。"
  fi
  case "$db_url" in
    *"$pg_password"*) ;;
    *) fail "DB_URL 未内嵌 POSTGRES_PASSWORD" "确保 DB_URL 中的密码与 POSTGRES_PASSWORD 完全一致（纯十六进制无需转义）。" ;;
  esac
  case "$redis_url" in
    *"$redis_password"*) ;;
    *) fail "REDIS_URL 未内嵌 REDIS_PASSWORD" "确保 REDIS_URL 中的密码与 REDIS_PASSWORD 完全一致。" ;;
  esac
  DOMAIN=$(env_value DOMAIN)
  pass ".env 必填项检查通过（未输出任何值）"

  # c. Compose 配置语法（不回显 config 内容，避免泄露变量值）
  if ! docker compose config -q >/dev/null 2>&1; then
    fail "docker compose config -q 失败" "检查 compose 语法与 .env 变量引用；不要把 docker compose config 输出外发。"
  fi
  pass "docker compose config -q 通过"

  # d. 宿主机网段冲突
  if command -v ip >/dev/null 2>&1; then
    if ip route 2>/dev/null | grep -Eq '(^|[[:space:]])172\.28\.'; then
      fail "宿主机存在 172.28.* 路由，与 vaultnet subnet 冲突" "同步修改 compose 的 vaultnet subnet 与 .env 的 FORWARDED_ALLOW_IPS，备份数据后重建网络。"
    fi
    pass "宿主机路由无 172.28.0.0/16 冲突"
  elif command -v powershell.exe >/dev/null 2>&1; then
    routes=$(powershell.exe -NoProfile -Command "Get-NetRoute -ErrorAction SilentlyContinue | Where-Object { \$_.DestinationPrefix -like '172.28.*' } | Select-Object -ExpandProperty DestinationPrefix" 2>/dev/null || true)
    if [ -n "$routes" ]; then
      fail "Windows 宿主机存在 172.28.* 路由，与 vaultnet subnet 冲突" "同步修改 compose 的 vaultnet subnet 与 .env 的 FORWARDED_ALLOW_IPS，备份数据后重建网络。"
    fi
    pass "Windows 宿主机路由无 172.28.0.0/16 冲突"
  else
    skip "宿主机 172.28.0.0/16 路由冲突检查" "未找到 ip / powershell.exe 命令；上线前请人工确认网段未占用"
  fi

  # e. Nginx 配置语法
  if ! docker compose exec -T nginx nginx -t; then
    fail "nginx -t 失败" "检查 nginx/vault.conf 语法与 certbot/conf/live/<DOMAIN> 证书挂载。"
  fi
  pass "nginx -t 通过"

  # f. 迁移状态与升级
  if ! docker compose exec -T app alembic current; then
    fail "alembic current 执行失败" "确认 app 容器健康、DB_URL 可达，并使用 docker compose exec -T app 进入。"
  fi
  if ! docker compose exec -T app alembic upgrade head; then
    fail "alembic upgrade head 执行失败" "先做 pg_dump 备份，再查看迁移日志定位 0001/0002 的失败语句。"
  fi
  pass "alembic current / upgrade head 通过"

  # g. PostgreSQL 表达式 GIN 索引
  gin_index=$(docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT indexdef FROM pg_indexes WHERE indexname='\''idx_entries_tags_hmac_gin'\'';"' 2>&1) || \
    fail "查询 GIN 索引失败" "确认 db 容器健康且 POSTGRES_USER / POSTGRES_DB 与 .env 一致。"
  if [ -z "$gin_index" ]; then
    fail "GIN 表达式索引 idx_entries_tags_hmac_gin 不存在" "执行 docker compose exec -T app alembic upgrade head；0002 迁移仅在 PostgreSQL 下创建该索引。"
  fi
  case "$gin_index" in
    *gin*|*GIN*) pass "GIN 表达式索引 idx_entries_tags_hmac_gin 存在" ;;
    *) fail "GIN 索引定义异常" "确认 0002_hardening.py 中的 CREATE INDEX ... USING gin (string_to_array(idx_tags, ','))。" ;;
  esac

  # h. certbot digest 核验（本地无 buildx 时脚本会 SKIP 并退出 0）
  sh "$ROOT_DIR/scripts/verify-certbot-digest.sh" || \
    fail "certbot digest 核验未通过" "按脚本提示以官方 Digest 为准更新 docker-compose.yml 与 README.md。"
  printf '[提醒] 若上面出现 SKIP，上线前必须人工完成 certbot 官方 digest 二次核验。\n'

  # i. HTTPS 健康检查
  health=$(curl -fsS "https://${DOMAIN}/api/health" 2>&1) || \
    fail "HTTPS /api/health 请求失败" "检查 DNS、证书与 Nginx 状态；用 curl -v 排查，确认 80/443 已放行。"
  case "$health" in
    *ok*|*OK*) pass "HTTPS /api/health 返回 ok" ;;
    *) fail "/api/health 响应不包含 ok" "查看 docker compose logs app nginx，确认数据库与 Redis 健康。" ;;
  esac

  # j. 413 网关实测（约 65MiB 请求）
  if ! command -v mktemp >/dev/null 2>&1 || ! command -v truncate >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    skip "413 网关实测" "目标机缺少 mktemp / truncate / curl；上线前必须手工验证 64MiB 上限"
  else
    tmp_file=$(mktemp)
    tmp_resp=$(mktemp)
    cleanup_tmp() {
      rm -f "$tmp_file" "$tmp_resp"
    }
    trap cleanup_tmp EXIT HUP INT TERM
    truncate -s 65M "$tmp_file"
    http_code=$(curl -s -o "$tmp_resp" -w '%{http_code}' \
      -X POST -H 'Content-Type: application/json' \
      --data-binary @"$tmp_file" "https://${DOMAIN}/api/import") || \
      fail "413 测试请求失败" "确认域名与 HTTPS 可达，Nginx 已监听 443。"
    if [ "$http_code" != '413' ]; then
      fail "65MiB 导入请求应返回 413，实际为 ${http_code}" "确认 Nginx 已部署并启用 client_max_body_size 64m；未部署网关前禁止上线。"
    fi
    if ! grep -Fq '备份文件超过 64MB 上限' "$tmp_resp"; then
      fail "413 响应缺少明确中文提示" "确认 nginx/vault.conf 的 @too_large 命名 location 生效并重载 Nginx。"
    fi
    pass "413 网关拦截与错误文案验证通过"
    trap - EXIT HUP INT TERM
    cleanup_tmp
  fi

  printf '[PASS] 目标机 preflight 全部检查通过。\n'
  exit 0
}

if [ "$MODE" = 'local' ]; then
  local_static_checks
else
  target_checks
fi
