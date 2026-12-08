#!/bin/sh
# 核验 docker-compose.yml 中 certbot 镜像 digest 与 Docker Hub 官方 manifest list 是否一致。
# 用法: sh scripts/verify-certbot-digest.sh
set -eu

IMAGE_REF='certbot/certbot:v2.11.0'
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
COMPOSE="$ROOT_DIR/docker-compose.yml"

fail() {
  printf '[FAIL] %s\n' "$1" >&2
  printf '[FIX] %s\n' "$2" >&2
  exit 1
}

if [ ! -f "$COMPOSE" ]; then
  fail "找不到 $COMPOSE" "请在仓库根目录运行本脚本，或确认 docker-compose.yml 存在。"
fi

image_line=$(grep -E '^[[:space:]]*image:[[:space:]]*certbot/certbot:' "$COMPOSE" | head -n 1 || true)
if [ -z "$image_line" ]; then
  fail "compose 中未找到 certbot 镜像声明" "确认 docker-compose.yml 的 tools profile 中存在 certbot/certbot:v2.11.0。"
fi

compose_digest=$(printf '%s\n' "$image_line" | sed -n 's/.*@sha256:\([0-9a-fA-F]\{64\}\).*/\1/p' | head -n 1)
if [ -z "$compose_digest" ]; then
  fail "certbot 镜像未按 @sha256:<64位十六进制> 固定 digest" "按 README 的官方 digest 更新 docker-compose.yml 中 certbot 的 image 行。"
fi
compose_digest=$(printf '%s' "$compose_digest" | tr 'A-Z' 'a-z')
printf '[OK] compose 中 certbot digest 格式正确: sha256:%s\n' "$compose_digest"

# 本地无 Docker/buildx：明确 SKIP，但提示上线前必须人工核验。
if ! command -v docker >/dev/null 2>&1 || ! docker buildx version >/dev/null 2>&1; then
  printf 'SKIP: docker buildx unavailable; manual verification required\n'
  printf '[提醒] 上线前必须在可访问 Docker Hub 的目标机执行: docker buildx imagetools inspect %s\n' "$IMAGE_REF"
  printf '[提醒] 将输出的 manifest list Digest 与上面的 compose digest 对比；若不一致，以官方为准更新 docker-compose.yml 与 README.md。\n'
  exit 0
fi

printf '[INFO] 正在查询官方 manifest list: %s\n' "$IMAGE_REF"
if ! inspect_output=$(docker buildx imagetools inspect "$IMAGE_REF" 2>&1); then
  printf '%s\n' "$inspect_output" >&2
  fail "docker buildx imagetools inspect 执行失败" "检查目标机网络 / Docker Hub 可达性（必要时配置代理）后重试。"
fi

# 优先取 manifest list / OCI index 块中的 Digest，退化为第一条 Digest。
list_digest_line=$(printf '%s\n' "$inspect_output" | awk '
  /[Mm]edia[Tt]ype:/ && (/manifest.list/ || /image.index/) { in_list = 1; next }
  in_list && /[Dd]igest:/ { print; exit }
')
if [ -z "$list_digest_line" ]; then
  list_digest_line=$(printf '%s\n' "$inspect_output" | grep -i -m 1 'Digest:' || true)
fi

official_digest=$(printf '%s\n' "$list_digest_line" | sed -n 's/.*[Dd]igest:[[:space:]]*sha256:\([0-9a-fA-F]\{64\}\).*/\1/p' | head -n 1)
if [ -z "$official_digest" ]; then
  fail "无法从 buildx inspect 输出解析 manifest list Digest" "人工执行 docker buildx imagetools inspect $IMAGE_REF 并核对 Digest 字段。"
fi
official_digest=$(printf '%s' "$official_digest" | tr 'A-Z' 'a-z')

if [ "$compose_digest" = "$official_digest" ]; then
  printf '[PASS] compose digest 与官方 manifest list Digest 一致: sha256:%s\n' "$compose_digest"
  exit 0
fi

fail "digest 不一致（compose=sha256:$compose_digest, official=sha256:$official_digest）" "以官方 Digest 为准更新 docker-compose.yml 中 certbot 的 @sha256 值，并同步 README.md 说明后重新运行本脚本。"
