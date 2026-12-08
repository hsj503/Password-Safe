# 上线清单（Deployment Checklist）

适用范围：`Password Vault` v1.1（Docker Compose + FastAPI + PostgreSQL 16 + Redis 7 + Nginx）。
按本文顺序执行，每一步都要留下证据（命令输出截图 / 日志片段 / 工单链接）。

> **硬门槛：未部署并验证 Nginx 网关前不得上线。**
> `/api/import` 服务端**未强制请求体大小**，`MAX_IMPORT_BYTES=67108864` 只是前端预检；
> 64MiB 上限实际依赖 Nginx 的 `client_max_body_size 64m` + `@too_large` 命名 location。
> 直接暴露 app 端口（8000）会让超大请求进入应用层，必须视为上线阻断项。

## 0. 角色与约定

| 角色 | 职责 |
|------|------|
| 运维 | 主机、Docker/Compose、`.env`、证书、Nginx、网关实测、回滚执行 |
| DBA | 迁移前后备份、`alembic` 状态、GIN 索引、数据一致性核验 |
| 开发 | 代码版本/CI 绿灯确认、端到端业务验收、失败项定位与修复 |
| 全员 | 敏感值只在目标机就地生成与离线保存；聊天/工单中禁止出现密码或密钥 |

统一在项目根目录执行：

```bash
cd /opt/password_vault

# 主证据：本次部署的提交 SHA、工作区状态与仓库来源
git rev-parse HEAD                             # 完整提交 SHA（版本基准）
git rev-parse --short HEAD                     # 短 SHA，便于工单引用
git status --short                             # 无输出即工作区干净
git remote -v                                  # 留证仓库来源
cat > deploy-version.txt <<EOF
commit:  $(git rev-parse HEAD)
short:   $(git rev-parse --short HEAD)
status:  $(git status --short)
remote:  $(git remote get-url origin)
EOF
cat deploy-version.txt

# 可选补充：关键文件哈希（目标机不保留 .git 时尤其有用）
sha256sum docker-compose.yml app/main.py alembic/versions/0002_hardening.py >> deploy-version.txt
```

> 版本证据以 `git rev-parse HEAD` 的提交 SHA 为准，并与 GitHub Actions 的目标 commit 对应。执行 `git status --short` 确认工作区干净（无输出即干净）；若有未提交改动，先查清差异再部署。仓库远端为 `https://github.com/hsj503/Password-Safe.git`（`git remote -v` 留证）。文件哈希命令仅为可选补充，不能替代提交 SHA。

---

## 1. 准备 `.env`（运维）

### 1.1 生成

```bash
sh scripts/create-env.sh vault.example.com ops@example.com .env
ls -l .env            # 权限应为 -rw-------（600）
```

- **预期证据**：脚本只输出文件路径与离线备份提醒，不输出任何值；`.env` 权限 600。
- **失败处理**：目标文件已存在时脚本拒绝覆盖 → 先离线备份旧文件，人工确认后移除再生成；`openssl` 缺失先安装。
- **责任角色**：运维。

### 1.2 本地静态检查（不读取 `.env`）

```bash
sh scripts/preflight-target.sh --local   # 只做仓库静态检查，明确 SKIP 真实 .env 核验
awk -F= '/^(SECRET_KEY|DOMAIN|DB_URL|REDIS_URL)=/ {print $1"="length($2)}' .env
grep -c '^' .env                        # 只数行数，不回显内容
```

- **预期证据**：本地静态检查全绿；`awk` 只输出键名和值长度，不回显任何值；`.env` 行数与 `.env.example` 相当。
- **真实 `.env` 核验**：必填项非空、占位符检测、长度与 `DB_URL` / `REDIS_URL` 内嵌同值密码的一致性，由默认目标机模式 `sh scripts/preflight-target.sh` 的 `.env` 检查步骤完成（只判断、不打印值），详见第 5 节；`--local` 模式不做此项。
- **失败处理**：按 `[FAIL]` / `[FIX]` 提示补齐；绝不把 `.env` 内容粘贴到工单。
- **责任角色**：运维。

### 1.3 离线备份

```bash
# 用密码管理器或加密U盘保存，保存后从临时目录清除副本
```

- **预期证据**：备份介质登记在案，恢复演练可读。
- **责任角色**：运维。

---

## 2. 证书（运维）

### 2.1 certbot 官方 digest 二次核验（上线前必须）

```bash
sh scripts/verify-certbot-digest.sh
# 在可访问 Docker Hub 的目标机手工复核：
docker buildx imagetools inspect certbot/certbot:v2.11.0
```

- **预期证据**：输出 `[PASS] compose digest 与官方 manifest list Digest 一致`；或人工比对 `Digest:` 与 compose 中的 `@sha256:ddf9e5d226a56e886986838fa0ebedc0237511c78664352e8d0f4346ee022cd8` 一致，并确认 manifest list 含 amd64 / arm64 / arm-v6。
- **失败处理**：出现 `SKIP: docker buildx unavailable; manual verification required` 时，必须在目标机完成手工核验；Digest 不一致时**以官方为准**更新 `docker-compose.yml` 与 `README.md` 后再继续。
- **责任角色**：运维。

### 2.2 签发证书

```bash
STAGING=1 sh scripts/init-letsencrypt.sh   # 先测试环境，确认 80/443 可达
sh scripts/init-letsencrypt.sh             # 正式签发
ls -l certbot/conf/live/"$(grep '^DOMAIN=' .env | cut -d= -f2)"/fullchain.pem
```

- **预期证据**：Let's Encrypt 返回成功，`certbot/conf/live/<DOMAIN>/fullchain.pem` 与 `privkey.pem` 存在且非占位自签证书。
- **失败处理**：确认域名 A/AAAA 已生效、80 端口未被占用、防火墙放行；测试环境通过后不要带着 `--staging` 参数签发正式证书。
- **责任角色**：运维。

---

## 3. 启动（运维）

### 3.1 Compose 配置校验

```bash
docker compose config -q
docker compose ps
```

- **预期证据**：`config -q` 无输出且退出码 0；`ps` 显示 app/db/redis/nginx 健康。`alembic upgrade head` 的自动执行发生在 app 启动阶段。
- **失败处理**：按语法错误修正 compose；**不要把 `docker compose config` 的完整输出外发**（包含已解析的密码）。
- **责任角色**：运维。

### 3.2 网段与启动

```bash
ip route | grep '172\.28\.' || echo 'vaultnet 网段未被占用'
docker compose up -d
docker compose exec -T nginx nginx -t
```

- **预期证据**：网段无冲突；`nginx -t` 输出 `syntax is ok` / `test is successful`。
- **失败处理**：若宿主机已占用 `172.28.0.0/16`，同步修改 `docker-compose.yml` 的 `vaultnet.subnet` 与 `.env` 的 `FORWARDED_ALLOW_IPS`，备份数据后 `docker compose down && docker compose up -d` 重建网络；Windows 用 `powershell.exe -NoProfile -Command "Get-NetRoute | Where-Object DestinationPrefix -like '172.28.*'"` 检查。
- **责任角色**：运维。

---

## 4. 真实 PostgreSQL 迁移与 GIN 索引（DBA）

> 本地已完成 SQLite 全量迁移回环（101/101 测试通过、覆盖率 77%），但那不代表真实 PG 已验证，本节必须在目标机完成。

### 4.1 迁移前备份

```bash
docker compose exec -T db pg_dump -U vault vault | gzip > "vault-db-before-$(date +%F-%H%M).sql.gz"
```

- **预期证据**：备份文件非空、可 `gunzip -t` 通过。
- **责任角色**：DBA。

### 4.2 迁移与索引核验

```bash
docker compose exec -T app alembic current
docker compose exec -T app alembic upgrade head
docker compose exec -T app alembic current
docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tAc "SELECT indexdef FROM pg_indexes WHERE indexname='\''idx_entries_tags_hmac_gin'\'';"'
```

- **预期证据**：最终 revision 为 `0002_hardening`；最后一条命令输出非空且含 `USING gin (string_to_array(idx_tags, ','))`。
- **失败处理**：失败即停止上线，保留备份，开发定位具体迁移语句；**不要手工删表或改列绕过迁移**。注意 0002 中的 GIN 表达式索引只在 PostgreSQL 方言下创建，SQLite 回环不覆盖它。
- **责任角色**：DBA（执行）+ 开发（排障）。

---

## 5. Preflight（运维 + DBA）

```bash
sh scripts/preflight-target.sh --local    # 仓库静态检查（本机即可）
sh scripts/preflight-target.sh            # 目标机完整检查
```

- **预期证据**：目标机模式依次通过 Docker/Compose、`.env` 必填项、`config -q`、网段、`nginx -t`、`alembic`、GIN 索引、certbot digest、`/api/health`、413 网关，最终输出 `[PASS] 目标机 preflight 全部检查通过`。
- **失败处理**：任何 `[FAIL]` 都是上线阻断项；`SKIP` 项必须人工补验并在工单记录原因和结果。
- **责任角色**：运维（a/b/c/e/h/i/j）+ DBA（f/g）。

---

## 6. 人工端到端验收（运维 + 开发）

### 6.1 业务主链路

```bash
# 浏览器完成：首个管理员注册（用户表为空时 ALLOW_REGISTRATION=false 仍允许）→ 登录 → 主密码解锁
# 然后：新增/编辑/删除条目、标签过滤、导出加密备份、重新导入（dedupe/overwrite/append）、改主密码后进度轮询
```

- **预期证据**：每条操作在 `GET /api/admin/audit-logs` 中有对应记录；导出备份可用当前主密码重新导入。
- **责任角色**：开发（验收）+ 运维（账号与网络）。

### 6.2 真实网关 30MB 放行与 413 拦截

```bash
DOMAIN=$(grep '^DOMAIN=' .env | cut -d= -f2)

# 30MiB：网关应放行（业务层可能返回 4xx，但绝不能是 413）
truncate -s 30M /tmp/import-30m.json
curl -s -o /tmp/resp-30m -w '30MB -> %{http_code}\n' -X POST \
  -H 'Content-Type: application/json' --data-binary @/tmp/import-30m.json \
  "https://${DOMAIN}/api/import"

# 65MiB：网关应返回 413 且带明确中文文案
truncate -s 65M /tmp/import-65m.json
curl -s -o /tmp/resp-65m -w '65MB -> %{http_code}\n' -X POST \
  -H 'Content-Type: application/json' --data-binary @/tmp/import-65m.json \
  "https://${DOMAIN}/api/import"
grep -F '备份文件超过 64MB 上限' /tmp/resp-65m
```

- **预期证据**：30MB 的状态码 ≠ 413；65MB 的状态码 = 413 且响应体含 `备份文件超过 64MB 上限，请分批导入`。
- **失败处理**：若 65MB 未被拦截，说明请求绕过 Nginx 直连 app 或 `client_max_body_size` 未生效 → **禁止上线**，先修正网关配置并 `docker compose exec nginx nginx -s reload`。
- **责任角色**：运维（网关）+ 开发（业务响应确认）。

### 6.3 伪造 X-Forwarded-For 端到端

```bash
curl -s -X POST -H 'X-Forwarded-For: 203.0.113.9' -H 'X-Real-IP: 203.0.113.9' \
  -H 'Content-Type: application/json' \
  -d '{"username":"probe","password":"wrong-password"}' \
  "https://${DOMAIN}/api/auth/login"
# 管理员查询审计日志，确认记录 IP 是真实客户端 IP，而不是 203.0.113.9
curl -fsS --cookie 'vault_token=<管理员Cookie>' \
  "https://${DOMAIN}/api/admin/audit-logs?action=login_failed&limit=5"
```

- **预期证据**：Nginx 覆盖而非追加代理头（`proxy_set_header X-Real-IP $remote_addr;` / `X-Forwarded-For $remote_addr;`），Uvicorn 只信任 `172.28.0.0/16`，审计 IP 非伪造值。
- **失败处理**：若审计出现伪造 IP，检查 `FORWARDED_ALLOW_IPS` 是否与 `vaultnet` 子网一致、是否存在绕过 Nginx 的直连端口。
- **责任角色**：运维 + 开发。

### 6.4 传输安全与其他

- `curl -I https://$DOMAIN/` 应返回 HSTS、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`。
- HTTP 访问应 301 跳转到 HTTPS；TLS 仅 1.2/1.3。
- 5432 / 6379 不得对公网开放：`docker compose ps` 只映射 80/443。
- **GitHub Actions CI**：目标 commit 的 `ci.yml` 必须为绿色（`pytest --cov=app --cov-fail-under=75`）；`gh run list --workflow ci.yml` 或 Actions 页面留证。红色 CI 禁止放行。
- **责任角色**：开发（CI）+ 运维（网络与响应头）。

---

## 7. 备份与回滚（DBA + 运维）

### 7.1 上线后备份

```bash
docker compose exec -T db pg_dump -U vault vault | gzip > "vault-db-$(date +%F-%H%M).sql.gz"
gunzip -t "vault-db-$(date +%F-%H%M).sql.gz"
```

### 7.2 回滚步骤（按顺序执行）

```bash
# 1) 停止服务（保留数据卷，不执行 docker compose down -v）
docker compose down

# 2) 恢复数据库：先起 db，再灌入备份
docker compose up -d db
gunzip -c vault-db-<备份时间>.sql.gz | docker compose exec -T db psql -U vault -d vault

# 3) 恢复 .env 与 certbot 目录（从离线加密备份解包到项目根目录）
#    恢复后确认 .env 权限仍为 600
chmod 600 .env

# 4) 重建网络（若回滚原因是网段冲突）
#    同步修正 compose 的 vaultnet.subnet 与 .env 的 FORWARDED_ALLOW_IPS
docker compose up -d

# 5) 回滚验证
docker compose config -q
docker compose exec -T nginx nginx -t
docker compose exec -T app alembic current
sh scripts/preflight-target.sh
```

- **预期证据**：`/api/health` 返回 ok、业务抽验可登录、审计 IP 正确、413 仍生效。
- **失败处理**：若用 `alembic downgrade` 回滚结构，必须在备份副本上先演练；生产优先使用 `pg_dump` 整库恢复，避免 0002 的列删除造成不可逆数据丢失。
- **责任角色**：DBA（数据）+ 运维（服务与网络）+ 开发（验证）。

---

## 8. 放行签核表

| # | 项目 | 证据链接 | 结论（PASS/FAIL/SKIP+说明） | 责任人 |
|---|------|----------|------------------------------|--------|
| 1 | `.env` 生成、600 权限、离线备份 | | | 运维 |
| 2 | certbot 官方 digest 二次核验 | | | 运维 |
| 3 | 正式证书签发并 Nginx 加载 | | | 运维 |
| 4 | `docker compose config -q` / `nginx -t` | | | 运维 |
| 5 | `vaultnet` 网段无冲突、伪造 XFF 端到端 | | | 运维/开发 |
| 6 | 真实 PG `alembic upgrade head` 与 GIN 索引 | | | DBA |
| 7 | `preflight-target.sh` 全绿 | | | 运维/DBA |
| 8 | 30MB 放行 / 65MB→413（网关硬门槛） | | | 运维/开发 |
| 9 | GitHub Actions CI 绿灯 | | | 开发 |
| 10 | 备份可恢复、回滚步骤已演练 | | | DBA/运维 |

**全部为 PASS 方可上线；任何 FAIL 或未经人工补验的 SKIP 均视为阻断。**
