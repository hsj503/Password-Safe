# 🔐 密码保险箱（Password Vault）

一款可公网访问的自托管密码管理 Web 应用。FastAPI + PostgreSQL + Redis + Nginx，Docker Compose 一键部署，所有敏感字段以 AES-256-GCM 加密入库。

> 版本：v1.1（Web 应用） · 对应 `Spec.md`

---

## 功能

- 账号注册 / 登录（bcrypt 哈希，失败计数统一在 Redis，5 次锁定 15 分钟，未知用户 dummy bcrypt 防枚举）
- 主密码二次解锁（PBKDF2-HMAC-SHA256 派生 AES-256 密钥，不落库）
- 密码条目 CRUD：标题、用户名、密码、网址、备注、标签（服务端 HMAC 盲索引 + 分页搜索）
- 可配置密码生成器（结果遮蔽展示，关闭弹窗 / 锁定时清空内存与 DOM）
- 密码显隐、一键复制、30 秒后自动清空剪贴板
- 加密 JSON 备份导出 / 导入（64MB 上限、offset/limit 分批、去重 / 覆盖 / 追加三模式幂等）
- 修改主密码：后台分批重加密（200 条/批）+ 进度轮询 + 其他设备会话失效
- 15 分钟无操作自动锁定；会话绝对上限（普通 12h / 记住我 168h）；敏感操作 5 分钟 step-up
- 审计日志同事务写入、管理员分页查询、180 天保留期自动清理
- Pico.css 本地静态资源，CSP `style-src 'self'`

## 技术栈

| 层级 | 选型 |
|------|------|
| 后端 | FastAPI + Uvicorn |
| 数据库 | PostgreSQL 16 + SQLAlchemy 2.0（async）+ Alembic |
| 缓存 / 会话 | Redis 7 |
| 加密 | `cryptography`：AES-256-GCM；PBKDF2-HMAC-SHA256（200,000 次） |
| 认证 | JWT（python-jose）+ bcrypt，HttpOnly Cookie |
| 前端 | 原生 HTML/CSS/JS + 本地 Pico.css（`frontend/static/vendor/`） |
| 网关 | Nginx（HTTPS 终止、限流、反向代理） |
| 部署 | Docker Compose + Let's Encrypt / Certbot |

## 项目结构

```
password_vault/
├── docker-compose.yml        # app + postgres + redis + nginx（certbot 为 tools profile）
├── Dockerfile
├── requirements.txt
├── alembic.ini
├── .env.example
├── alembic/
│   ├── env.py
│   ├── script.py.mako
│   ├── versions/0001_initial.py
│   └── versions/0002_hardening.py
├── app/
│   ├── main.py               # FastAPI 入口、安全响应头、审计清理、页面路由
│   ├── config.py             # pydantic-settings 读取 .env
│   ├── database.py           # engine / session 工厂（去 monkey patch）
│   ├── redis_client.py       # Redis / fakeredis 工厂
│   ├── models.py             # users / entries / sessions / audit_logs
│   ├── schemas.py            # Pydantic 请求 / 响应模型
│   ├── crypto.py             # PBKDF2 + AES-GCM + 指纹 + 盲索引
│   ├── auth.py               # JWT、bcrypt、Cookie、绝对上限
│   ├── deps.py               # client_ip / get_auth / get_key / step-up / 审计
│   ├── ratelimit.py          # Redis 单一失败计数
│   └── routers/
│       ├── auth.py
│       ├── entries.py
│       ├── tools.py
│       └── admin.py
├── frontend/
│   ├── login.html            # / 与 /register
│   ├── unlock.html           # /unlock
│   ├── index.html            # /vault
│   └── static/
│       ├── style.css
│       ├── app.js
│       └── vendor/pico.min.css
├── nginx/vault.conf          # Nginx 模板（${DOMAIN} 由容器 envsubst 替换）
├── scripts/
│   ├── entrypoint.sh         # 迁移 + 启动 Uvicorn（可信代理网段）
│   ├── dev_server.py         # SQLite + fakeredis 本地体验
│   └── init-letsencrypt.sh   # 首次签发证书
├── tests/conftest.py         # pytest 夹具
├── .github/workflows/ci.yml  # GitHub Actions
└── README.md
```

---

## 快速开始（Docker，推荐）

### 1. 准备服务器

- 一台可公网访问的 Linux 服务器（1C1G 起步）
- 域名 A/AAAA 记录指向服务器
- 防火墙放行 **80 / 443**（不要放行 5432 / 6379）
- 安装 Docker Engine 与 Docker Compose Plugin
- 主机安装 `openssl`（首次证书脚本需要）

### 2. 配置环境变量

```bash
cp .env.example .env
chmod 600 .env

# 生成 JWT 签名密钥
openssl rand -hex 32
```

编辑 `.env`，至少修改：

```ini
SECRET_KEY=<上一步生成的 64 位 hex>
DOMAIN=vault.yourdomain.com
CERTBOT_EMAIL=you@example.com
POSTGRES_PASSWORD=<强密码>
DB_URL=postgresql+asyncpg://vault:<同一个强密码>@db:5432/vault
REDIS_PASSWORD=<另一个强密码>
REDIS_URL=redis://:<同一个 Redis 密码>@redis:6379/0
COOKIE_SECURE=true
ALLOW_REGISTRATION=false
```

> `DB_URL` 中的密码必须与 `POSTGRES_PASSWORD` 一致；`REDIS_URL` 同理。
>
> 如果数据库 / Redis 密码包含 `@`、`:`、`/`、`#`、`%` 等字符，必须在 URL 中进行百分号编码；最省事的做法是使用仅含字母和数字的强密码。

### 3. 首次签发 HTTPS 证书

```bash
sh scripts/init-letsencrypt.sh
```

脚本会：生成一天期占位自签证书 → 启动 Nginx → 用 Certbot webroot 申请正式证书 → 重载 Nginx。

调试时可先 `STAGING=1 sh scripts/init-letsencrypt.sh` 使用 Let's Encrypt 测试环境，避免触发速率限制。

### 4. 启动全部服务

```bash
docker compose up -d
docker compose ps
```

首次启动时 `app` 容器会自动执行 `alembic upgrade head` 建表。

### 5. 创建管理员

访问 `https://vault.yourdomain.com`。

- 用户表为空时，即使 `ALLOW_REGISTRATION=false` 也允许创建**首个**账号（该账号即管理员）。
- 注册成功后直接进入保险箱；之后公开注册关闭。
- 如需再开注册：临时把 `ALLOW_REGISTRATION=true` 并 `docker compose up -d app`。

### 6. 证书自动续期

```bash
crontab -e
```

加入（路径按实际修改）：

```cron
0 3 * * * cd /opt/password_vault && docker compose --profile tools run --rm certbot renew --webroot -w /var/www/certbot --quiet && docker compose exec nginx nginx -s reload
```

---

## 本地开发

方式一：直接用 Docker 跑后端（推荐，环境一致）：

```bash
docker compose up -d db redis
docker compose run --rm -p 8000:8000 \
  -e COOKIE_SECURE=false \
  -e ENVIRONMENT=development \
  app
```

访问 `http://localhost:8000`（HTTP 下必须关闭 Secure Cookie）。

方式二：本机 Python + 本地 PostgreSQL/Redis：

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# .env 中把主机名改为 localhost，并设置：
#   DB_URL=postgresql+asyncpg://vault:pass@localhost:5432/vault
#   REDIS_URL=redis://localhost:6379/0
#   COOKIE_SECURE=false
#   ENVIRONMENT=development

alembic upgrade head
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

方式三：没有 Docker / PostgreSQL / Redis，只想快速体验：

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
python scripts/dev_server.py
```

访问 `http://127.0.0.1:8000`。该模式使用 **SQLite + fakeredis**，条目保存在项目根目录的 `local-dev.db`，仅用于本地体验，不要用于生产。

```bash
# 清空本地体验数据后重启
python scripts/dev_server.py --reset
```

开发模式下 `/docs` 可用（生产默认关闭）。

### 运行测试

```bash
pip install -r requirements-dev.txt
pytest
# CI 等价命令：pytest --cov=app --cov-fail-under=75
```

测试使用内存 SQLite + fakeredis，不会连接生产数据库 / Redis。

---

## API 一览

所有接口返回 JSON；认证使用 HttpOnly Cookie 中的 JWT。

### 认证

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET`  | `/api/auth/config` | 注册开关、是否首个用户 |
| `POST` | `/api/auth/register` | `{username, password, master_password}` |
| `POST` | `/api/auth/login` | `{username, password, remember}` |
| `POST` | `/api/auth/logout` | 退出并清除服务端密钥 |
| `POST` | `/api/auth/unlock` | `{master_password}`，派生密钥存入 Redis |
| `POST` | `/api/auth/lock` | 锁定，保留登录态并清除 step-up |
| `GET`  | `/api/auth/me` | `{username, unlocked, remember, session_expires_at, absolute_expires_at, step_up_until, max_import_bytes, import_modes, …}`；`locked_until` 恒为 null |
| `POST` | `/api/auth/verify-stepup` | `{master_password}` → `{step_up_until}`（5 分钟窗口） |

### 条目

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET`    | `/api/entries?q=&tag=&limit=10000&offset=0` | HMAC 盲索引过滤 + 分页，响应仍为 list（不含密码） |
| `POST`   | `/api/entries` | 新增 |
| `GET`    | `/api/entries/{id}` | 详情（不含密码） |
| `GET`    | `/api/entries/{id}/password` | 获取单条密码（写审计日志） |
| `PUT`    | `/api/entries/{id}` | 更新（字段可选） |
| `DELETE` | `/api/entries/{id}` | 删除 |

### 工具

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET`  | `/api/generate?length=16&upper=1&lower=1&digit=1&symbol=1` | 生成密码 |
| `POST` | `/api/export` | 导出加密 JSON 备份（需 step-up，条目含 `id`/`fingerprint`） |
| `POST` | `/api/import` | 导入备份：`{…, offset, limit≤5000, mode=dedupe/overwrite/append}` → `{imported, skipped, updated, next_offset}` |
| `POST` | `/api/change-master-password` | 异步重加密，立即返回 `{job_id}`（需 step-up） |
| `GET`  | `/api/change-master-password/progress?job_id=` | `{status, done, total, message}`（前端每 1s 轮询） |
| `GET`  | `/api/admin/audit-logs?from=&to=&user_id=&action=&ip=&limit=&offset=` | 管理员审计查询，`limit≤200`，非管理员 403 |
| `GET`  | `/api/health` | 健康检查（DB + Redis） |

---

## 安全设计

### 双层密码

1. **登录密码**：bcrypt（cost 12）哈希存库，仅用于账号认证。
2. **主密码**：PBKDF2-HMAC-SHA256（200,000 次迭代 + 每用户 16 字节 salt）派生 32 字节 AES 密钥；数据库只存「用该密钥加密的固定验证串」`master_verify`，不存主密码本身。

登录密码泄露仍无法解密数据；主密码不用于登录，减少暴露面。

### 字段加密

- 每条记录的 `title / username / password / url / notes / tags` 独立加密。
- 格式：`[12B nonce] + [ciphertext] + [16B GCM tag]`。
- 密文只在服务端解锁后的内存中解密，响应中默认不返回密码。

### 会话与密钥

- JWT 存于 `HttpOnly + Secure + SameSite=Strict` Cookie。
- 派生密钥只存 Redis：`vault:key:<session>`，普通会话 TTL 15 分钟；滑动续期不得超过绝对上限（普通 12h / 记住我 168h），`/me` 心跳同样封顶。
- 导出与修改主密码需 5 分钟内 step-up 重新验证主密码；未验证返回 428。
- 锁定 / 退出 / 会话过期即删除 Redis 密钥；改主密码成功后删除其他 Session 行及对应 Redis key，旧 JWT 失效。
- 登录失败与解锁失败统一按 Redis 计数（按 `IP+用户名` / `用户`），超过 5 次锁定 15 分钟且 429 统一带 `Retry-After`；未知用户执行 dummy bcrypt 防用户名枚举。
- 客户端 IP 只从 `deps.client_ip()` 取值：Nginx 覆盖 `X-Real-IP` / `XFF`，Uvicorn 仅信任 `172.28.0.0/16`。

### 传输与部署

- Nginx 强制 HTTP → HTTPS 301，启用 HSTS、TLS 1.2/1.3。
- 应用返回 CSP、`X-Frame-Options: DENY`、`nosniff` 等安全头。
- 数据库与 Redis 只在 Docker 内网，不映射公网端口。
- 容器以非 root 用户 `vault` 运行。

### 审计与数据可靠性

- 审计与业务同事务提交，管理员可通过 `GET /api/admin/audit-logs` 按时间 / 用户 / 事件 / IP 分页查询；`created_at` 与 `(created_at, action)` 有索引。
- 审计保留期 `AUDIT_RETENTION_DAYS=180`，应用启动后每 24h 清理过期记录；归档沿用 `pg_dump` 冷备。
- 导出备份包含 `id` / `fingerprint`（不含时间戳）；导入默认 `dedupe`，也支持 `overwrite` / `append`，可按 `offset/limit` 分批。
- 列表使用盲索引 HMAC 过滤后只解密当前页；存量条目 `idx_*` 为 NULL 时回退解密扫描，写入 / 导入后自动回填。

### 已知边界（务必阅读）

- 主密码会通过 HTTPS 发送到服务器用于派生密钥，**不是浏览器端端到端加密**；服务器内存/Redis 在解锁期间持有密钥。WebCrypto 零知识为 v2 目标。
- 密钥包裹存储（KEK 包裹 Redis 密钥）技术可行但收益有限，本轮不实现，列为 v2 候选。
- 「记住我」会在 Redis 中保留派生密钥最长 7 天（绝对上限 168h），这是便利性与安全性的取舍；高安全场景请勿勾选。
- 单次上传上限 64MB；超过 64MB 的备份需未来引入分块加密备份格式或对象存储直传。
- 导出的备份使用**当前主密码派生密钥**加密。修改主密码后，旧备份将无法导入，请重新导出。
- 没有主密码找回机制。丢失主密码 = 数据不可恢复。
- 审计日志记录操作类型、用户与 IP，不记录密码或主密码。
- `vaultnet` 固定 `172.28.0.0/16`；若宿主机已有同网段冲突，需同时修改 compose 的 subnet 与 `FORWARDED_ALLOW_IPS` 并重建网络。
- certbot 镜像已固定为 `certbot/certbot:v2.11.0@sha256:ddf9e5d226a56e886986838fa0ebedc0237511c78664352e8d0f4346ee022cd8`（`docker-compose.yml` 的 `tools` profile）。该 digest 对应多架构 manifest list（amd64 / arm64 / arm-v6），由本机通过两个独立 Registry v2 镜像站（`docker.m.daocloud.io`、`docker.1panel.live`）交叉验证，且响应体 `sha256` 与响应头 `Docker-Content-Digest` 自洽；因本机代理封锁，未能直连 Docker Hub 官方 API（`auth.docker.io` / `registry-1.docker.io`）复核。**上线前仍须由运维在可访问 Docker Hub 的主机执行 `docker buildx imagetools inspect certbot/certbot:v2.11.0` 二次核验**摘要与架构列表后再部署；若官方摘要不一致，以官方为准更新本行与 compose 中的 `@sha256` 值。

---

## 运维

### 部署前准备脚本

上线前按以下顺序使用三个脚本（均不需要交互式输入，也不会打印任何密钥/密码）：

| 脚本 / 文档 | 用途 | 示例命令 |
|------|------|----------|
| `scripts/create-env.sh` | 基于 `.env.example` 一次性生成完整 `.env`：随机 `SECRET_KEY` / `POSTGRES_PASSWORD` / `REDIS_PASSWORD`，并自动写入同值 `DB_URL` / `REDIS_URL`、域名与邮箱；文件权限 600，已存在则拒绝覆盖 | `sh scripts/create-env.sh vault.example.com ops@example.com .env` |
| `scripts/verify-certbot-digest.sh` | 校验 compose 中 certbot 的 `@sha256` 格式；有 `docker buildx` 时与官方 manifest list Digest 比对，无则明确 SKIP（上线前仍须人工核验） | `sh scripts/verify-certbot-digest.sh` |
| `scripts/preflight-target.sh` | 部署前检查。`--local` 只做仓库静态检查（无 Docker / 不读 `.env` / 不联网）；默认模式在目标机依次检查 Docker、`.env`、`compose config -q`、网段、`nginx -t`、Alembic、GIN 索引、digest、健康检查和 413 网关 | `sh scripts/preflight-target.sh --local`；目标机：`sh scripts/preflight-target.sh` |
| `docs/deployment-checklist.md` | 有序上线清单：准备 `.env` → 证书 → 启动 → 迁移 → preflight → 人工全流程验收 → 备份与回滚，含责任角色、失败处理与硬门槛 | 打开文档逐项签核 |

> **硬门槛**：未部署并验证 Nginx 网关前不得上线。`/api/import` 服务端不强制请求体大小，64MiB 上限依赖 Nginx 的 `client_max_body_size 64m`。
> 生成 `.env` 后请立即离线加密备份；脚本与 preflight 都不会输出密钥内容。

### 查看日志

```bash
docker compose logs -f app
docker compose logs -f nginx
```

### 数据库备份

```bash
docker compose exec -T db pg_dump -U vault vault | gzip > "vault-db-$(date +%F).sql.gz"
```

同时离线加密保存 `.env`（含 `SECRET_KEY` 与数据库密码）。恢复：

```bash
gunzip -c vault-db-2026-11-20.sql.gz | docker compose exec -T db psql -U vault -d vault
```

### 升级

```bash
git pull                # 或替换代码
docker compose build app
docker compose up -d
```

`app` 启动时会自动执行 Alembic 迁移。

### 常用排查

| 现象 | 处理 |
|------|------|
| Nginx 启动失败，提示证书不存在 | 先运行 `sh scripts/init-letsencrypt.sh` |
| app 启动报 `SECRET_KEY` / `COOKIE_SECURE` 配置错误 | 生产环境必须修改 `.env` 中的 `SECRET_KEY`，并保持 `COOKIE_SECURE=true` |
| 502 Bad Gateway | `docker compose ps` 看 app 是否健康；`docker compose logs app` |
| 登录后立刻跳回登录页 | 检查 `COOKIE_SECURE`：HTTP 调试必须为 `false` |
| 提示「保险箱已锁定」 | 正常安全行为，重新输入主密码 |
| 注册返回 403 | 已有用户且 `ALLOW_REGISTRATION=false` |
| 证书续期失败 | 确认 80 端口可达、`certbot/www` 挂载正确 |

---

## 环境变量

| 变量 | 默认 | 说明 |
|------|------|------|
| `SECRET_KEY` | — | JWT 签名密钥，必须随机且保密 |
| `DOMAIN` | — | 域名，用于 Nginx 与证书路径 |
| `CERTBOT_EMAIL` | — | Let's Encrypt 通知邮箱 |
| `DB_URL` | — | `postgresql+asyncpg://user:pass@db:5432/vault` |
| `REDIS_URL` | — | `redis://:pass@redis:6379/0` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | 30 | 普通登录会话时长 |
| `UNLOCK_TOKEN_EXPIRE_MINUTES` | 15 | 无操作自动锁定时间 |
| `REMEMBER_ME_DAYS` | 7 | 「记住我」有效期 |
| `COOKIE_SECURE` | true | 生产必须 true |
| `PBKDF2_ITERATIONS` | 200000 | 主密钥派生迭代次数（≥200,000） |
| `BCRYPT_ROUNDS` | 12 | 登录密码哈希 cost |
| `MAX_FAILED_LOGINS` | 5 | 失败锁定阈值 |
| `LOCKOUT_MINUTES` | 15 | 锁定时长 |
| `ALLOW_REGISTRATION` | false | 是否开放公开注册（首个用户始终可注册） |
| `ENVIRONMENT` | production | `development` 时开启 `/docs` |
| `UVICORN_WORKERS` | 1 | Uvicorn worker 数量（1C1G 建议保持 1） |
| `FORWARDED_ALLOW_IPS` | 172.28.0.0/16 | Uvicorn 信任的代理网段（必须与 vaultnet subnet 一致） |
| `ABSOLUTE_SESSION_HOURS` | 12 | 普通会话绝对上限 |
| `ABSOLUTE_REMEMBER_SESSION_HOURS` | 168 | 记住我会话绝对上限 |
| `STEPUP_WINDOW_MINUTES` | 5 | 敏感操作 step-up 有效窗口 |
| `AUDIT_RETENTION_DAYS` | 180 | 审计保留期（天） |
| `AUDIT_CLEANUP_INTERVAL_HOURS` | 24 | 审计清理周期（小时） |
| `MAX_IMPORT_BYTES` | 67108864 | 前端导入预检上限（64MiB） |
| `MAX_IMPORT_ENTRIES` | 5000 | 单请求 / 单批最大条目数 |
| `REENCRYPT_BATCH_SIZE` | 200 | 改主密码每批重加密条目数 |
| `MCP_JOB_TTL_SECONDS` | 3600 | 改主密码进度在 Redis 的保留时长 |

---

## 许可

个人自托管项目，按需使用与修改。
