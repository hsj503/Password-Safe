# 🔐 密码保险箱 — Web 应用技术选型 Spec

> **版本**: v1.1（从"本地工具"升级为"公网 Web 应用"）
> **日期**: 2026-11-20
> **目标**: 一款可通过浏览器访问的密码管理 Web 应用，支持多设备登录、数据云端存储与服务端派生密钥加密保护（非端到端；零知识架构列为 v2 目标）。

---

## 一、产品定位

| 维度 | 说明 |
|------|------|
| **形态** | Web 应用（浏览器访问，PC / 手机 / 平板通用） |
| **部署** | 一台云服务器 + 域名 + HTTPS |
| **用户** | 单用户 / 小团队（可选多用户） |
| **核心卖点** | 自己掌控服务器、数据加密存储、随处可访问 |

### 与 v1.0 的关键差异

| 维度 | v1.0 本地工具 | v1.1 Web 应用 |
|------|--------------|---------------|
| 访问方式 | 仅 `127.0.0.1` | 公网域名 + HTTPS |
| 数据存储 | 本机 SQLite 文件 | 服务器 SQLite / PostgreSQL |
| 会话管理 | Flask session（内存） | 服务端 session + Redis（可选）+ 记住登录 |
| 传输安全 | 不涉及 | **强制 HTTPS**，HSTS |
| 认证 | 主密码解锁 | 账号密码登录 + 主密码二次解锁 |
| 部署 | `python app.py` | Docker + Nginx + HTTPS |
| 抗暴力破解 | 无 | 登录限流 + 失败锁定 + 验证码（可选） |

---

## 二、功能需求（MVP）

### 2.1 账号与认证

- [ ] **用户注册**（首次部署后创建管理员账号，可关闭公开注册）
- [ ] **用户登录**：账号 + 密码
- [ ] **主密码解锁**：登录后需再输入主密码解密数据（双层保护）
- [ ] **记住我**：可选 7 天内免主密码（用 JWT 存于 HttpOnly Cookie）
- [ ] **退出登录 / 立即锁定**

### 2.2 密码条目管理

- [ ] **CRUD**：新增 / 查看 / 编辑 / 删除
- [ ] **字段**：标题、用户名、密码、网址、备注、标签、创建/更新时间
- [ ] **密码生成器**：长度、大小写、数字、符号可配置
- [ ] **搜索**：按标题/用户名/网址即时搜索
- [ ] **标签筛选**
- [ ] **密码显隐 / 一键复制**（复制后 N 秒自动清空剪贴板）

### 2.3 安全增强

- [ ] **登录限流**：同一 IP 失败 N 次锁定 X 分钟
- [ ] **会话超时**：无操作 15 分钟自动锁定
- [ ] **修改主密码**：重加密所有条目
- [ ] **HTTPS 强制**：HTTP 请求 301 跳转到 HTTPS

### 2.4 数据管理

- [ ] **导出**：加密 JSON 备份（可离线保存）
- [ ] **导入**：从备份恢复
- [ ] **审计日志**（可选）：记录登录、查看、修改等关键操作

---

## 三、技术选型

### 3.1 总体架构

```
                    ┌──────────────┐
                    │   浏览器      │
                    │ (PC / 手机)   │
                    └──────┬───────┘
                           │ HTTPS
                    ┌──────▼───────┐
                    │    Nginx     │  反向代理 + HTTPS 终止 + 限流
                    └──────┬───────┘
                           │
                    ┌──────▼───────┐
                    │  FastAPI     │  应用服务（Docker 容器）
                    │  + Uvicorn   │
                    └──────┬───────┘
                           │
              ┌────────────┼────────────┐
              │            │            │
       ┌──────▼─────┐ ┌───▼────┐ ┌────▼─────┐
       │ PostgreSQL │ │ Redis  │ │ 加密模块  │
       │ (主数据)    │ │(会话)  │ │cryptography│
       └────────────┘ └────────┘ └──────────┘
```

### 3.2 技术栈决策表

| 层级 | 选型 | 理由 |
|------|------|------|
| **后端框架** | **FastAPI** | 异步高性能、自动生成 OpenAPI 文档、Pydantic 校验，比 Flask 更适合正经 Web 应用 |
| **ASGI 服务器** | **Uvicorn** | FastAPI 官方推荐，生产可配多 worker |
| **数据库** | **PostgreSQL 16** | 公网部署、可能多设备并发，比 SQLite 稳；JSONB 字段方便扩展 |
| **ORM** | **SQLAlchemy 2.0 + Alembic** | 业界标准，类型安全，迁移可管理 |
| **缓存 / 会话** | **Redis 7** | 存会话、登录失败计数、限流令牌桶 |
| **认证** | **JWT (python-jose) + bcrypt/argon2** | 无状态认证，HttpOnly Cookie 防 XSS |
| **加密** | **cryptography (AES-256-GCM + PBKDF2-HMAC-SHA256)** | 同 v1.0，工业标准 |
| **前端** | **原生 HTML/CSS/JS**（可后续升级 Vue/React） | MVP 阶段保持简单，避免 Node 工具链 |
| **CSS** | **Pico.css**（极简语义化）或 Tailwind CDN | 深色主题开箱即用 |
| **Web 服务器** | **Nginx** | 反向代理、HTTPS、静态资源、限流 |
| **容器化** | **Docker Compose** | 一键启动 app + db + redis |
| **HTTPS** | **Let's Encrypt + Certbot** | 免费证书，自动续期 |

### 3.3 为什么不选

| 方案 | 不选原因 |
|------|----------|
| Flask | 同步阻塞，异步支持弱，正经 Web 应用首选 FastAPI |
| SQLite | 公网多设备并发写有锁问题，且不易做备份恢复 |
| Node.js/Next.js 全栈 | 引入 Node 工具链，个人项目维护成本翻倍 |
| 第三方云服务（Supabase 等） | 违背"自己掌控数据"的核心卖点 |
| 前端加密（WebCrypto 全端到端） | MVP 阶段复杂度过高，可 v2 再考虑 |

---

## 四、加密方案（升级版）

### 4.1 双层密码体系

```
┌─────────────────┐
│  登录密码         │  ← 用于账号认证，bcrypt 哈希存库
└─────────────────┘
         +
┌─────────────────┐
│  主密码           │  ← 经 HTTPS 上传，由服务端 PBKDF2 派生密钥；不落库、不写日志
└─────────────────┘
         │
         ▼ PBKDF2-HMAC-SHA256 (200,000 次迭代) + per-user salt
┌─────────────────┐
│  AES-256 主密钥   │  ← 仅存于服务器内存 / Redis(短期TTL)，不写日志
└─────────────────┘
         │
         ▼
   加密每条记录的 title/user/pass/url/notes
```

**为什么分两层**：登录密码被盗也拿不到数据（还需主密码）；主密码不用于登录，减少暴露面。

### 4.2 数据库表结构（PostgreSQL）

```sql
-- 用户表
CREATE TABLE users (
    id              SERIAL PRIMARY KEY,
    username        VARCHAR(64) UNIQUE NOT NULL,
    password_hash   VARCHAR(255) NOT NULL,       -- bcrypt
    master_verify   BYTEA NOT NULL,               -- 主密码验证串（加密的固定明文）
    master_salt     BYTEA NOT NULL,               -- 每用户独立 salt
    created_at      TIMESTAMPTZ DEFAULT now(),
    failed_logins   INT DEFAULT 0,
    locked_until    TIMESTAMPTZ
);

-- 密码条目表
CREATE TABLE entries (
    id          BIGSERIAL PRIMARY KEY,
    user_id     INT REFERENCES users(id) ON DELETE CASCADE,
    title_enc   BYTEA NOT NULL,
    user_enc    BYTEA,
    pass_enc    BYTEA NOT NULL,
    url_enc     BYTEA,
    notes_enc   BYTEA,
    tag_enc     BYTEA,
    created_at  TIMESTAMPTZ DEFAULT now(),
    updated_at  TIMESTAMPTZ DEFAULT now()
);

-- 会话表（若不用 Redis，可用数据库存）
CREATE TABLE sessions (
    token       VARCHAR(255) PRIMARY KEY,
    user_id     INT REFERENCES users(id),
    key_wrap    BYTEA,                            -- 主密钥用临时密钥包裹存储（可选）
    expires_at  TIMESTAMPTZ
);

-- 审计日志（可选）
CREATE TABLE audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    user_id     INT REFERENCES users(id),
    action      VARCHAR(32),
    ip          INET,
    created_at  TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX idx_entries_user ON entries(user_id);
```

### 4.3 加密字段格式

```
[12 bytes nonce] + [ciphertext] + [16 bytes GCM auth tag]
```

### 4.4 v1.1 实际加密模型与 v2 目标

- **当前模型（v1.1）**：主密码通过 HTTPS 发送到服务端，服务端用 PBKDF2-HMAC-SHA256（200,000 次 + 每用户 salt）派生 AES-256 密钥，解锁期间密钥只存 Redis（HttpOnly Cookie 中的 JWT 关联会话）。因此**不是端到端 / 零知识加密**，服务端在解锁期可见明文。
- **密钥包裹结论（P1-2）**：可用 `SECRET_KEY` 派生 KEK 包裹会话密钥，但服务端仍需 KEK，收益仅为「Redis dump 不含明文密钥」，安全提升有限；本轮不实现，列为 v2 候选。
- **v2 目标**：浏览器端 WebCrypto 零知识架构——主密码不出浏览器、服务端只存密文与盲索引；需同步改造导入导出与恢复流程。
- **盲索引**：标题 / 用户名 / 网址主机 / 标签经 HKDF(HMAC) 派生键计算 HMAC，仅用于服务端搜索；不含密码与备注，存量 NULL 行惰性回填。

---

## 五、API 设计（REST）

> 所有接口返回 JSON。认证用 HttpOnly Cookie 携带 JWT。

### 5.1 认证

| 方法 | 路径 | 说明 |
|------|------|------|
| `POST` | `/api/auth/register` | 注册 `{username, password, master_password}` |
| `POST` | `/api/auth/login` | 登录 `{username, password}` → Set-Cookie JWT |
| `POST` | `/api/auth/logout` | 退出 |
| `POST` | `/api/auth/unlock` | 解锁主密码 `{master_password}` → 服务端派生密钥存入会话 |
| `POST` | `/api/auth/lock` | 锁定（保留登录态，清除密钥与 step-up 窗口） |
| `GET`  | `/api/auth/me` | 当前用户状态 `{username, unlocked, session_expires_at, absolute_expires_at, step_up_until, max_import_bytes, import_modes, …}`；`locked_until` 保留字段但恒为 null |
| `POST` | `/api/auth/verify-stepup` | `{master_password}` → `{step_up_until}`（5 分钟窗口） |

### 5.2 条目

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET`    | `/api/entries?q=&tag=&limit=10000&offset=0` | 盲索引过滤 + 分页列表（解密后，不含密码字段；响应仍为 list） |
| `POST`   | `/api/entries` | 新增 |
| `GET`    | `/api/entries/{id}` | 详情（不含密码） |
| `GET`    | `/api/entries/{id}/password` | 获取单条密码（触发审计日志） |
| `PUT`    | `/api/entries/{id}` | 更新 |
| `DELETE` | `/api/entries/{id}` | 删除 |

### 5.3 工具

| 方法 | 路径 | 说明 |
|------|------|------|
| `GET` | `/api/generate?length=16&upper=1&lower=1&digit=1&symbol=1` | 生成密码 |
| `POST` | `/api/export` | 导出加密备份（需 step-up） |
| `POST` | `/api/import` | 导入备份（`offset/limit/mode`，三模式幂等） |
| `POST` | `/api/change-master-password` | 异步重加密，立即返回 `{job_id}`（需 step-up） |
| `GET`  | `/api/change-master-password/progress?job_id=` | `{status, done, total, message}` |
| `GET`  | `/api/admin/audit-logs` | 管理员审计查询（仅管理员） |

---

## 六、前端页面规划

```
/                 → 登录页（未登录）
/register         → 注册页（首次）
/unlock           → 主密码解锁页（已登录未解锁）
/vault            → 主界面（已解锁）
```

### 主界面布局

```
┌────────────────────────────────────┐
│ 🔐 Password Vault      [锁定][退出] │
├────────────────────────────────────┤
│ [🔍 搜索...]        [+ 新增] [生成] │
├────────────────────────────────────┤
│ ┌────────────────────────────────┐ │
│ │ GitHub        👤 user  📋 🔑  │ │
│ │ github.com                     │ │
│ │ #dev  #work                    │ │
│ └────────────────────────────────┘ │
│ ┌────────────────────────────────┐ │
│ │ 阿里云         👤 admin  📋 🔑 │ │
│ └────────────────────────────────┘ │
└────────────────────────────────────┘
```

### UI 要求

- 深色主题为主，支持跟随系统
- 移动端优先，断点 768px
- 卡片式布局，圆角 + 微阴影
- 密码字段默认掩码，点击眼睛图标显示
- 复制成功 toast 提示，N 秒后清空剪贴板

---

## 七、项目结构

```
password_vault/
├── docker-compose.yml       # 一键启动 app + postgres + redis
├── Dockerfile               # FastAPI 应用镜像
├── nginx/
│   └── vault.conf           # Nginx 反向代理 + HTTPS 配置
├── requirements.txt
├── .env.example             # 环境变量模板
├── alembic/                 # 数据库迁移
│   └── versions/
├── app/
│   ├── main.py              # FastAPI 入口
│   ├── config.py            # Pydantic Settings 读 .env
│   ├── database.py          # SQLAlchemy engine + session
│   ├── models.py            # ORM 模型
│   ├── schemas.py           # Pydantic 请求/响应模型
│   ├── crypto.py            # 加密核心（PBKDF2 + AES-GCM）
│   ├── auth.py              # JWT 签发/校验、依赖注入
│   ├── deps.py              # 常用依赖（get_current_user, get_key）
│   ├── ratelimit.py         # 登录限流
│   └── routers/
│       ├── auth.py
│       ├── entries.py
│       └── tools.py
├── frontend/
│   ├── index.html
│   ├── login.html
│   ├── unlock.html
│   └── static/
│       ├── style.css
│       └── app.js
└── README.md
```

---

## 八、部署方案

### 8.1 Docker Compose（推荐）

```yaml
# docker-compose.yml 核心服务
services:
  app:
    build: .
    env_file: .env
    depends_on: [db, redis]
  db:
    image: postgres:16-alpine
    volumes: [pgdata:/var/lib/postgresql/data]
  redis:
    image: redis:7-alpine
  nginx:
    image: nginx:alpine
    ports: ["80:80", "443:443"]
    volumes:
      - ./nginx/vault.conf:/etc/nginx/conf.d/default.conf
      - ./certbot/conf:/etc/letsencrypt
```

### 8.2 HTTPS 证书

```bash
# 首次申请
certbot certonly --webroot -w /var/www/certbot -d your.domain.com
# 自动续期（cron）
0 0 * * * certbot renew --quiet && docker compose restart nginx
```

### 8.3 环境变量（.env）

```ini
SECRET_KEY=<random-64-hex>          # JWT 签名密钥
DB_URL=postgresql+asyncpg://vault:pass@db:5432/vault
REDIS_URL=redis://redis:6379/0
ACCESS_TOKEN_EXPIRE_MINUTES=30
UNLOCK_TOKEN_EXPIRE_MINUTES=15
PBKDF2_ITERATIONS=200000
BCRYPT_ROUNDS=12
MAX_FAILED_LOGINS=5
LOCKOUT_MINUTES=15
ALLOW_REGISTRATION=false            # 首次部署后关掉
```

---

## 九、分阶段实施计划（给 OpenCode 的编码指引）

### Phase 1 — 项目初始化 + Docker 环境

**提示词**：
```
创建一个 FastAPI 密码保险箱 Web 应用项目：
- docker-compose.yml：包含 app(FastAPI)、db(PostgreSQL 16)、redis(7)、nginx 四个服务
- Dockerfile：Python 3.12 slim，安装 requirements.txt
- requirements.txt：fastapi, uvicorn[standard], sqlalchemy[asyncio], asyncpg, alembic, pydantic-settings, python-jose[cryptography], passlib[bcrypt], cryptography, redis, python-multipart
- .env.example：包含 SECRET_KEY, DB_URL, REDIS_URL, 各项过期时间、PBKDF2 迭代次数等
- app/config.py：用 pydantic-settings 从 .env 读取配置
```

### Phase 2 — 加密核心 + 数据库模型

**提示词**：
```
实现加密核心和数据库模型：
- app/crypto.py：PBKDF2-HMAC-SHA256 派生密钥、AES-256-GCM 加解密、生成验证串
- app/models.py：SQLAlchemy ORM 模型 Users / Entries / Sessions / AuditLogs，字段参考 Spec §4.2
- app/database.py：async engine + async_session_maker + Base
- app/schemas.py：Pydantic 模型，覆盖注册/登录/解锁/条目 CRUD
```

### Phase 3 — 认证与解锁

**提示词**：
```
实现认证系统：
- app/auth.py：JWT 签发与校验、bcrypt 密码哈希、主密码验证
- app/deps.py：get_current_user（校验 JWT）、get_key（校验已解锁，从 Redis 取主密钥）
- app/ratelimit.py：基于 Redis 的登录失败计数与锁定
- app/routers/auth.py：/register /login /logout /unlock /lock /me
```

### Phase 4 — 密码条目 CRUD

**提示词**：
```
实现条目管理 API：
- app/routers/entries.py：GET/POST/PUT/DELETE /api/entries，GET /api/entries/{id}/password
- 所有接口需要 get_current_user + get_key 依赖
- 加密在服务端内存完成，密文入库
- 获取单条密码时写审计日志
```

### Phase 5 — 工具接口 + 前端

**提示词**：
```
实现密码生成器、导出导入、修改主密码接口，以及前端页面：
- app/routers/tools.py：/api/generate, /api/export, /api/import, /api/change-master-password
- frontend/：登录页、解锁页、主界面（HTML + 原生 JS + Pico.css CDN）
- 主界面功能：搜索、卡片列表、新增/编辑弹窗、密码生成器、复制、自动锁定倒计时
```

### Phase 6 — Nginx + HTTPS + 上线

**提示词**：
```
配置生产部署：
- nginx/vault.conf：HTTP→HTTPS 跳转、反向代理到 app:8000、静态资源、限流
- README.md：部署步骤（域名解析、certbot 申请证书、docker compose up -d）
```


## 十、安全性检查清单

- [ ] 全站 HTTPS，HTTP 强制跳转
- [ ] JWT 存于 HttpOnly + Secure + SameSite=Strict Cookie
- [ ] 主密码经 HTTPS 上传仅用于服务端派生密钥，不落库、不写日志（非端到端；零知识列为 v2）
- [ ] 登录密码 bcrypt 哈希（cost ≥ 12）
- [ ] 主密钥 PBKDF2 迭代 ≥ 200,000
- [ ] 所有敏感字段 AES-256-GCM 加密后入库
- [ ] 登录失败 5 次锁定 15 分钟
- [ ] 会话超时自动锁定并清除服务端主密钥
- [ ] Nginx 限制请求体大小、超时、并发
- [ ] 数据库不 expose 端口到公网
- [ ] Redis 设置密码 + 仅内网访问
- [ ] Docker 镜像定期更新、无 root 运行
- [ ] 定期备份 PostgreSQL + .env（加密保存）

---

## 十一、运行方式（开发 / 生产）

**开发**：
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

**生产**：
```bash
docker compose up -d
# 访问 https://your.domain.com
```

---

## 附录：给 OpenCode 的总提示词

> 如果希望一次性让 OpenCode 生成整个项目，可以用下面这段：

```
我要做一个可通过公网访问的密码保险箱 Web 应用，请按以下 Spec 完整实现：

一、技术栈：FastAPI + PostgreSQL + Redis + Nginx + Docker Compose，前端用原生 HTML/JS + Pico.css。
二、核心功能：用户注册登录、主密码解锁、密码条目 CRUD、密码生成器、搜索、导入导出。
三、安全要求：
   - 登录密码 bcrypt 哈希，主密码 PBKDF2-HMAC-SHA256 派生 AES-256 密钥
   - 所有敏感字段 AES-256-GCM 加密入库
   - JWT 存 HttpOnly Cookie，主密钥存 Redis 短期 TTL
   - 登录失败限流、会话超时、HTTPS 强制
四、项目结构、数据库表、API 路径严格按 Spec 执行。
五、请输出：docker-compose.yml、Dockerfile、nginx 配置、.env.example、app/ 下所有 Python 模块、frontend/ 下所有前端文件、README 部署说明。

先输出项目结构和关键文件内容，再给出部署命令。
```
