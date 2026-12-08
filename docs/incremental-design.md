# Password Vault 增量架构设计与任务分解（v1.1 安全与健壮性完善）

| 项 | 内容 |
|---|---|
| 文档类型 | 增量架构设计 + 有序任务分解 |
| 对应 PRD | `docs/incremental-prd.md`（12 项：P0×3 / P1×7 / P2×2） |
| 技术栈 | FastAPI 0.115 + Python 3.12 + PostgreSQL 16 + Redis 7 + Nginx 1.27 + 原生 HTML/CSS/JS + Docker Compose（**不变**） |
| 目标读者 | 工程师（按 T01→T05 顺序实现）、QA（据接口契约写测试） |
| 兼容基线 | `alembic/versions/0001_initial.py`；现有 API 响应结构；SQLite 本地体验模式 |
| 本轮原则 | 只做安全性/健壮性完善；不引入新技术栈；不实现 WebCrypto 零知识；密钥包裹只出结论 |

---

## 1. 实现方案与关键决策

### 1.1 总体策略

三个正交目标映射到三组改动，改动之间尽量低耦合：

- **G1 边界与认证可信**：从「入口（Nginx/entrypoint）→ 应用取值（client_ip）→ 限流/锁定（Redis 单一真源）」一条链路收口，任何一层都不能单独信任客户端头。
- **G2 数据完整性与可运营**：① 让导出/导入形成闭环（提升 body 上限 + 指纹幂等 + 分批）；② 审计写入降级为「只 `db.add` 不 `commit`」，由业务事务统一提交；③ 引入管理员角色与查询/清理闭环。
- **G3 暴露面收敛与工程化**：会话绝对上限 + step-up；前端敏感值生命周期收敛；开发兼容层由 monkey patch 改为工厂/变体；文档对齐；测试/CI/供应链。

关键取舍：**优先复用现有组件（Redis、AESGCM、`secret_key`、Alembic、fakeredis），不新增服务、不引入消息队列**。审计不一致用「同事务」而非 outbox；分批进度用「Redis Hash + 前端轮询」而非 WebSocket；盲索引密钥由 `SECRET_KEY` 经 HKDF 派生而非新增配置项。

### 1.2 十大待确认问题——架构决策（工程师按此直接实现）

| # | PRD 问题 | 决策（具体值 / 方案） | 理由 |
|---|---|---|---|
| 1 | P0-1 Nginx 网段 CIDR | docker-compose 的 `vaultnet` **固定 subnet `172.28.0.0/16`**（`ipam.config`）；entrypoint 用 `--forwarded-allow-ips=172.28.0.0/16`（从 `.env` 的 `FORWARDED_ALLOW_IPS` 注入，默认该值）；CI/测试设 `127.0.0.1` | 用户自定义 bridge 动态分配；固定后 CIDR 确定，且 app 只接受来自该网段（ nginx ）的代理头 |
| 2 | P0-2 上限/批次 | `client_max_body_size 64m`；`MAX_IMPORT_ENTRIES=5000`/请求不变；分批用 `offset`+`limit`（limit≤5000，默认 5000）在服务端对解密后的 entries 做窗口切片；客户端预检文件 ≤ `MAX_IMPORT_BYTES`(64MiB) | 5000 条 × (notes 5000 字 UTF-8≈15KB + 其它) ≈30MB 原文，加密+base64 ≈40MB，64MB 留余量；窗口切片保证与一次性导入结果一致 |
| 3 | P0-3 保留期/归档/事务 | **同事务**（`add_audit` 只 `db.add`，业务统一 `commit`）；保留期 `AUDIT_RETENTION_DAYS=180`（可配）；lifespan 启动清理任务每 24h 删除 `created_at < now()-180d`；归档沿用既有 `pg_dump` 冷备，非应用内冷表 | outbox 需额外 worker 与最终一致性，收益低于复杂度；自托管场景 pg_dump 已满足归档 |
| 4 | P1-1 统一到 Redis 还是 DB | **统一到 Redis**（`vault:login:fail:<ip>:<user>` 原子 INCR+TTL，已是限流真源）；`users.failed_logins/locked_until` **保留列但停止读写**（标记 deprecated，`/me` 不再返回 DB 锁）；未知用户执行 `verify_password(pwd, DUMMY_HASH)` | Redis 跨 worker 一致、天然 TTL；保留列避免破坏 0001 迁移与旧数据 |
| 5 | P1-2 绝对上限/step-up/记住我 | 非记住会话绝对上限 `ABSOLUTE_SESSION_HOURS=12`；记住会话 `ABSOLUTE_REMEMBER_SESSION_HOURS=168`（7天，有限封顶，替代无限续期）；`Session.absolute_expires_at` 建会话时固化；滑动续期 `min(now+lifetime, absolute)`；step-up 窗口 `STEPUP_WINDOW_MINUTES=5` | 记住我=7天但不再是无限；非记住从「无限滑动」降为 12h 硬上限，兼顾安全与 UX |
| 6 | P1-3 批大小/进度/回滚 | 批大小 `REENCRYPT_BATCH_SIZE=200`；进度存 Redis Hash `vault:mcp:<job_id>`（`done/total/status`），后端 `asyncio.create_task` 执行，前端每 1s 轮询 `GET /api/change-master-password/progress`；回滚=**补偿式**（异常时把已处理批次用 old_key 反向重加密并提交，回到一致态）；新旧相同用 `hmac.compare_digest(current.encode(), new.encode())` 直接拒绝 | 后台任务+轮询避免长 HTTP 与 WebSocket 复杂度；补偿式回滚不引入两阶段提交 |
| 7 | P1-4 指纹算法/默认模式/时间戳 | `fingerprint = sha256(json.dumps({title,username,password,url,notes,tags}, sort_keys=True, ensure_ascii=False, separators=(',',':')).encode()).hexdigest()`；**不含时间戳**；导出新增 `id`+`fingerprint` 字段；默认模式 `dedupe`；`overwrite` 按 `id`（无 id 则按 fingerprint）更新；`append` 总是新增；`idx_entries_user_fingerprint` 为**非唯一**索引 | 排除时间戳使「同内容跨导出」稳定；非唯一索引允许 append 故意重复；导出带 id 让 0001 存量数据也能幂等导回 |
| 8 | P1-7 复制/剪贴板交互 | **保留**「复制 + 30 秒清剪贴板」不变；仅把 `#gen-output` 由 `<code>` 改为 `<input type="password" readonly>` 并新增显隐按钮；关闭弹窗/锁定时清空 `state.lastGenerated` 与 DOM | 满足遮蔽要求同时不破坏既有复制习惯 |
| 9 | P2-1 CI 平台/覆盖率 | **GitHub Actions**（`.github/workflows/ci.yml`），Python 3.12，`pip install -r requirements-dev.txt && pytest`；覆盖率用 pytest-cov，`--cov=app --cov-fail-under=75`；certbot 用版本标签+digest（给出获取命令）；Pico.css **本地化**到 `frontend/static/vendor/pico.min.css`，CSP 收紧为 `style-src 'self'` | GitHub Actions 零自建成本；75% 为渐进阈值；本地化 CSS 比 SRI 更稳且离线可用 |
| 10 | P2-2 盲索引密钥/字段/迁移 | 密钥 `HKDF-SHA256(secret_key, salt=b"vault-blind-index-v1", info=b"entry-search")`→32B HMAC key（**不新增配置**）；索引字段 `title/username/url(host)/tags`（不含 password/notes）；列名 `idx_title/idx_user/idx_url/idx_tags`；存量行 NULL→**惰性回填**（写入/导入时计算），查询时对 NULL 行回退解密扫描；新增非唯一索引 | 利用现成 secret_key；覆盖可搜索字段；惰性回填避免迁移期解密（迁移无密钥） |

### 1.3 关键技术难点与落地方案

1. **客户端 IP 可信（P0-1）**：三层防御。① Nginx 用 `proxy_set_header X-Forwarded-For $remote_addr;` **覆盖**（而非 `$proxy_add_x_forwarded_for` 追加）+ `X-Real-IP $remote_addr;`；② `client_ip()` 依次尝试 `X-Real-IP`→XFF **最后一跳**→`request.client.host`，用 `ipaddress` 校验合法性；③ Uvicorn `--forwarded-allow-ips` 收紧为固定网段。因 app 未发布 8000 端口，客户端只能经 Nginx，Nginx 覆盖后的头可信。
2. **审计事务一致（P0-3）**：把 `write_audit()`（自带 commit）拆为 `add_audit()`（仅 `db.add`）+ `commit_audit()`（add+commit）。**业务成功路径**：先 `add_audit` 再随业务一次 `commit`；**仅审计事件**（login_failed/unlock_failed/lock）无业务写入则用 `commit_audit`。这样不存在「业务已提交、审计失败 500」窗口。
3. **管理员判定（P0-3）**：`users.is_admin` 布尔列（默认 false），0002 迁移把当前最小 id 用户置为 true（首个管理员=自托管管理员）；`require_admin` 依赖检查 `auth.user.is_admin`，否则 403。首个注册用户创建时即置 `is_admin=True`（`total==0` 分支）。
4. **枚举时序（P1-1）**：模块加载时用 `hash_password(secrets.token_urlsafe(32))` 生成 `DUMMY_PASSWORD_HASH`；未知用户路径也 `await run_in_threadpool(verify_password, pwd, DUMMY_PASSWORD_HASH)`（bcrypt 为 CPU 密集，放线程池避免阻塞事件循环），真实用户同样走线程池，使两条路径耗时一致（bcrypt 12 轮≈250ms，差异 <50ms）。
5. **会话绝对上限（P1-2）**：`create_access_token(..., cap_expires_at=None)` 新增可选上限参数，JWT `exp` 与 `Session.expires_at` 均取 `min(计算值, absolute_expires_at)`；`get_auth` 每次比较 `now >= absolute_expires_at` 即强制失效。`/me` 心跳延长 key TTL 时上限为 `min(期望TTL, absolute - now)`。
6. **改主密码长事务（P1-3）**：`POST /api/change-master-password` 变为「校验 → 建 job → 后台任务分批重加密（每 200 条一事务，记录已处理 id）→ 成功则更新 user 盐/验证串并删除其他 Session 行+Redis key → 失败则补偿回滚」；立即返回 `{job_id}`；前端轮询进度。校验阶段即拒绝新==旧。
7. **导入闭环（P0-2 + P1-4）**：`BackupPayload` 增加 `offset/limit/mode` 可选字段（对现有调用向后兼容，默认 offset=0/limit=5000/mode=dedupe）；导出条目增加 `id/fingerprint`；`Entry` 增加 `fingerprint` 列和非唯一索引；导入按 mode 处理。Nginx 413 用 `error_page 413 = @too_large` 返回 JSON `{"detail":"备份文件超过 64MB 上限..."}`，前端 `api()` 已能解析 `detail`。
8. **开发兼容层（P1-5）**：`database.build_engine_and_sessionmaker(url)` 按 dialect 决定是否传 pool 参数；模型 `id` 用 `BigInteger().with_variant(Integer(), "sqlite")`；auth 注册用 `apply_registration_lock(db)`（SQLite 下 no-op）替代 monkey patch；`redis_client.build_redis(url, fake=False)` 选择 fakeredis；`health` 改为 `Depends(get_redis)` 消除全局替换。`dev_server.py` 只保留「设环境变量 + 调用工厂 + 依赖覆盖」。
9. **分页与盲索引（P2-2）**：`GET /api/entries` 保持返回 `list[EntryResponse]`（向后兼容），新增 `limit/offset/q/tag` 由服务端用 HMAC 索引过滤后**只解密当前页**；前端改为「加载更多」（`offset += limit`）。盲索引列随写入/导入/改主密码（密文未变，索引基于明文，无需随密钥变）维护。

---

## 2. 受影响文件列表（相对路径）

> 图例：🆕 新建文件；✏️ 修改；图例后标注对应 PRD 条目。

### 基础设施与配置（P0-1 / P0-2 / P1-2 / P2-1）
| 文件 | 变更 | 条目 |
|---|---|---|
| `docker-compose.yml` | ✏️ 固定 `vaultnet` subnet；`app` 注入 `FORWARDED_ALLOW_IPS`；certbot digest | P0-1, P2-1 |
| `.env.example` | ✏️ 新增 `FORWARDED_ALLOW_IPS`, `ABSOLUTE_SESSION_HOURS`, `ABSOLUTE_REMEMBER_SESSION_HOURS`, `STEPUP_WINDOW_MINUTES`, `AUDIT_RETENTION_DAYS`, `REENCRYPT_BATCH_SIZE`, `MAX_IMPORT_BYTES` | P0-1/2/3, P1-2/3 |
| `nginx/vault.conf` | ✏️ `client_max_body_size 64m`；XFF 覆盖；413 JSON 错误 | P0-1, P0-2 |
| `scripts/entrypoint.sh` | ✏️ `--forwarded-allow-ips=${FORWARDED_ALLOW_IPS:-172.28.0.0/16}` | P0-1 |
| `app/config.py` | ✏️ 新增上述设置项与 TTL 属性 | P0-2/3, P1-2/3 |

### 应用核心
| 文件 | 变更 | 条目 |
|---|---|---|
| `app/models.py` | ✏️ `User.is_admin`；`Entry.fingerprint` + `idx_title/idx_user/idx_url/idx_tags`；`Session.absolute_expires_at/step_up_until`；`AuditLog.created_at` 索引元数据 | P0-3, P1-2/4, P2-2 |
| `app/deps.py` | ✏️ `client_ip()` 重写；`add_audit/commit_audit`；`require_admin`；`require_stepup`；绝对上限校验/滑动封顶 | P0-1, P0-3, P1-2 |
| `app/auth.py` | ✏️ `create_access_token(..., cap_expires_at)`；`DUMMY_PASSWORD_HASH` | P1-1, P1-2 |
| `app/ratelimit.py` | ✏️ 统一 Redis 真源、统一 `Retry-After`、移除 DB 锁读取 | P1-1 |
| `app/database.py` | ✏️ `build_engine_and_sessionmaker()` 工厂 | P1-5 |
| `app/redis_client.py` | ✏️ `build_redis()` 工厂 | P1-5 |
| `app/crypto.py` | ✏️ 新增 `entry_fingerprint()`, `blind_index_key()`, `hmac_index()` | P1-4, P2-2 |
| `app/schemas.py` | ✏️ `BackupPayload` 增 `offset/limit/mode`；`AuditLogResponse`, `AuditPage`, `EntryPage`；`ChangeMasterPasswordProgress` | P0-2/3, P1-3/4, P2-2 |
| `app/main.py` | ✏️ 审计清理后台任务；`health` 用 `Depends(get_redis)`；CSP 收紧 | P0-3, P1-5, P2-1 |
| `app/routers/auth.py` | ✏️ dummy bcrypt、Redis 单一计数、绝对上限、step-up 校验、审计同事务 | P0-3, P1-1/2 |
| `app/routers/entries.py` | ✏️ 盲索引写入/分页查询、fingerprint 写入、审计同事务 | P0-3, P1-4, P2-2 |
| `app/routers/tools.py` | ✏️ 导入上限/幂等/分批；改主密码分批+进度+会话失效+新旧校验；导出带 id/fingerprint；导出 step-up | P0-2, P1-2/3/4 |
| `app/routers/admin.py` | 🆕 管理员审计查询接口 | P0-3 |

### 迁移
| 文件 | 变更 | 条目 |
|---|---|---|
| `alembic/versions/0002_hardening.py` | 🆕 所有列/索引变更 | P0-3, P1-2/4, P2-2 |

### 前端
| 文件 | 变更 | 条目 |
|---|---|---|
| `frontend/static/app.js` | ✏️ 生成器遮蔽/清理、导入大小预检与模式选择、改主密码进度轮询、分页加载、403/428/413 提示 | P0-2, P1-2/3/7, P2-2 |
| `frontend/index.html` | ✏️ 生成器密码输入框+显隐按钮、导入模式选择、进度条、本地 Pico 链接 | P1-3/7, P2-1 |
| `frontend/login.html`, `frontend/unlock.html` | ✏️ 本地 Pico 链接 | P2-1 |
| `frontend/static/vendor/pico.min.css` | 🆕 Pico.css 本地副本 | P2-1 |

### 文档 / 测试 / CI
| 文件 | 变更 | 条目 |
|---|---|---|
| `Spec.md` | ✏️ v1.1 实际加密模型，WebCrypto 列为 v2 | P1-6 |
| `README.md` | ✏️ 与 Spec 对齐；补充审计查询/保留期/分批导入说明 | P1-6 |
| `scripts/dev_server.py` | ✏️ 去 monkey patch，改用工厂 | P1-5 |
| `requirements-dev.txt` | ✏️ 新增 pytest/pytest-asyncio/httpx/pytest-cov | P2-1 |
| `.github/workflows/ci.yml` | 🆕 CI 流水线 | P2-1 |
| `tests/conftest.py` | 🆕 测试夹具（SQLite memory + fakeredis） | P2-1 |
| `tests/test_auth.py`, `test_entries.py`, `test_import_export.py`, `test_ratelimit.py`, `test_audit.py` | 🆕 四类核心场景测试 | P2-1 |

---

## 3. 数据结构与接口变更

### 3.1 类图（数据模型 + 服务）

```mermaid
classDiagram
    class Settings {
        +str secret_key
        +str db_url
        +str redis_url
        +int access_token_expire_minutes
        +int remember_me_days
        +int max_failed_logins
        +int absolute_session_hours
        +int absolute_remember_session_hours
        +int stepup_window_minutes
        +int audit_retention_days
        +int reencrypt_batch_size
        +int max_import_bytes
        +str forwarded_allow_ips
        +int unlock_ttl_seconds
        +int remember_ttl_seconds
    }

    class User {
        +int id
        +str username
        +str password_hash
        +bytes master_verify
        +bytes master_salt
        +bool is_admin
        +datetime created_at
        +int failed_logins (deprecated)
        +datetime locked_until (deprecated)
    }

    class Entry {
        +int id
        +int user_id
        +bytes title_enc
        +bytes user_enc
        +bytes pass_enc
        +bytes url_enc
        +bytes notes_enc
        +bytes tag_enc
        +str fingerprint
        +str idx_title
        +str idx_user
        +str idx_url
        +str idx_tags
        +datetime created_at
        +datetime updated_at
    }

    class Session {
        +str token
        +int user_id
        +bytes key_wrap
        +bool remember
        +datetime absolute_expires_at
        +datetime step_up_until
        +datetime created_at
        +datetime expires_at
        +datetime last_seen_at
    }

    class AuditLog {
        +int id
        +int user_id
        +str action
        +str ip
        +datetime created_at
    }

    class BackupPayload {
        +str format
        +int version
        +str data
        +int offset
        +int limit
        +str mode
    }

    class AuditLogResponse {
        +int id
        +int user_id
        +str action
        +str ip
        +datetime created_at
    }

    class Deps {
        +client_ip(request) str
        +add_audit(db, user_id, action, ip) void
        +commit_audit(db, user_id, action, ip) void
        +require_admin(auth) User
        +require_stepup(auth) void
        +get_auth(request, response, db, redis) AuthContext
        +get_key(auth, redis) bytes
        +enforce_absolute_session(auth, db, redis) void
    }

    class Ratelimit {
        +check_login_allowed(redis, ip, username) void
        +record_login_failure(redis, ip, username) int
        +clear_login_failures(redis, ip, username) void
        +check_unlock_allowed(redis, user_id) void
    }

    class CryptoService {
        +derive_key(master, salt, iters) bytes
        +encrypt_text(key, text) bytes
        +decrypt_text(key, blob) str
        +entry_fingerprint(fields) str
        +blind_index_key() bytes
        +hmac_index(value) str
    }

    class DatabaseFactory {
        +build_engine_and_sessionmaker(url) tuple
        +get_db() AsyncSession
    }

    class RedisFactory {
        +build_redis(url, fake) Redis
        +get_redis() Redis
    }

    class AuthRouter {
        +register()
        +login()
        +unlock()
        +me()
        +verify_stepup()
    }
    class EntriesRouter {
        +list_entries(page, size, q, tag)
        +create_entry()
        +update_entry()
    }
    class ToolsRouter {
        +export_backup()
        +import_backup(offset, limit, mode)
        +change_master_password()
        +progress(job_id)
    }
    class AdminRouter {
        +query_audit(from, to, user_id, action, ip, page, size) AuditPage
    }

    User "1" -- "*" Entry : owns
    User "1" -- "*" Session : has
    User "1" -- "*" AuditLog : generates
    AuthContext --> User
    AuthContext --> Session
    Deps --> AuditLog : writes
    Deps --> Session : validates
    Ratelimit --> Redis : counts
    CryptoService --> Entry : encrypt/fingerprint/index
    DatabaseFactory --> User : sessions
    RedisFactory --> Ratelimit : backend
    AuthRouter --> Deps
    AuthRouter --> Ratelimit
    AuthRouter --> CryptoService
    EntriesRouter --> Deps
    EntriesRouter --> CryptoService
    ToolsRouter --> Deps
    ToolsRouter --> CryptoService
    AdminRouter --> Deps
    AdminRouter --> AuditLog : queries
```

### 3.2 数据库迁移 `0002_hardening.py`（upgrade 要点）

| 表 | 操作 | 说明 |
|---|---|---|
| `users` | ADD `is_admin Boolean NOT NULL DEFAULT false`；`UPDATE users SET is_admin=true WHERE id=(SELECT MIN(id) FROM users)`（PHP 风格兼容：用 `op.execute`） | 首个管理员；downgrade 需 DROP |
| `entries` | ADD `fingerprint VARCHAR(64) NULL`、`idx_title/idx_user/idx_url/idx_tags VARCHAR(64) NULL`；CREATE INDEX `idx_entries_user_fingerprint (user_id, fingerprint)`、`idx_entries_title_hmac (user_id, idx_title)`、`idx_entries_user_hmac (user_id, idx_user)`、`idx_entries_url_hmac (user_id, idx_url)`，`idx_tags` 用 GIN/JSON（SQLite 用普通索引，仅 PG 建 GIN，用 `if dialect=='postgresql'`） | 盲索引/幂等；存量行 NULL 惰性回填 |
| `sessions` | ADD `absolute_expires_at TIMESTAMPTZ NULL`、`step_up_until TIMESTAMPTZ NULL`；回填 `absolute_expires_at = expires_at`（存量会话按现有效期收口）；随后置 NOT NULL | 绝对上限；存量不 Immediately 失效，平滑过渡 |
| `audit_logs` | CREATE INDEX `ix_audit_logs_created_at (created_at)`、`ix_audit_logs_created_at_action (created_at, action)` | 查询性能 |

> **兼容提示**：`0001` 中 `Entry.id/AuditLog.id` 为 BigInteger，迁移不改列类型；SQLite 变体在模型层 `with_variant(Integer(), "sqlite")` 处理，Alembic 迁移用 `batch_alter_table` 保持 SQLite 兼容。

### 3.3 API 契约变更（保持向后兼容）

| 接口 | 变更 | 请求/响应 |
|---|---|---|
| `POST /api/auth/login` | 行为变更：dummy bcrypt、Redis 单一计数、统一 `Retry-After`；**响应结构不变** | 同旧 |
| `GET /api/auth/me` | 响应**新增** `absolute_expires_at`, `step_up_until`, `max_import_bytes`, `import_modes`；移除 `locked_until` 的 DB 语义（保留字段但恒为 null） | 兼容新增字段 |
| `POST /api/auth/verify-stepup` | 🆕 敏感操作前重新验证主密码 | Body `{master_password}` → `{step_up_until}`；成功置 `session.step_up_until=now+5min`；失败走 unlock 失败计数 |
| `POST /api/export` | 行为变更：要求 step-up（未验证 428）；条目新增 `id`,`fingerprint` 字段 | 备份 JSON 兼容旧导入（旧备份无新字段仍可导入） |
| `POST /api/import` | 请求新增可选 `offset`,`limit`,`mode`；响应新增 `skipped`,`updated`,`batch_total`,`next_offset` | `{imported, skipped, updated, next_offset}`（旧前端只读 imported，兼容） |
| `POST /api/change-master-password` | 改为异步：立即返回 `{job_id}`（旧前端等待 ok，需同步改前端） | 旧 `{"ok":true}` 弃用；前端配套更新 |
| `GET /api/change-master-password/progress?job_id=` | 🆕 轮询进度 | `{status: running|done|failed, done, total, message}` |
| `GET /api/entries` | 请求新增 `limit`,`offset`（默认 limit=10000 兼容旧全量）；服务端盲索引过滤+分页；**响应仍为 list** | 兼容 |
| `GET /api/admin/audit-logs` | 🆕 管理员审计查询 | Query `from,to,user_id,action,ip,limit(≤200),offset` → `{items: AuditLogResponse[], total, limit, offset}`；非管理员 403 |
| Nginx 413 | 🆕 JSON 错误体 | `{"detail":"备份文件超过 64MB 上限，请分批导入"}` |

---

## 4. 程序调用流程（时序图）

### 4.1 登录：可信 IP + 单一失败计数 + 防枚举（P0-1 / P1-1）

```mermaid
sequenceDiagram
    participant C as Client
    participant N as Nginx
    participant U as Uvicorn/FastAPI
    participant L as login router
    participant D as deps.client_ip
    participant R as Redis(ratelimit)
    participant DB as PostgreSQL

    C->>N: POST /api/auth/login (XFF:1.2.3.4, X-Real-IP:5.6.7.8)
    N->>N: proxy_set_header X-Forwarded-For $remote_addr
    N->>N: proxy_set_header X-Real-IP $remote_addr
    N->>U: 转发(头被覆盖为真实 IP)
    U->>L: login(payload, request)
    L->>D: client_ip(request)
    D->>D: 优先 X-Real-IP → XFF 最后一跳 → client.host
    D-->>L: 真实 IP
    L->>R: check_login_allowed(ip, username)
    alt 已达阈值
        R-->>L: 429 + Retry-After
        L-->>C: 429(伪造头无法绕过)
    else 允许
        L->>DB: select User where username
        alt 用户不存在
            L->>L: verify_password(pwd, DUMMY_HASH) in threadpool
            L->>R: record_login_failure(ip, username)
            L->>DB: commit_audit(login_failed, user_id=null)
            L-->>C: 401(与真实用户同耗时)
        else 用户存在
            L->>L: verify_password(pwd, user.password_hash) in threadpool
            alt 密码错误
                L->>R: record_login_failure(ip, username)
                L->>DB: commit_audit(login_failed)
                L-->>C: 401
            else 成功
                L->>R: clear_login_failures(ip, username)
                L->>DB: 建 Session(absolute_expires_at 固化) + add_audit + commit
                L->>R: SET vault:key:<jti> TTL(unlock)
                L-->>C: 200 + Cookie
            end
        end
    end
```

### 4.2 导出/审计同事务 + 管理员查询（P0-3）

```mermaid
sequenceDiagram
    participant C as Client
    participant E as entries router
    participant D as deps
    participant DB as PostgreSQL
    participant A as admin router

    C->>E: POST /api/entries (创建)
    E->>D: add_audit(db, user_id, entry_create, ip)
    D->>DB: session.add(AuditLog)  [不 commit]
    E->>DB: session.add(Entry) + commit()  [业务+审计同事务]
    alt 提交失败
        DB-->>E: 异常 → 整体回滚(审计也不会写入)
    else 成功
        DB-->>E: OK
    end

    C->>A: GET /api/admin/audit-logs?from&to&action&ip&offset
    A->>D: require_admin(auth)
    alt 非管理员
        D-->>A: 403
    else 管理员
        A->>DB: SELECT AuditLog WHERE 条件 ORDER BY created_at DESC LIMIT/OFFSET
        DB-->>A: 命中 ix_audit_logs_created_at
        A-->>C: {items, total, limit, offset}
    end
```

### 4.3 大备份导入：幂等 + 分批（P0-2 / P1-4）

```mermaid
sequenceDiagram
    participant C as Client
    participant N as Nginx
    participant T as tools router
    participant K as crypto
    participant DB as PostgreSQL

    C->>C: 预检文件大小 ≤ 64MiB
    C->>N: POST /api/import (data, offset=0, limit=5000, mode=dedupe)
    alt 超 64MB
        N-->>C: 413 JSON {"detail":"备份文件超过 64MB 上限..."}
    else 通过
        N->>T: import_backup
        T->>K: decrypt_bytes(key, data) → entries[]
        loop entries[offset : offset+limit]
            T->>K: entry_fingerprint(fields)
            alt mode=dedupe 且 fingerprint 已存在/ id 命中
                T->>T: skipped++
            else mode=overwrite
                T->>DB: UPDATE Entry WHERE id/fingerprint
            else mode=append
                T->>DB: INSERT Entry(新 fingerprint)
            end
        end
        T->>DB: add_audit(import) + commit
        T-->>C: {imported, skipped, updated, next_offset}
        C->>C: 若 next_offset 存在则带新 offset 继续
    end
```

### 4.4 改主密码：分批 + 进度 + 会话失效（P1-3）

```mermaid
sequenceDiagram
    participant C as Client
    participant T as tools router
    participant R as Redis
    participant BG as Background Task
    participant DB as PostgreSQL

    C->>T: POST /api/change-master-password(current, new)
    T->>T: hmac.compare_digest(current,new) → 相同则 400
    T->>T: 校验 old_key + step-up(5min)
    T->>R: 生成 job_id; HSET vault:mcp:<id> {running,0,total}
    T-->>C: 202 {job_id}
    loop 前端每 1s
        C->>T: GET /api/change-master-password/progress?job_id
        T->>R: HGETALL vault:mcp:<id>
        T-->>C: {status,done,total}
    end
    BG->>DB: 每 200 条重加密 + 提交(记录已处理 id)
    alt 中途失败
        BG->>DB: 用 old_key 反向重加密已处理批次 + 提交(补偿回滚)
        BG->>R: HSET status=failed
    else 全部成功
        BG->>DB: UPDATE user.salt/verify; DELETE other Sessions; add_audit; commit
        BG->>R: 删其他会话 vault:key:*; 更新本会话 key=new_key; HSET status=done
    end
    C->>C: status=done → 提示成功
```

### 4.5 敏感操作 step-up（P1-2）

```mermaid
sequenceDiagram
    participant C as Client
    participant D as deps.require_stepup
    participant A as auth router
    participant DB as PostgreSQL

    C->>D: POST /api/export
    D->>D: 检查 session.step_up_until > now
    alt 未验证/已过期
        D-->>C: 428 Precondition Required
        C->>A: POST /api/auth/verify-stepup {master_password}
        A->>A: derive_key + verify_master_key (失败走 unlock 失败计数)
        A->>DB: UPDATE session.step_up_until = now+5min
        A-->>C: 200 {step_up_until}
        C->>D: 重试 POST /api/export
    end
    D-->>C: 通过 → 返回备份
```

---

## 5. 任务列表（按实现顺序，P0→P1→P2）

> **共 5 个实现任务**，覆盖全部 12 个 PRD 条目。每个任务含 ≥3 个文件，按依赖顺序执行；T02~T05 依赖 T01 的配置/迁移基线。

### T01 — 基础设施与边界防护（P0-1 + P0-2 配置部分）
- **PRD 条目**：P0-1（IP 伪造）、P0-2（body 上限，配置部分）
- **源文件**：`docker-compose.yml`, `.env.example`, `nginx/vault.conf`, `scripts/entrypoint.sh`, `app/config.py`, `app/deps.py`（client_ip）, `app/schemas.py`（BackupPayload 扩展）, `alembic/versions/0002_hardening.py`（建迁移骨架）
- **依赖**：无
- **优先级**：P0
- **预估修改点**：① 固定 `vaultnet` subnet `172.28.0.0/16` 并注入 `FORWARDED_ALLOW_IPS`；② Nginx `client_max_body_size 64m` + XFF 覆盖 + 413 JSON；③ entrypoint 收紧 `--forwarded-allow-ips`；④ `client_ip()` 三层取值 + `ipaddress` 校验；⑤ config 新增 8 项设置；⑥ 0002 迁移骨架创建。
- **验收锚点**：伪造 XFF/X-Real-IP 返回真实 IP；生产参数无 `*`；30MB 备份不再被 413 拦截；413 有明确文案。

### T02 — 认证单一真源 + 审计可运营（P0-3 + P1-1）
- **PRD 条目**：P0-3（审计查询/事务一致/清理）、P1-1（失败计数/枚举时序）
- **源文件**：`app/models.py`, `app/deps.py`（add_audit/commit_audit/require_admin）, `app/ratelimit.py`, `app/auth.py`（DUMMY_HASH）, `app/routers/auth.py`, `app/routers/admin.py`🆕, `app/schemas.py`（AuditLogResponse/AuditPage）, `app/main.py`（清理任务）, `alembic/versions/0002_hardening.py`
- **依赖**：T01
- **优先级**：P0（P0-3）+ P1（P1-1），按 P0 优先落地
- **预估修改点**：① `is_admin` 列+迁移回填+`require_admin`；② 审计拆 `add_audit`/`commit_audit` 并改全 router；③ 管理员审计查询接口+索引；④ 180 天清理任务；⑤ Redis 单一失败计数+DB 列 deprecated；⑥ dummy bcrypt（线程池）+统一 Retry-After。
- **验收锚点**：非管理员 403；审计同事务无不一致；已知/未知用户耗时差 <50ms；429 统一带 Retry-After。

### T03 — 会话绝对上限与密钥生命周期（P1-2 + P1-3）
- **PRD 条目**：P1-2（绝对上限/step-up/密钥包裹结论）、P1-3（分批改主密码/会话失效/新旧校验）
- **源文件**：`app/config.py`, `app/models.py`（Session 新列）, `app/auth.py`（token cap）, `app/deps.py`（绝对上限/step-up）, `app/routers/auth.py`（verify-stepup/me）, `app/routers/tools.py`（change-master/progress/export step-up）, `app/schemas.py`（进度模型）, `frontend/static/app.js`（进度轮询）, `frontend/index.html`（进度条）, `alembic/versions/0002_hardening.py`
- **依赖**：T02
- **优先级**：P1
- **预估修改点**：① `absolute_expires_at/step_up_until` 列+迁移；② JWT/Session exp 封顶+get_auth 强制失效；③ `/me` key TTL 封顶；④ step-up 接口+校验；⑤ 改主密码异步分批（200/批）+补偿回滚+删其他 Session；⑥ 前端进度轮询；⑦ 密钥包裹可行性结论写入 `docs/incremental-design.md` §9。
- **验收锚点**：绝对上限后心跳无法续期；未 step-up 导出/改密返回 428；5min 窗口可用；其他设备 JWT 失效；新旧相同被拒。

### T04 — 导入幂等 / 开发层 / 文档 / 前端收敛（P1-4 + P1-5 + P1-6 + P1-7）
- **PRD 条目**：P1-4（导入幂等）、P1-5（dev 兼容层）、P1-6（文档一致）、P1-7（生成器残留）
- **源文件**：`app/crypto.py`（fingerprint/hmac）, `app/models.py`（Entry 新列）, `app/routers/tools.py`（import 三模式）, `app/routers/entries.py`（fingerprint 写入）, `app/database.py`, `app/redis_client.py`, `scripts/dev_server.py`, `app/main.py`（health 依赖注入）, `frontend/static/app.js`（生成器清理/导入模式）, `frontend/index.html`（密码输入框/模式选择）, `Spec.md`, `README.md`, `alembic/versions/0002_hardening.py`
- **依赖**：T03（tools.py/models.py/app.js 在 T03 基础上增量修改，注意合并）
- **优先级**：P1
- **预估修改点**：① `entry_fingerprint()`（无时间戳）；② 导出带 id/fingerprint；③ 导入 dedupe/overwrite/append + offset/limit；④ 数据库/Redis 工厂去 monkey patch + SQLite 变体 + health 依赖注入；⑤ Spec/README 对齐 v1.1 模型；⑥ 生成器密码输入框+关闭/锁定清理+保留复制/30s 清剪贴板。
- **验收锚点**：重复导入不增；覆盖/追加符合预期；dev 全流程可用且生产代码不被 patch；关闭/锁定后无明文残留。

### T05 — 测试/CI/供应链 + 分页盲索引（P2-1 + P2-2）
- **PRD 条目**：P2-1（测试/CI/供应链）、P2-2（分页/盲索引）
- **源文件**：`app/crypto.py`（blind index）, `app/models.py`（盲索引列）, `app/schemas.py`（EntryPage）, `app/routers/entries.py`（分页/HMAC 查询）, `frontend/static/app.js`（加载更多）, `requirements-dev.txt`, `.github/workflows/ci.yml`🆕, `tests/conftest.py`🆕, `tests/test_*.py`🆕, `docker-compose.yml`（certbot digest）, `frontend/index.html`/`login.html`/`unlock.html`, `frontend/static/vendor/pico.min.css`🆕, `app/main.py`（CSP）
- **依赖**：T04
- **优先级**：P2
- **预估修改点**：① 盲索引列+HMAC 查询+只解密当前页；② 前端分页加载；③ pytest 四类测试+CI（覆盖率 75%）；④ certbot digest；⑤ Pico.css 本地化+CSP 收紧。
- **验收锚点**：分页参数生效、搜索不全量解密；CI 一键通过；镜像固定 digest；CSS 本地化。

### 每张任务交付建议（供工程师落地顺序）
1. T01 → 先跑通 dev 与 compose 启动，`client_ip` 单测验证伪造头。
2. T02 → 先迁移+审计接口，再改认证；用 QA 夹具回归登录。
3. T03 → 先数据模型/迁移，再后端异步任务，最后前端进度。
4. T04 → 先指纹/导入，再工厂重构（保证 dev 不回退），最后文档/前端。
5. T05 → 先盲索引/分页，再补测试/CI/供应链。

---

## 6. 依赖包清单

**运行时依赖**：不新增（`requirements.txt` 全部复用）。

**开发/测试依赖**（`requirements-dev.txt` 新增）：
```
pytest==8.3.4              # 单元测试框架
pytest-asyncio==0.25.0     # 异步测试支持（asyncio_mode=auto）
httpx==0.28.1              # 异步 HTTP 客户端，测试 FastAPI ASGI
pytest-cov==6.0.0          # 覆盖率统计（CI --cov-fail-under=75）
```

> 说明：Pico.css 为静态文件本地化，不作为 Python 包；certbot digest 只改 compose 镜像引用；CI 使用 GitHub 托管 runner，无需额外包。

---

## 7. 跨文件共享约定（Engineer 必读）

1. **IP 取值唯一入口**：任何需要 IP 的地方（限流键、审计、日志）必须用 `deps.client_ip(request)`，**不得**直接读 `X-Forwarded-For` 首值或 `request.client.host`。
2. **审计写入约定**：审计只通过 `add_audit(db,...)`（仅 `db.add`，不 commit）或 `commit_audit(db,...)`（仅无业务写入的事件使用）。禁止再调用旧的 `write_audit`。业务成功路径必须在同一次 `db.commit()` 前调用 `add_audit`。
3. **失败计数唯一真源**：登录/解锁失败计数只读写 Redis（`ratelimit.py`）。`users.failed_logins/locked_until` 为 deprecated，禁止新代码写入；`/me` 不再用 DB 锁判断。
4. **响应格式**：沿用 FastAPI 默认 `{"detail": ...}` 错误体；新增分页接口统一 `{items, total, limit, offset}`；导入统一 `{imported, skipped, updated, next_offset}`。
5. **时间处理**：所有新列 `TIMESTAMPTZ`；比较一律 `datetime.now(timezone.utc)` + `ensure_aware()`（沿用 `deps.ensure_aware`）；JWT `exp` 用 UTC 时间戳。
6. **密钥与敏感值**：
   - 派生密钥只存 Redis `vault:key:<jti>`，TTL 封顶为剩余绝对会话时长；
   - 盲索引 HMAC key 由 `crypto.blind_index_key()`（HKDF over `secret_key`）统一派生，**禁止**另存明文密钥；
   - 指纹 `crypto.entry_fingerprint()` 不含时间戳，字段顺序固定（sort_keys）；
   - 前端 `state.lastGenerated`、生成器 DOM 在关闭/锁定时必须清空（统一走 `clearSensitiveState()`）。
7. **状态码约定**：step-up 缺失/过期 → `428`（`Precondition Required`）；非管理员 → `403`；超限 → Nginx `413` JSON；绝对会话过期 → `401` 并跳登录。前端 `api()` 需在 `428` 时引导到 step-up，不得直接跳 unlock。
8. **SQLite 兼容**：生产代码禁止依赖 PostgreSQL 专有语法而无视 dev；`pg_advisory_xact_lock` 通过 `apply_registration_lock(db)` 封装（SQLite no-op）；ID 用 `BigInteger().with_variant(Integer(), "sqlite")`；盲索引 GIN 仅 PG 创建。
9. **迁移与模型一致**：`models.py` 与 `0002_hardening.py` 列定义必须逐列对应；Alembic 用 `batch_alter_table` 以兼容 SQLite dev 的 `--reset` 重建。
10. **配置来源**：所有新阈值从 `settings`（`app/config.py`）读取，并经 `.env.example` 暴露；禁止在业务代码里写死魔数。

---

## 8. 向后兼容与迁移策略

- **API**：`login/register/logout/unlock/lock/me`、entries CRUD、generate 的响应结构保持；`/me` 只新增字段。唯一破坏性变更是 `change-master-password` 改异步（返回 `{job_id}`），由同轮前端配套更新；`GET /api/entries` 保持返回 list。
- **备份格式**：导出新增可选字段 `id`, `fingerprint`；导入对缺失这些字段的旧备份仍按 `dedupe` 处理（用 fingerprint 兜底），保证「历史备份可导入」。
- **数据库**：`0001` 表结构不删列、不改类型；`failed_logins/locked_until` 保留；新增列均可 NULL/有默认值，存量会话通过回填 `absolute_expires_at=expires_at` 平滑过渡，不强制立即失效。
- **dev 模式**：`scripts/dev_server.py` 对外行为不变（同样命令启动、fakeredis、local-dev.db），内部由 monkey patch 改为工厂；QA 可直接复用工厂写内存测试夹具。
- **部署**：固定网段后需重建 `vaultnet`（`docker compose down && up` 会重建网络）；升级先 `alembic upgrade head`（entrypoint 自动执行）。

---

## 9. 遗留风险与后续方案

1. **密钥包裹存储可行性结论（P1-2 要求）**：技术上可用 `settings.secret_key` 经 HKDF 派生 KEK，对 `sessions.key_wrap` 用 AESGCM 包裹派生密钥替代 Redis 明文 base64。结论：**可行但安全收益有限**——服务端仍需 KEK，可在需要时解包，无法阻止服务端读取，主要收益仅是「Redis 内存 dump 不含明文密钥」与「Redis 重启后会话可恢复」。本轮不实现（沿用 `key_wrap` 预留列），列为 v2 候选。
2. **超大备份（>64MB）**：本轮窗口切片仍要求单次上传完整备份；超过 64MB 的备份需未来引入「分块加密备份格式 v2」或对象存储直传，本轮作为已知边界写入 README。
3. **盲索引存量回填**：0001 存量条目 `idx_*` 为 NULL，查询对其回退解密扫描；若存量数据很大，首次全量写入/导出后可完全消除回退，未自动回填前搜索性能为「混合」。
4. **多 worker 会话一致性**：`UVICORN_WORKERS>1` 时 step-up/绝对上限依赖 DB 列（已落库），改主密码进度存 Redis Hash（跨 worker 可读），无进程内状态依赖；但 dummy bcrypt 在线程池执行，需确认 worker 内存足够。
5. **固定网段与已有部署**：`vaultnet` 指定 subnet 后，若宿主机已有 `172.28.0.0/16` 冲突需改 `.env` 的网段值并同步 `FORWARDED_ALLOW_IPS`；文档给出冲突排查提示。
6. **审计清理与取证**：180 天自动删除后，取证依赖 `pg_dump` 冷备；如合规要求更长保留，调大 `AUDIT_RETENTION_DAYS` 并扩容磁盘。
7. **certbot digest**：需运维在部署时用 `docker buildx imagetools inspect certbot/certbot:<tag>` 获取真实 sha256 替换占位符；CI 不校验 digest 有效性（离线环境）。
8. **无 WebCrypto 零知识**：本轮仅文档对齐，服务端仍可见明文（解锁期内存）；高安全场景须知悉此模型，见 README「已知边界」。

---

## 10. 任务依赖图

```mermaid
graph TD
    T01["T01 基础设施与边界<br/>P0-1, P0-2(配置)"] --> T02["T02 认证单一真源+审计<br/>P0-3, P1-1"]
    T02 --> T03["T03 会话绝对上限+密钥生命周期<br/>P1-2, P1-3"]
    T03 --> T04["T04 导入幂等/dev层/文档/前端<br/>P1-4, P1-5, P1-6, P1-7"]
    T04 --> T05["T05 测试/CI/供应链+分页盲索引<br/>P2-1, P2-2"]

    classDef p0 fill:#ffe0e0,stroke:#c00;
    classDef p1 fill:#fff3cd,stroke:#e0a800;
    classDef p2 fill:#d9ead3,stroke:#38761d;
    class T01,T02 p0;
    class T03,T04 p1;
    class T05 p2;
```

> 交付顺序严格 P0（T01/T02）→ P1（T03/T04）→ P2（T05）；QA 在 T05 后统一回归（任务 #4）。

---

## 附：给 QA 的关键测试用例提示（非本轮实现，供衔接）
- IP 伪造：带伪造 `XFF/X-Real-IP` 的登录失败锁定是否被绕过（应否）；审计 IP 是否为 `$remote_addr`。
- 时序侧信道：已知/未知用户响应中位数差是否 <50ms。
- 导入闭环：30MB 备份导入、重复导入（dedupe）、overwrite/append、≤64MB 边界 413。
- 审计一致性：注入审计写入失败，验证业务不产生「已提交但 500」。
- 会话：绝对上限后 `/me` 心跳是否失效；未 step-up 导出是否 428；5min 窗口。
- 改密：其他设备 JWT 失效；新旧相同被拒；大库分批中断回滚一致。
- 前端：关闭/锁定生成器后 DOM 与 `state.lastGenerated` 是否清空。
- 分页/盲索引：`q/tag` 查询是否命中索引、返回条数可控。
