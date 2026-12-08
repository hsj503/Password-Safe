"""静态一致性与工程化测试：P0-1/P0-3 配置、P1-5/6/7、P2-1。"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from httpx import AsyncClient

from app.config import settings

ROOT = Path(__file__).resolve().parent.parent


def _read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def test_dev_server_uses_factories_without_monkey_patch() -> None:
    """P1-5：dev_server 只设环境 + 调工厂，不 patch 生产全局对象。"""
    text = _read("scripts/dev_server.py")
    assert "build_engine_and_sessionmaker" in text
    assert "FakeRedis" in text
    assert "dependency_overrides" in text
    # 旧版 monkey patch 特征必须消失。
    assert "AsyncSession.execute" not in text
    assert "create_async_engine" not in text.split("import app.database", 1)[-1]
    assert "globals()[" not in text
    assert "setattr(" not in text


def test_factory_builds_sqlite_engine_without_pool_options() -> None:
    """P1-5：工厂按方言选择参数，SQLite 走独立兼容层。"""
    import asyncio

    from app.database import Base, build_engine_and_sessionmaker
    from app.redis_client import build_redis

    engine, maker = build_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    assert maker is not None

    async def check() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        assert engine.dialect.name == "sqlite"
        await engine.dispose()

    asyncio.run(check())
    fake = build_redis(settings.redis_url, fake=True)
    assert fake is not None


async def test_registration_usable_on_sqlite(client: AsyncClient, test_credentials: dict[str, str]) -> None:
    """P1-5 验收 1：SQLite + fakeredis 模式下注册可用。"""
    response = await client.post(
        "/api/auth/register",
        json={
            "username": test_credentials["username"],
            "password": test_credentials["password"],
            "master_password": test_credentials["master_password"],
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["unlocked"] is True


def test_spec_and_readme_security_model_consistent() -> None:
    """P1-6：不再出现「端到端可验证 / 永不上传」等冲突承诺。"""
    spec = _read("Spec.md")
    readme = _read("README.md")
    for forbidden in ("主密码永不上传", "端到端可验证", "永不上传"):
        assert forbidden not in spec, f"Spec.md 仍含冲突表述：{forbidden}"
        assert forbidden not in readme, f"README.md 仍含冲突表述：{forbidden}"
    assert "非端到端" in spec or "不是端到端" in spec
    assert "零知识" in spec and "v2" in spec
    assert "不是浏览器端端到端加密" in readme


def test_generator_close_and_lock_clear_sensitive_state() -> None:
    """P1-7 验收 1/2：关闭弹窗与锁定均清空 state 与 DOM。"""
    js = _read("frontend/static/app.js")
    assert "function clearSensitiveState()" in js
    assert "state.lastGenerated = ''" in js
    assert "$('#gen-output').value = ''" in js
    assert "handleDialogClose" in js
    assert "dialog.id === 'generator-dialog'" in js
    assert "addEventListener('close'" in js
    assert "async function lockVault()" in js
    assert "clearSensitiveState();" in js


def test_generator_output_uses_password_input() -> None:
    """P1-7 验收 3：生成结果以密码输入框遮蔽，可显隐切换。"""
    html = _read("frontend/index.html")
    js = _read("frontend/static/app.js")
    assert 'id="gen-output" type="password"' in html
    assert "$('#gen-output').type = 'password';" in js
    assert "function toggleGeneratedVisibility()" in js


def test_clipboard_clears_after_30_seconds() -> None:
    """P1-7：保留复制 + 30 秒清剪贴板交互。"""
    js = _read("frontend/static/app.js")
    assert "function scheduleClipboardClear()" in js
    assert "navigator.clipboard.writeText('')" in js
    assert "}, 30000);" in js
    assert "scheduleClipboardClear();" in js


def test_no_cdn_styles_and_local_pico_present() -> None:
    """P2-1：三张页面均引用本地 Pico，无 CDN。"""
    for page in ("frontend/index.html", "frontend/login.html", "frontend/unlock.html"):
        html = _read(page)
        assert '/static/vendor/pico.min.css' in html, page
        assert '/static/style.css' in html, page
        assert "cdn." not in html.lower(), page
        assert "jsdelivr" not in html.lower(), page
        assert "integrity=" not in html, page  # 本地化后无需 SRI

    pico = ROOT / "frontend/static/vendor/pico.min.css"
    assert pico.exists() and pico.stat().st_size > 500
    assert "--pico-" in pico.read_text(encoding="utf-8")
    assert "style-src 'self'" in _read("app/main.py")


async def test_csp_header_and_local_assets_served(admin_client: AsyncClient) -> None:
    """CSP 与本地样式文件可实际加载。"""
    page = await admin_client.get("/vault")
    assert page.status_code == 200, page.text
    csp = page.headers.get("content-security-policy", "")
    assert "style-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "cdn" not in csp.lower()

    css = await admin_client.get("/static/vendor/pico.min.css")
    assert css.status_code == 200, css.text
    assert "--pico-" in css.text


def test_ci_pipeline_runs_coverage_threshold() -> None:
    """P2-1：CI 存在且命令正确。"""
    ci = _read(".github/workflows/ci.yml")
    assert "pytest --cov=app --cov-fail-under=75" in ci
    assert "pip install -r requirements-dev.txt" in ci
    assert 'python-version: "3.12"' in ci
    assert "actions/checkout@v4" in ci


def test_dev_dependencies_pinned() -> None:
    """P2-1：开发依赖版本固定。"""
    lines = [
        line.strip()
        for line in _read("requirements-dev.txt").splitlines()
        if line.strip() and not line.startswith("-r")
    ]
    assert lines
    assert all("==" in line for line in lines), lines
    names = {line.split("==")[0] for line in lines}
    assert {"pytest", "pytest-asyncio", "httpx", "pytest-cov", "aiosqlite", "fakeredis"} <= names


def test_certbot_image_version_pinned() -> None:
    """P2-1 偏差审查：certbot 固定为明确版本标签，注释给出 digest 获取命令。"""
    compose = _read("docker-compose.yml")
    assert "certbot/certbot:v2.11.0" in compose
    assert "certbot/certbot:latest" not in compose
    assert "docker buildx imagetools inspect" in compose
    assert "sha256" in compose


def test_no_forwarded_allow_ips_wildcard() -> None:
    """P0-1 验收 4：生产启动参数不再使用 *。"""
    entrypoint = _read("scripts/entrypoint.sh")
    compose = _read("docker-compose.yml")
    assert "--forwarded-allow-ips=\"${FORWARDED_ALLOW_IPS:-172.28.0.0/16}\"" in entrypoint
    assert "--forwarded-allow-ips=*" not in entrypoint
    assert "--forwarded-allow-ips=*" not in compose
    assert "172.28.0.0/16" in compose
    assert "subnet: 172.28.0.0/16" in compose


def test_migration_declares_tags_text_and_all_indexes() -> None:
    """偏差审查：idx_tags 用 Text、PG GIN、索引与 downgrade 齐备。"""
    migration = _read("alembic/versions/0002_hardening.py")
    assert 'sa.Column("idx_tags", sa.Text()' in migration
    assert "idx_entries_user_fingerprint" in migration
    assert "idx_entries_tags_hmac" in migration
    assert "USING gin (string_to_array(idx_tags, ','))" in migration
    assert "ix_audit_logs_created_at" in migration
    assert "absolute_expires_at" in migration
    assert "def downgrade()" in migration
    assert "drop_column(\"idx_tags\")" in migration
