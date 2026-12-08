"""部署前可复跑验证（静态一致性 + 本机可执行检查）。

约束：本文件只做验证，不修改任何生产文件、不创建含真实密钥的 .env。
所有检查均可在本机离线执行；需要 Docker / Nginx / 真实数据库的项目在报告中
明确列为阻塞项，不在本文件伪造通过。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import textwrap
import time
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML 本机可用，此分支为降级路径
    yaml = None  # type: ignore[assignment]

# 以下导入依赖 tests/conftest.py 先设置测试环境变量，故置于 yaml 探测之后。
from sqlalchemy import select  # noqa: E402

from app.config import settings  # noqa: E402
from app.crypto import b64decode, decrypt_bytes, derive_key  # noqa: E402
from app.models import User  # noqa: E402

from helpers import make_backup  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

# 本轮新增的 7 个配置项：.env.example / app/config.py / README 三处必须一致。
NEW_CONFIG_KEYS = (
    "FORWARDED_ALLOW_IPS",
    "ABSOLUTE_SESSION_HOURS",
    "ABSOLUTE_REMEMBER_SESSION_HOURS",
    "STEPUP_WINDOW_MINUTES",
    "AUDIT_RETENTION_DAYS",
    "REENCRYPT_BATCH_SIZE",
    "MAX_IMPORT_BYTES",
)

# 与实现冲突的肯定性表述（实现为服务端派生密钥，非 E2E）。
BANNED_PHRASES = (
    "主密码永不上传",
    "端到端可验证",
    "永不上传",
    "never upload",
)

# "端到端"一词的否定 / v2 语境白名单标记；命中任一即视为安全表述。
NEGATION_MARKERS = (
    "非",
    "不是",
    "而非",
    "v2",
    "目标",
    "再考虑",
    "复杂度",
    "不实现",
    "暂不",
    "尚未",
    "矛盾",
    "不再出现",
    "不符",
)


def _read(relative: str) -> str:
    """以 UTF-8 读取项目内文件，避免与运行 cwd 耦合。"""
    return (ROOT / relative).read_text(encoding="utf-8")


def _lines_with(text: str, needle: str) -> list[int]:
    """返回包含 needle 的行号（1-based），便于失败定位。"""
    return [no for no, line in enumerate(text.splitlines(), 1) if needle in line]


class TestComposeStatic:
    """docker-compose.yml 结构 / 安全约束。"""

    def test_compose_parses_and_has_required_services(self) -> None:
        text = _read("docker-compose.yml")
        if yaml is not None:
            data = yaml.safe_load(text)
            assert isinstance(data, dict), "docker-compose.yml 顶层不是映射"
            services = data.get("services", {})
            for name in ("app", "db", "redis", "nginx"):
                assert name in services, f"缺少服务 {name}"
        else:
            # 基础文本结构检查：PyYAML 不可用时的降级路径。
            assert text.startswith("services:")
            for name in ("app:", "db:", "redis:", "nginx:"):
                assert re.search(rf"^  {re.escape(name)}", text, re.M), f"缺少服务 {name}"

    def test_vaultnet_fixed_subnet(self) -> None:
        text = _read("docker-compose.yml")
        assert "172.28.0.0/16" in text, "vaultnet 未固定为 172.28.0.0/16"

    def test_forwarded_allow_ips_injected(self) -> None:
        text = _read("docker-compose.yml")
        assert re.search(r"^\s*FORWARDED_ALLOW_IPS:", text, re.M), "app 未注入 FORWARDED_ALLOW_IPS"
        assert "FORWARDED_ALLOW_IPS: ${FORWARDED_ALLOW_IPS:-172.28.0.0/16}" in text

    def test_certbot_pinned_not_latest(self) -> None:
        """固定版本标签；允许并校验可选的 @sha256:<64hex> digest（供应链加固）。"""
        text = _read("docker-compose.yml")
        image_match = re.search(r"^\s*image:\s*(\S*certbot\S*)", text, re.M)
        assert image_match is not None, "未找到 certbot 镜像"
        image = image_match.group(1)
        assert not image.endswith(":latest"), f"certbot 使用 latest 不稳定标签: {image}"
        assert re.match(
            r"^certbot/certbot:v[\d.]+(?:@sha256:[0-9a-f]{64})?$", image
        ), f"certbot 未固定版本或 digest 格式非法: {image}"
        if "@sha256:" in image:
            digest = image.split("@sha256:", 1)[1]
            assert re.fullmatch(r"[0-9a-f]{64}", digest), f"digest 非 64 位十六进制: {digest}"

    def test_db_and_redis_not_published_to_host(self) -> None:
        text = _read("docker-compose.yml")
        if yaml is not None:
            services = yaml.safe_load(text)["services"]
            for name in ("db", "redis"):
                assert "ports" not in services[name], f"{name} 不应映射宿主端口"
        else:
            # 降级：确认 db / redis 段落内无 ports 键。
            for name in ("db", "redis"):
                block = re.search(
                    rf"^  {name}:\n(.*?)(?=^  \w|\Z)", text, re.M | re.S
                )
                assert block is not None, f"未找到 {name} 段落"
                assert not re.search(r"^\s+ports:", block.group(1), re.M), f"{name} 不应映射宿主端口"

    def test_app_exposes_only_8000(self) -> None:
        text = _read("docker-compose.yml")
        if yaml is not None:
            expose = yaml.safe_load(text)["services"]["app"].get("expose", [])
            assert set(expose) == {"8000"}, f"app expose 应仅含 8000，实际 {expose}"
        else:
            block = re.search(r"^  app:\n(.*?)(?=^  \w|\Z)", text, re.M | re.S)
            assert block is not None
            assert re.search(r"^\s+expose:\s*\n\s+- \"8000\"\s*$", block.group(1), re.M)


class TestEntrypointStatic:
    """scripts/entrypoint.sh 代理头与迁移。"""

    def test_no_wildcard_forwarded_allow_ips(self) -> None:
        text = _read("scripts/entrypoint.sh")
        assert "--forwarded-allow-ips=*" not in text, "禁止信任任意代理头"

    def test_scoped_forwarded_allow_ips(self) -> None:
        text = _read("scripts/entrypoint.sh")
        assert '${FORWARDED_ALLOW_IPS:-172.28.0.0/16}' in text

    def test_runs_alembic_upgrade(self) -> None:
        text = _read("scripts/entrypoint.sh")
        assert "alembic upgrade head" in text, "entrypoint 未执行迁移"


class TestNginxStatic:
    """nginx/vault.conf 代理头覆写、413、TLS/HSTS。"""

    def test_no_proxy_add_x_forwarded_for(self) -> None:
        text = _read("nginx/vault.conf")
        assert "$proxy_add_x_forwarded_for" not in text, "禁止追加客户端伪造 XFF"

    def test_forwarded_headers_overwritten(self) -> None:
        text = _read("nginx/vault.conf")
        assert "proxy_set_header X-Forwarded-For $remote_addr;" in text
        assert "proxy_set_header X-Real-IP $remote_addr;" in text

    def test_body_limit_and_json_413(self) -> None:
        text = _read("nginx/vault.conf")
        assert "client_max_body_size 64m;" in text
        assert "error_page 413 = @too_large;" in text
        assert "location @too_large" in text
        assert "备份文件超过 64MB 上限，请分批导入" in text

    def test_tls_and_hsts_present(self) -> None:
        text = _read("nginx/vault.conf")
        assert "ssl_protocols TLSv1.2 TLSv1.3;" in text
        assert "Strict-Transport-Security" in text


class TestConfigConsistency:
    """三处配置面（模板 / 代码 / 文档）一致。"""

    def test_env_example_exposes_new_keys(self) -> None:
        text = _read(".env.example")
        for key in NEW_CONFIG_KEYS:
            assert re.search(rf"^{re.escape(key)}=", text, re.M), f".env.example 缺少 {key}"

    def test_config_code_defines_new_keys(self) -> None:
        text = _read("app/config.py").lower()
        for key in NEW_CONFIG_KEYS:
            assert key.lower() in text, f"app/config.py 缺少 {key.lower()} 定义"

    def test_readme_table_covers_new_keys(self) -> None:
        text = _read("README.md")
        for key in NEW_CONFIG_KEYS:
            assert f"`{key}`" in text, f"README 环境变量表未覆盖 {key}"


class TestProductionGuard:
    """生产启动守卫：在独立子进程中验证，不读取 / 不输出任何真实密钥。"""

    @staticmethod
    def _guard_script() -> str:
        """子进程脚本：直接进入 lifespan，捕获生产校验异常。"""
        return textwrap.dedent(
            """
            import asyncio
            import sys

            async def _enter_lifespan():
                from app.main import app, lifespan
                async with lifespan(app):
                    pass

            try:
                asyncio.run(_enter_lifespan())
            except RuntimeError as exc:
                if "SECRET_KEY" in str(exc):
                    print("GUARD_OK")
                    sys.exit(0)
                print("GUARD_OTHER:" + str(exc), file=sys.stderr)
                sys.exit(3)
            except Exception as exc:  # noqa: BLE001
                print("GUARD_UNEXPECTED:" + type(exc).__name__, file=sys.stderr)
                sys.exit(4)
            else:
                print("GUARD_NOT_TRIGGERED", file=sys.stderr)
                sys.exit(2)
            """
        )

    @pytest.mark.parametrize("secret_mode", ["unset", "default"])
    def test_production_rejects_unsafe_secret(self, tmp_path: Path, secret_mode: str) -> None:
        # Arrange：子进程 cwd 设为临时空目录，PYTHONPATH 指向项目根，
        # 即使将来出现本机 .env 也不会被读取；显式清除相关环境变量。
        env = os.environ.copy()
        for key in (
            "SECRET_KEY",
            "ENVIRONMENT",
            "COOKIE_SECURE",
            "PBKDF2_ITERATIONS",
            "BCRYPT_ROUNDS",
        ):
            env.pop(key, None)
        env["ENVIRONMENT"] = "production"
        env["DB_URL"] = "sqlite+aiosqlite:///:memory:"
        env["PYTHONPATH"] = str(ROOT)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if secret_mode == "default":
            env["SECRET_KEY"] = "dev-only-change-me"

        # Act
        proc = subprocess.run(
            [sys.executable, "-c", self._guard_script()],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
        )

        # Assert
        assert proc.returncode == 0, (
            f"生产守卫未按预期拒绝（mode={secret_mode}）: "
            f"rc={proc.returncode}, stdout={proc.stdout.strip()}, stderr={proc.stderr.strip()}"
        )
        assert "GUARD_OK" in proc.stdout

    def test_guard_logic_present_in_source(self) -> None:
        text = _read("app/main.py")
        assert "dev-only-change-me" in text
        assert "len(settings.secret_key) < 32" in text
        assert "COOKIE_SECURE" in text
        assert "is_development" in text


class TestFrontendStatic:
    """前端静态资源本地化与 CSP。"""

    @pytest.mark.parametrize("filename", ["index.html", "login.html", "unlock.html"])
    def test_html_has_no_cdn_reference(self, filename: str) -> None:
        text = _read(f"frontend/{filename}").lower()
        for marker in ("jsdelivr", "cdnjs", "unpkg", "cdn."):
            assert marker not in text, f"{filename} 仍引用 CDN: {marker}"

    def test_pico_css_is_local(self) -> None:
        assert (ROOT / "frontend" / "static" / "vendor" / "pico.min.css").is_file()

    def test_csp_style_src_self(self) -> None:
        text = _read("app/main.py")
        assert "style-src 'self';" in text, "CSP 的 style-src 未限制为 self"


class TestDocsAlignment:
    """文档不得保留与实现冲突的加密表述。"""

    @pytest.mark.parametrize("filename", ["Spec.md", "README.md"])
    def test_no_conflicting_encryption_claims(self, filename: str) -> None:
        text = _read(filename)
        for phrase in BANNED_PHRASES:
            hits = _lines_with(text, phrase)
            assert not hits, f"{filename} 含冲突表述「{phrase}」于第 {hits} 行"

        # "端到端"仅允许出现在否定 / v2 语境。
        suspicious = [
            no
            for no, line in enumerate(text.splitlines(), 1)
            if "端到端" in line and not any(marker in line for marker in NEGATION_MARKERS)
        ]
        assert not suspicious, f"{filename} 疑似肯定性端到端表述于第 {suspicious} 行"


class TestLocalSubnetConflict:
    """本机 172.28.0.0/16 网段冲突检查；命令不可用时跳过而非判失败。"""

    def test_no_local_172_28_conflict(self) -> None:
        script = (
            "$ErrorActionPreference='Stop'; "
            "$r=@(Get-NetRoute | Where-Object { $_.DestinationPrefix -like '172.28.*' }); "
            "$i=@(Get-NetIPAddress -AddressFamily IPv4 | "
            "Where-Object { $_.IPAddress -like '172.28.*' }); "
            "if ($r.Count -eq 0 -and $i.Count -eq 0) { 'NO_CONFLICT' } "
            "else { \"CONFLICT routes=$($r.Count) ips=$($i.Count)\" }"
        )
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                timeout=60,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            pytest.skip(f"PowerShell 路由命令不可用: {exc}")
            return

        if proc.returncode != 0:
            pytest.skip(f"PowerShell 路由命令执行失败: {proc.stderr.strip()[:200]}")
            return

        out = proc.stdout.strip()
        if "NO_CONFLICT" not in out:
            pytest.fail(f"检测到本机 172.28.0.0/16 网段冲突: {out}")


class TestCoreChainSmoke:
    """ASGI 冒烟：注册 → 解锁 → 建条目 → 导出 step-up → 导出 → 审计。"""

    async def test_registry_unlock_entry_stepup_export_audit(self, client: Any) -> None:
        master = "TestMasterPassw0rd!"

        # 注册 + 解锁
        registered = await client.post(
            "/api/auth/register",
            json={
                "username": "predeploy-qa",
                "password": "TestPassw0rd!",
                "master_password": master,
            },
        )
        assert registered.status_code == 201, registered.text
        unlocked = await client.post("/api/auth/unlock", json={"master_password": master})
        assert unlocked.status_code == 200, unlocked.text

        # 建条目
        created = await client.post(
            "/api/entries", json={"title": "predeploy-smoke", "password": "p"}
        )
        assert created.status_code == 201, created.text

        # 导出需 step-up
        blocked = await client.post("/api/export")
        assert blocked.status_code == 428, blocked.text

        # 重新验证主密码后导出
        stepup = await client.post(
            "/api/auth/verify-stepup", json={"master_password": master}
        )
        assert stepup.status_code == 200, stepup.text
        exported = await client.post("/api/export")
        assert exported.status_code == 200, exported.text
        body = exported.json()
        assert body["format"] == "password-vault-backup"
        assert body["entry_count"] >= 1

        # 审计查询（首个用户为管理员）
        audited = await client.get("/api/admin/audit-logs", params={"limit": 10})
        assert audited.status_code == 200, audited.text
        assert audited.json()["total"] >= 1


class TestLargeBackupStress:
    """约 30 MiB 备份的 ASGI 导入/导出压力验证（可复跑）。

    背景：``normalize_entry_fields`` 把单条 notes 截断到 5000 字符
    （``app/crypto.py:118``），无法用「少量大字段」堆出 30 MiB，故用
    5000 条真实条目（与 ``limit`` 上限对齐）构造约 26 MiB 明文 / 约 35 MiB
    请求体，按 offset/limit 分 5 批导入，再整体导出。
    记录首轮峰值内存（tracemalloc）与各阶段耗时，验证分批语义与内存可接受。
    """

    MASTER = "BulkMasterPassw0rd!"
    USERNAME = "predeploy-bulk"
    PASSWORD = "BulkPassw0rd!"
    ENTRY_COUNT = 5_000
    BATCH = 1_000
    NOTES = "n" * 5_000
    MIN_PLAINTEXT = 24 * 1024 * 1024
    MAX_PEAK_MEMORY = 512 * 1024 * 1024

    @classmethod
    def _entries(cls) -> list[dict[str, Any]]:
        return [
            {
                "title": f"bulk-{i:05d}",
                "username": "bulk-user",
                "password": f"pw-{i:05d}",
                "url": "https://bulk.example.com/item",
                "notes": cls.NOTES,
                "tags": ["bulk", "predeploy"],
            }
            for i in range(cls.ENTRY_COUNT)
        ]

    async def test_30mb_backup_batched_import_export(
        self, client: Any, db_session: Any
    ) -> None:
        # Arrange：注册 + 解锁，取回当前主密钥用于构造备份。
        registered = await client.post(
            "/api/auth/register",
            json={
                "username": self.USERNAME,
                "password": self.PASSWORD,
                "master_password": self.MASTER,
            },
        )
        assert registered.status_code == 201, registered.text
        unlocked = await client.post(
            "/api/auth/unlock", json={"master_password": self.MASTER}
        )
        assert unlocked.status_code == 200, unlocked.text

        user = await db_session.scalar(
            select(User).where(User.username == self.USERNAME)
        )
        assert user is not None
        key = derive_key(self.MASTER, user.master_salt, settings.pbkdf2_iterations)

        entries = self._entries()
        document = json.dumps({"entries": entries}, ensure_ascii=False).encode("utf-8")
        plaintext_size = len(document)
        assert plaintext_size >= self.MIN_PLAINTEXT, (
            f"备份明文仅 {plaintext_size} 字节，未达约 30MB 压力规模"
        )

        backup = make_backup(key, entries)
        wire_size = len(backup["data"])
        assert wire_size >= self.MIN_PLAINTEXT * 4 // 3, "base64 传输体未达预期规模"
        del entries, document  # 释放构造期副本，避免干扰峰值测量

        # Act 1：offset/limit 分批导入；首轮用 tracemalloc 记录峰值。
        started = time.perf_counter()
        offset = 0
        batches = 0
        peak = 0
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        while True:
            body = {
                **backup,
                "offset": offset,
                "limit": self.BATCH,
                "mode": "append",
            }
            if batches == 0:
                tracemalloc.start()
            try:
                response = await client.post("/api/import", json=body)
            finally:
                if batches == 0:
                    _, peak = tracemalloc.get_traced_memory()
                    tracemalloc.stop()
            assert response.status_code == 200, response.text
            result = response.json()
            assert result["imported"] == self.BATCH, result
            assert result["skipped"] == 0 and result["updated"] == 0, result
            batches += 1
            offset = result["next_offset"]
            if offset is None:
                break
        elapsed_import = time.perf_counter() - started

        # Assert 1：分批链完整、峰值内存可接受。
        assert batches == self.ENTRY_COUNT // self.BATCH, f"分批数异常: {batches}"
        assert peak < self.MAX_PEAK_MEMORY, f"首轮导入峰值内存 {peak} 字节，超过 512MiB"

        # Act 2：step-up 后整体导出。
        stepup = await client.post(
            "/api/auth/verify-stepup", json={"master_password": self.MASTER}
        )
        assert stepup.status_code == 200, stepup.text
        export_started = time.perf_counter()
        exported = await client.post("/api/export")
        elapsed_export = time.perf_counter() - export_started
        assert exported.status_code == 200, exported.text
        payload = exported.json()

        # Assert 2：导出规模与内容完整，且能被同一密钥解开。
        assert payload["entry_count"] == self.ENTRY_COUNT, payload["entry_count"]
        assert len(payload["data"]) >= self.MIN_PLAINTEXT * 4 // 3
        decoded = json.loads(decrypt_bytes(key, b64decode(payload["data"])))
        assert len(decoded["entries"]) == self.ENTRY_COUNT
        assert decoded["entries"][0]["notes"] == self.NOTES
        assert decoded["entries"][-1]["title"] == f"bulk-{self.ENTRY_COUNT - 1:05d}"

        # 供报告引用的规模 / 内存 / 耗时证据（仅打印，不落盘）。
        print(
            f"[large-backup] plaintext={plaintext_size / 1024 / 1024:.1f}MiB "
            f"wire={wire_size / 1024 / 1024:.1f}MiB batches={batches} "
            f"first_batch_peak={peak / 1024 / 1024:.1f}MiB "
            f"import={elapsed_import:.1f}s export={elapsed_export:.1f}s"
        )
