"""部署准备产物独立验证（QA / 严过关）。

约束：
- 本文件只读取仓库文件，并在 ``tmp_path`` 下运行脚本；不修改任何生产文件、
  脚本、文档、compose 或迁移。
- 不在仓库根目录创建真实 ``.env``；需要验证 ``.env`` 行为时使用临时副本。
- 涉及密钥/密码的断言只做比较，绝不把值写入断言消息或测试输出。
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"

HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
DIGEST_RE = re.compile(r"@sha256:([0-9a-fA-F]{64})")

NEW_SCRIPTS = (
    "create-env.sh",
    "verify-certbot-digest.sh",
    "preflight-target.sh",
)
NEW_ARTIFACT_REFS = (
    "scripts/create-env.sh",
    "scripts/verify-certbot-digest.sh",
    "scripts/preflight-target.sh",
    "docs/deployment-checklist.md",
)


def _run(
    args: list[str],
    *,
    cwd: Path = ROOT,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """在指定目录运行命令，捕获 stdout/stderr 以便断言不泄露敏感值。"""
    return subprocess.run(
        args,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def _read(relative: str) -> str:
    """以 UTF-8 读取项目内文件，避免与运行 cwd 耦合。"""
    return (ROOT / relative).read_text(encoding="utf-8")


def _env_values(path: Path) -> dict[str, str]:
    """解析 KEY=VALUE 形式的 .env（跳过注释与空行）。"""
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value
    return values


class TestNewScriptSyntax:
    """三个新增脚本存在，且通过 bash -n 语法检查。"""

    @pytest.mark.parametrize("script", NEW_SCRIPTS)
    def test_script_exists_and_bash_n_passes(self, script: str) -> None:
        script_path = SCRIPTS / script
        assert script_path.is_file(), f"缺少脚本: {script_path}"
        proc = _run(["bash", "-n", str(script_path)])
        assert proc.returncode == 0, f"{script} bash -n 失败: {proc.stderr}"


class TestPreflightLocal:
    """``--local`` 静态模式：退出码、关键 PASS/SKIP、以及绝不读取真实 .env。"""

    LOCAL_REPO_FILES = (
        "docker-compose.yml",
        ".env.example",
        "README.md",
        "docs/deployment-checklist.md",
        "nginx/vault.conf",
        "alembic/versions/0001_initial.py",
        "alembic/versions/0002_hardening.py",
        "scripts/preflight-target.sh",
        "scripts/verify-certbot-digest.sh",
    )

    def _copy_repo_subset(self, dest: Path) -> None:
        """把 --local 所需的仓库文件复制到临时目录，避免触碰真实仓库。"""
        for relative in self.LOCAL_REPO_FILES:
            source = ROOT / relative
            target = dest / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

    def test_local_mode_exit_zero_with_key_pass_and_explicit_skip(
        self, tmp_path: Path
    ) -> None:
        # 仓库根目录若已有真实 .env，则改用临时副本来运行，绝不触碰它。
        if (ROOT / ".env").exists():
            workspace = tmp_path / "repo"
            workspace.mkdir()
            self._copy_repo_subset(workspace)
        else:
            workspace = ROOT

        proc = _run(["sh", "scripts/preflight-target.sh", "--local"], cwd=workspace)
        output = proc.stdout + proc.stderr
        assert proc.returncode == 0, f"--local 非预期退出: {output}"

        for marker in (
            "[PASS] 仓库必需文件齐全",
            "[PASS] .env.example 必备配置项齐全",
            "[PASS] nginx/vault.conf 关键指令齐全",
            "[PASS] README 与部署清单引用齐全",
            "[PASS] 本地静态检查全部通过。",
        ):
            assert marker in output, f"--local 输出缺少关键 PASS: {marker}"

        # 必须明确列出 SKIP，尤其是 .env 核验项。
        assert "[SKIP]" in output, "--local 输出缺少明确 SKIP"
        assert "[SKIP] .env 必填项检查" in output, "未明确 SKIP 真实 .env 核验"
        assert "不读取真实 .env" in output, "SKIP 原因未说明不读取真实 .env"

    def test_local_mode_never_reads_real_env(self, tmp_path: Path) -> None:
        """在临时副本放置带哨兵值的 .env，确认 --local 不会读取/回显它。"""
        workspace = tmp_path / "repo"
        workspace.mkdir()
        self._copy_repo_subset(workspace)

        canary = "QA_CANARY_SECRET_NEVER_PRINT_9f8e7d6c5b4a3210"
        (workspace / ".env").write_text(
            f"SECRET_KEY={canary}\nDOMAIN={canary}.test\n", encoding="utf-8"
        )

        proc = _run(["sh", "scripts/preflight-target.sh", "--local"], cwd=workspace)
        output = proc.stdout + proc.stderr
        assert proc.returncode == 0, f"--local 非预期退出: {output}"
        assert canary not in output, ".env 哨兵值被读取或回显（本地模式不得触碰 .env）"
        assert "[SKIP] .env 必填项检查" in output


class TestCreateEnv:
    """``create-env.sh``：参数校验、拒绝覆盖、生成内容与不泄露密钥。"""

    def test_insufficient_args_exit_2(self) -> None:
        proc = _run(["sh", "scripts/create-env.sh"])
        assert proc.returncode == 2, f"参数不足应退出 2: {proc.stderr}"

    def test_empty_arg_exit_2(self, tmp_path: Path) -> None:
        target = tmp_path / "empty-arg.env"
        proc = _run(["sh", "scripts/create-env.sh", "", "qa@example.test", str(target)])
        assert proc.returncode == 2, f"空参数应退出 2: {proc.stderr}"
        assert not target.exists()

    def test_too_many_args_exit_2(self) -> None:
        proc = _run(
            ["sh", "scripts/create-env.sh", "a.example.test", "a@example.test", "x", "y"]
        )
        assert proc.returncode == 2, f"参数过多应退出 2: {proc.stderr}"

    def test_existing_target_exit_3_without_overwrite(self, tmp_path: Path) -> None:
        target = tmp_path / ".env"
        original = "PREEXISTING=do-not-overwrite\n"
        target.write_text(original, encoding="utf-8")

        proc = _run(
            ["sh", "scripts/create-env.sh", "qa.example.test", "qa@example.test", str(target)]
        )
        assert proc.returncode == 3, f"目标已存在应退出 3: {proc.stderr}"
        assert target.read_text(encoding="utf-8") == original, "已存在的目标文件被覆盖"

    def test_generates_complete_env_and_never_prints_secrets(self, tmp_path: Path) -> None:
        # Arrange
        target = tmp_path / "generated.env"
        domain = "qa-vault.example.test"
        email = "qa@example.test"

        # Act
        proc = _run(["sh", "scripts/create-env.sh", domain, email, str(target)])
        output = proc.stdout + proc.stderr

        # Assert —— 先看退出码，再解析生成结果
        assert proc.returncode == 0, f"生成失败: {output}"
        assert target.is_file(), "未生成目标 .env"

        generated_lines = target.read_text(encoding="utf-8").splitlines()
        template_lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
        assert len(generated_lines) == len(template_lines), (
            "生成文件行数与 .env.example 不一致"
        )

        values = _env_values(target)
        secret_key = values["SECRET_KEY"]
        pg_password = values["POSTGRES_PASSWORD"]
        redis_password = values["REDIS_PASSWORD"]

        assert re.fullmatch(r"[0-9a-f]{64}", secret_key), "SECRET_KEY 非 64 位小写 hex"
        assert re.fullmatch(r"[0-9a-f]{48}", pg_password), "PG 密码非 48 位小写 hex"
        assert re.fullmatch(r"[0-9a-f]{48}", redis_password), "Redis 密码非 48 位小写 hex"
        assert pg_password != redis_password, "PG 与 Redis 密码不应相同"

        assert pg_password in values["DB_URL"], "DB_URL 未内嵌同值 POSTGRES_PASSWORD"
        assert redis_password in values["REDIS_URL"], "REDIS_URL 未内嵌同值 REDIS_PASSWORD"
        assert values["DOMAIN"] == domain, "DOMAIN 未被替换"
        assert values["CERTBOT_EMAIL"] == email, "CERTBOT_EMAIL 未被替换"

        # 二次生成应得到不同的随机值（随机性冒烟检查）
        second = tmp_path / "generated-second.env"
        proc2 = _run(["sh", "scripts/create-env.sh", domain, email, str(second)])
        assert proc2.returncode == 0
        assert _env_values(second)["SECRET_KEY"] != secret_key

        # 绝不回显任何生成值（断言消息中不出现具体值）
        for sensitive in (secret_key, pg_password, redis_password, values["DB_URL"], values["REDIS_URL"]):
            assert sensitive not in output, "脚本输出泄露了生成的密钥/密码/URL"

        # 临时 .env 不落在项目根目录
        assert not (ROOT / target.name).exists(), "临时 .env 落入项目根目录"
        assert target.parent != ROOT


class TestVerifyCertbotDigest:
    """``verify-certbot-digest.sh``：SKIP 分支与三处 digest 静态一致性。"""

    def test_buildx_unavailable_prints_skip_and_exit_zero(self, tmp_path: Path) -> None:
        env = os.environ.copy()
        if shutil.which("docker") is None:
            # 真·无 docker：保持原环境，覆盖题设场景。
            pass
        else:
            # 用桩强制 buildx 不可用，确定性覆盖同一 SKIP 分支。
            stub_dir = tmp_path / "bin"
            stub_dir.mkdir(parents=True)
            stub = stub_dir / "docker"
            stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            stub.chmod(0o755)
            env["PATH"] = f"{stub_dir}{os.pathsep}{env.get('PATH', '')}"

        proc = _run(["sh", "scripts/verify-certbot-digest.sh"], env=env)
        assert proc.returncode == 0, f"SKIP 分支应 exit 0: {proc.stderr}"
        assert "compose 中 certbot digest 格式正确" in proc.stdout
        assert (
            "SKIP: docker buildx unavailable; manual verification required" in proc.stdout
        ), "无 buildx 时未打印明确 SKIP"

    def test_digest_format_and_cross_file_consistency(self) -> None:
        def digests_of(relative: str) -> set[str]:
            return {d.lower() for d in DIGEST_RE.findall(_read(relative))}

        compose = digests_of("docker-compose.yml")
        readme = digests_of("README.md")
        checklist = digests_of("docs/deployment-checklist.md")

        assert compose, "docker-compose.yml 缺少 @sha256:<64hex>"
        assert readme, "README.md 缺少 @sha56 格式的 digest"
        assert checklist, "部署清单缺少 @sha256 格式的 digest"

        all_digests = compose | readme | checklist
        assert all(HEX64.fullmatch(d) for d in all_digests), "存在非 64 位 hex 的 digest"

        # 三处必须指向同一个 digest，避免任一处出现过期/错误值。
        assert len(all_digests) == 1, (
            f"compose / README / 清单的 digest 不一致（共 {len(all_digests)} 个不同值）"
        )


class TestChecklistDoc:
    """部署清单文档的版本证据、1.2 节措辞与签核表覆盖。

    版本证据以 ``git rev-parse HEAD`` 的提交 SHA 为主，sha256sum 仅为可选补充，
    不得反过来以文件哈希替代提交 SHA（防止文档回退到旧口径）。
    """

    CHECKLIST = "docs/deployment-checklist.md"

    def _version_evidence_block(self) -> str:
        """返回生成 deploy-version.txt 的命令块（版本证据段）。"""
        text = _read(self.CHECKLIST)
        code_blocks = re.findall(r"```(?:bash|sh)?\n(.*?)```", text, re.S)
        assert code_blocks, "清单中未找到可执行命令块"
        blocks = [b for b in code_blocks if "deploy-version.txt" in b]
        assert blocks, "缺少生成 deploy-version.txt 的命令块"
        return blocks[0]

    @staticmethod
    def _prose(text: str) -> str:
        """去掉所有代码块，只保留说明性正文，避免命令文本干扰措辞断言。"""
        return re.sub(r"```(?:bash|sh)?\n.*?```", "", text, flags=re.S)

    def test_git_commit_sha_is_primary_version_evidence(self) -> None:
        """版本证据以 git 提交 SHA 为主，且不再声称项目无 Git 仓库。"""
        text = _read(self.CHECKLIST)
        assert "无 Git 仓库" not in text, "文档仍声称项目无 Git 仓库"

        block = self._version_evidence_block()
        for cmd in (
            "git rev-parse HEAD",
            "git rev-parse --short HEAD",
            "git status --short",
            "git remote -v",
        ):
            assert cmd in block, f"版本证据段缺少主证据命令: {cmd}"

        prose = self._prose(text)
        assert "版本证据以 `git rev-parse HEAD` 的提交 SHA 为准" in prose, (
            "正文未声明版本证据以 git rev-parse HEAD 提交 SHA 为准"
        )
        assert "GitHub Actions 的目标 commit 对应" in prose, (
            "正文未要求版本证据与 GitHub Actions 目标 commit 对应"
        )
        assert "无输出即干净" in prose, "正文未说明 git status --short 无输出即干净"

    def test_deploy_version_file_has_commit_short_status_remote(self) -> None:
        """deploy-version.txt 通过 heredoc 写入 commit/short/status/remote 四行。"""
        block = self._version_evidence_block()
        heredoc = re.search(r"cat > deploy-version\.txt <<EOF\n(.*?)\nEOF", block, re.S)
        assert heredoc, "deploy-version.txt 未通过 heredoc 写入"
        payload = heredoc.group(1)

        for label, cmd in (
            ("commit:", "$(git rev-parse HEAD)"),
            ("short:", "$(git rev-parse --short HEAD)"),
            ("status:", "$(git status --short)"),
            ("remote:", "$(git remote get-url origin)"),
        ):
            assert label in payload, f"deploy-version.txt 缺少字段: {label}"
            assert cmd in payload, f"字段 {label} 未取值自命令: {cmd}"

        text = _read(self.CHECKLIST)
        assert "https://github.com/hsj503/Password-Safe.git" in text, (
            "文档未标注远端来源 https://github.com/hsj503/Password-Safe.git"
        )

    def test_sha256sum_is_only_optional_supplement(self) -> None:
        """sha256sum 仅以 >> 追加、位于“可选补充”标注之后，不得替代提交 SHA。"""
        block = self._version_evidence_block()
        sha_lines = [ln for ln in block.splitlines() if "sha256sum" in ln]
        assert sha_lines, "缺少 sha256sum 可选补充命令"
        assert all(">> deploy-version.txt" in ln for ln in sha_lines), (
            "sha256sum 应仅以 >> 追加，不得作为主证据覆盖版本文件"
        )
        optional_marker = re.search(r"#\s*可选补充", block)
        assert optional_marker, "sha256sum 未标注为可选补充"
        assert optional_marker.start() < block.index("sha256sum"), (
            "sha256sum 命令未置于‘可选补充’标注之后"
        )

        prose = self._prose(_read(self.CHECKLIST))
        assert "文件哈希命令仅为可选补充，不能替代提交 SHA" in prose, (
            "正文未声明文件哈希仅为可选补充、不能替代提交 SHA"
        )

    def test_local_section_does_not_claim_env_verification(self) -> None:
        text = _read(self.CHECKLIST)
        match = re.search(r"(### 1\.2[^\n]*\n.*?)(?=\n### 1\.3|\Z)", text, re.S)
        assert match, "未找到 1.2 节"
        section = match.group(1)

        assert "不读取" in section, "1.2 节标题/正文未声明不读取 .env"
        assert "由默认目标机模式" in section, "真实 .env 核验未交给默认目标机模式"
        assert "不做此项" in section, "1.2 节未明确 --local 不做真实 .env 核验"

    def test_signoff_table_covers_all_deployment_gates(self) -> None:
        text = _read(self.CHECKLIST)
        assert "## 8." in text, "缺少放行签核表章节"
        signoff = text.split("## 8.", 1)[1]
        for keyword in ("certbot", "GIN", "nginx -t", "413", "CI", "回滚"):
            assert keyword in signoff, f"签核表未覆盖: {keyword}"


class TestReadmeReferences:
    """README 引用全部四个新增产物。"""

    def test_readme_references_all_new_artifacts(self) -> None:
        text = _read("README.md")
        for reference in NEW_ARTIFACT_REFS:
            assert reference in text, f"README 未引用新增产物: {reference}"
