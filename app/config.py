"""应用配置：所有安全阈值集中在此，并由 .env.example 暴露。"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """从环境变量 / .env 读取的强类型配置。"""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Password Vault"
    environment: str = "production"

    secret_key: str = "dev-only-change-me"
    db_url: str = "postgresql+asyncpg://vault:vault@localhost:5432/vault"
    redis_url: str = "redis://localhost:6379/0"

    access_token_expire_minutes: int = 30
    unlock_token_expire_minutes: int = 15
    remember_me_days: int = 7
    cookie_name: str = "vault_token"
    cookie_secure: bool = True

    pbkdf2_iterations: int = 200_000
    bcrypt_rounds: int = 12

    max_failed_logins: int = 5
    lockout_minutes: int = 15
    allow_registration: bool = False

    # P0-1：Uvicorn 仅信任 Nginx 所在网段转发的代理头。
    forwarded_allow_ips: str = "172.28.0.0/16"

    # P0-2 / P0-3：导入上限与审计保留期。
    max_import_bytes: int = 64 * 1024 * 1024
    max_import_entries: int = 5_000
    audit_retention_days: int = 180
    audit_cleanup_interval_hours: int = 24

    # P1-2 / P1-3：绝对会话上限、step-up 窗口、重加密批次。
    absolute_session_hours: int = 12
    absolute_remember_session_hours: int = 168
    stepup_window_minutes: int = 5
    reencrypt_batch_size: int = 200
    mcp_job_ttl_seconds: int = 3_600

    @property
    def unlock_ttl_seconds(self) -> int:
        return self.unlock_token_expire_minutes * 60

    @property
    def remember_ttl_seconds(self) -> int:
        return self.remember_me_days * 24 * 3600

    @property
    def absolute_session_seconds(self) -> int:
        return self.absolute_session_hours * 3600

    @property
    def absolute_remember_session_seconds(self) -> int:
        return self.absolute_remember_session_hours * 3600

    @property
    def stepup_window_seconds(self) -> int:
        return self.stepup_window_minutes * 60

    @property
    def audit_retention_seconds(self) -> int:
        return self.audit_retention_days * 24 * 3600

    @property
    def is_development(self) -> bool:
        return self.environment.lower() in {"dev", "development", "local"}


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
