"""Pydantic 请求 / 响应模型。"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

USERNAME_PATTERN = r"^[A-Za-z0-9_.-]{3,64}$"
IMPORT_MODES = ("dedupe", "overwrite", "append")


def _check_bcrypt_bytes(password: str) -> str:
    # bcrypt 只处理前 72 字节，超长会导致不同密码被截断为同一哈希
    if len(password.encode("utf-8")) > 72:
        raise ValueError("登录密码的 UTF-8 长度不能超过 72 字节")
    return password


def _clean_tags(tags: list[str]) -> list[str]:
    cleaned: list[str] = []
    for raw in tags:
        tag = str(raw).strip().lstrip("#").strip()[:32]
        if tag and tag not in cleaned:
            cleaned.append(tag)
    return cleaned[:20]


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=USERNAME_PATTERN)
    password: str = Field(min_length=8, max_length=72)
    master_password: str = Field(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def validate_password_bytes(cls, value: str) -> str:
        return _check_bcrypt_bytes(value)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=72)
    remember: bool = False

    @field_validator("password")
    @classmethod
    def validate_password_bytes(cls, value: str) -> str:
        return _check_bcrypt_bytes(value)


class UnlockRequest(BaseModel):
    master_password: str = Field(min_length=1, max_length=128)


class StepUpRequest(BaseModel):
    master_password: str = Field(min_length=1, max_length=128)


class StepUpResponse(BaseModel):
    step_up_until: datetime


class ChangeMasterPasswordRequest(BaseModel):
    current_master_password: str = Field(min_length=1, max_length=128)
    new_master_password: str = Field(min_length=8, max_length=128)


class ChangeMasterPasswordResponse(BaseModel):
    job_id: str


class ChangeMasterPasswordProgress(BaseModel):
    status: Literal["running", "done", "failed"]
    done: int
    total: int
    message: str = ""


class EntryCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    username: str = Field(default="", max_length=200)
    password: str = Field(min_length=1, max_length=512)
    url: str = Field(default="", max_length=500)
    notes: str = Field(default="", max_length=5000)
    tags: list[str] = Field(default_factory=list)

    @field_validator("tags")
    @classmethod
    def clean_tags(cls, value: list[str]) -> list[str]:
        return _clean_tags(value)


class EntryUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=1, max_length=200)
    username: str | None = Field(default=None, max_length=200)
    password: str | None = Field(default=None, min_length=1, max_length=512)
    url: str | None = Field(default=None, max_length=500)
    notes: str | None = Field(default=None, max_length=5000)
    tags: list[str] | None = None

    @field_validator("tags")
    @classmethod
    def clean_tags(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return _clean_tags(value)


class EntryResponse(BaseModel):
    id: int
    title: str
    username: str
    url: str
    notes: str
    tags: list[str]
    created_at: datetime
    updated_at: datetime


class EntryPasswordResponse(BaseModel):
    password: str


class EntryPage(BaseModel):
    """为调用方预留的分页包装；GET /api/entries 仍返回 list 以兼容。"""

    items: list[EntryResponse]
    total: int
    limit: int
    offset: int


class BackupPayload(BaseModel):
    model_config = ConfigDict(extra="allow")

    format: str
    version: int
    data: str
    # P0-2 / P1-4：分批窗口与导入模式，旧备份省略这些字段即可。
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=5_000, ge=1, le=5_000)
    mode: Literal["dedupe", "overwrite", "append"] = "dedupe"


class ImportResponse(BaseModel):
    imported: int
    skipped: int
    updated: int
    next_offset: int | None = None


class AuditLogResponse(BaseModel):
    id: int
    user_id: int | None
    action: str
    ip: str | None
    created_at: datetime


class AuditPage(BaseModel):
    items: list[AuditLogResponse]
    total: int
    limit: int
    offset: int
