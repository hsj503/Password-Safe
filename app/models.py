"""SQLAlchemy ORM 模型（含 0002 新增列与索引元数据）。"""

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    master_verify: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    master_salt: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # P0-3：首个注册用户 / 存量最小 id 用户为管理员。
    is_admin: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )
    # P1-1：以下两列保留兼容 0001，但已 deprecated，代码不再读写。
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, server_default="0", nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    entries: Mapped[list["Entry"]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )
    sessions: Mapped[list["Session"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class Entry(Base):
    __tablename__ = "entries"
    __table_args__ = (
        Index("idx_entries_user_fingerprint", "user_id", "fingerprint"),
        Index("idx_entries_title_hmac", "user_id", "idx_title"),
        Index("idx_entries_user_hmac", "user_id", "idx_user"),
        Index("idx_entries_url_hmac", "user_id", "idx_url"),
        Index("idx_entries_tags_hmac", "user_id", "idx_tags"),
    )

    # SQLite 只有 INTEGER PRIMARY KEY 自增；PG 保持 BIGINT。
    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer(), "sqlite"), primary_key=True, autoincrement=True
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    title_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    user_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    pass_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    url_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    notes_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    tag_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    # P1-4 / P2-2：非唯一指纹 + 盲索引列，存量 NULL 惰性回填。
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    idx_title: Mapped[str | None] = mapped_column(String(64), nullable=True)
    idx_user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    idx_url: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # 存逗号分隔的多个 64 位标签 HMAC，故用 Text（设计稿 VARCHAR(64) 不足以容纳多标签）。
    idx_tags: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    owner: Mapped[User] = relationship(back_populates="entries")


class Session(Base):
    __tablename__ = "sessions"

    token: Mapped[str] = mapped_column(String(255), primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    # 预留字段：主密钥包裹存储（v2 候选，本轮不启用）。
    key_wrap: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    remember: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    absolute_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    step_up_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped[User] = relationship(back_populates="sessions")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_created_at", "created_at"),
        Index("ix_audit_logs_created_at_action", "created_at", "action"),
    )

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer(), "sqlite"), primary_key=True, autoincrement=True
    )
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    ip: Mapped[str | None] = mapped_column(
        String(45).with_variant(INET(), "postgresql"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
