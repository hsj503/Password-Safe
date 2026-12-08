"""v1.1 安全与健壮性加固迁移。

Revision ID: 0002_hardening
Revises: 0001_initial
Create Date: 2026-12-02

不修改 0001 已存在的列 / 类型；所有列变更走 batch_alter_table 以兼容 SQLite dev。
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002_hardening"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_USERS = sa.table(
    "users",
    sa.column("id", sa.Integer()),
    sa.column("is_admin", sa.Boolean()),
)
_SESSIONS = sa.table(
    "sessions",
    sa.column("absolute_expires_at", sa.DateTime(timezone=True)),
    sa.column("expires_at", sa.DateTime(timezone=True)),
)


def _is_postgresql() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def upgrade() -> None:
    """添加管理员标记、指纹/盲索引、会话绝对上限与审计索引。"""
    # ---- users.is_admin + 存量最小 id 用户置管理员 ----
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column(
                "is_admin",
                sa.Boolean(),
                server_default=sa.text("false"),
                nullable=False,
            )
        )
    op.execute(
        _USERS.update()
        .where(_USERS.c.id == sa.select(sa.func.min(_USERS.c.id)).scalar_subquery())
        .values(is_admin=True)
    )

    # ---- entries：指纹 + 四个盲索引列（NULL 惰性回填） ----
    with op.batch_alter_table("entries") as batch_op:
        for column_name in ("fingerprint", "idx_title", "idx_user", "idx_url"):
            batch_op.add_column(sa.Column(column_name, sa.String(length=64), nullable=True))
        # idx_tags 存多个 64 位 HMAC 的逗号分隔串，VARCHAR(64) 无法容纳多标签。
        batch_op.add_column(sa.Column("idx_tags", sa.Text(), nullable=True))

    op.create_index("idx_entries_user_fingerprint", "entries", ["user_id", "fingerprint"])
    op.create_index("idx_entries_title_hmac", "entries", ["user_id", "idx_title"])
    op.create_index("idx_entries_user_hmac", "entries", ["user_id", "idx_user"])
    op.create_index("idx_entries_url_hmac", "entries", ["user_id", "idx_url"])
    op.create_index("idx_entries_tags_hmac", "entries", ["user_id", "idx_tags"])
    if _is_postgresql():
        # 逗号分隔的标签 HMAC 列表用数组 GIN 辅助包含查询；SQLite 用上面的普通索引。
        op.execute(
            "CREATE INDEX idx_entries_tags_hmac_gin ON entries "
            "USING gin (string_to_array(idx_tags, ','))"
        )

    # ---- sessions：绝对到期时间 + step-up 窗口 ----
    with op.batch_alter_table("sessions") as batch_op:
        batch_op.add_column(sa.Column("absolute_expires_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("step_up_until", sa.DateTime(timezone=True), nullable=True))
    op.execute(
        _SESSIONS.update()
        .where(_SESSIONS.c.absolute_expires_at.is_(None))
        .values(absolute_expires_at=_SESSIONS.c.expires_at)
    )
    with op.batch_alter_table("sessions") as batch_op:
        batch_op.alter_column(
            "absolute_expires_at",
            existing_type=sa.DateTime(timezone=True),
            nullable=False,
        )

    # ---- audit_logs：查询索引与保留期清理索引 ----
    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.create_index("ix_audit_logs_created_at", ["created_at"])
        batch_op.create_index("ix_audit_logs_created_at_action", ["created_at", "action"])


def downgrade() -> None:
    """回滚 0002 新增列与索引；不触碰 0001 原始结构。"""
    with op.batch_alter_table("audit_logs") as batch_op:
        batch_op.drop_index("ix_audit_logs_created_at_action")
        batch_op.drop_index("ix_audit_logs_created_at")

    if _is_postgresql():
        op.execute("DROP INDEX IF EXISTS idx_entries_tags_hmac_gin")
    op.drop_index("idx_entries_tags_hmac", table_name="entries")
    op.drop_index("idx_entries_url_hmac", table_name="entries")
    op.drop_index("idx_entries_user_hmac", table_name="entries")
    op.drop_index("idx_entries_title_hmac", table_name="entries")
    op.drop_index("idx_entries_user_fingerprint", table_name="entries")

    with op.batch_alter_table("entries") as batch_op:
        batch_op.drop_column("idx_tags")
        batch_op.drop_column("idx_url")
        batch_op.drop_column("idx_user")
        batch_op.drop_column("idx_title")
        batch_op.drop_column("fingerprint")

    with op.batch_alter_table("sessions") as batch_op:
        batch_op.drop_column("step_up_until")
        batch_op.drop_column("absolute_expires_at")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("is_admin")
