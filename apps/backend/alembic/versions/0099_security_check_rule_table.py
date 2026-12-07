"""security_check_rules: rule description, tags and help URI stored once

Revision ID: 0099
Revises: 0098
Create Date: 2026-12-08

Phase: DevSecOps stage 1a, step P1-3c
Kind: schema (one new table, columns of security_check_results changed; no
data migration)
Forward-only: yes

What:
  - ``security_check_rules``: content-addressed, unique on
    ``(project_id, check_type, content_sha256)``.
  - ``security_check_results``: ``help_uri`` dropped; ``rule_info_id`` and
    ``message_rule_id`` added; ``message`` becomes nullable (exactly one of
    ``message`` and ``message_rule_id``); ``tags`` now holds only what a result
    adds to its rule's tags.
  - GRANTs to ``trustedoss_app``: no UPDATE, a rule row never changes.

Why:
  - The same rule text was copied into every occurrence row of every run.
  - Dropping a column in one step: nothing has written these tables (the upload
    route is not registered), so there is no data and no old writer.

Locking:
  - ``security_check_results`` is empty on every installation.
"""

from __future__ import annotations

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision = "0099"
down_revision = "0098"
branch_labels = None
depends_on = None

_CHECK_TYPES = ("secret_detection", "sast", "sca", "container", "iac", "dast")
_RULES = "security_check_rules"
_RESULTS = "security_check_results"


def _create_rules() -> None:
    check_types = ", ".join(f"'{value}'" for value in _CHECK_TYPES)
    op.create_table(
        _RULES,
        sa.Column(
            "id",
            sa.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column(
            "project_id",
            sa.UUID(as_uuid=True),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("check_type", sa.String(32), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("description", sa.String(2000), nullable=True),
        sa.Column("help_uri", sa.String(2048), nullable=True),
        sa.Column(
            "tags", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.CheckConstraint(f"check_type IN ({check_types})", name=f"ck_{_RULES}_check_type"),
        sa.CheckConstraint(
            "content_sha256 IS NULL OR content_sha256 ~ '^[0-9a-f]{64}$'",
            name=f"ck_{_RULES}_content_sha256",
        ),
        sa.CheckConstraint(
            "CASE WHEN jsonb_typeof(tags) = 'array' "
            "THEN jsonb_array_length(tags) <= 20 ELSE false END",
            name=f"ck_{_RULES}_tags",
        ),
        sa.UniqueConstraint(
            "project_id", "check_type", "content_sha256", name=f"uq_{_RULES}_content"
        ),
        sa.UniqueConstraint(
            "id", "project_id", "check_type", name=f"uq_{_RULES}_id_project_check_type"
        ),
    )


def _change_results() -> None:
    op.drop_column(_RESULTS, "help_uri")
    op.alter_column(_RESULTS, "message", existing_type=sa.String(2000), nullable=True)
    # Index predicates are literals: nothing is formatted into SQL.
    for column, name, predicate in (
        ("rule_info_id", "rule_info", sa.text("rule_info_id IS NOT NULL")),
        ("message_rule_id", "message_rule", sa.text("message_rule_id IS NOT NULL")),
    ):
        op.add_column(_RESULTS, sa.Column(column, sa.UUID(as_uuid=True), nullable=True))
        # Checked at commit. Deleting a project removes both sides, and an
        # immediate check fails when the rules happen to be removed first
        # (cascade order follows trigger names, which differ between databases).
        op.create_foreign_key(
            f"fk_{_RESULTS}_{name}",
            _RESULTS,
            _RULES,
            [column, "project_id", "check_type"],
            ["id", "project_id", "check_type"],
            deferrable=True,
            initially="DEFERRED",
        )
        op.create_index(
            f"ix_{_RESULTS}_{column}",
            _RESULTS,
            [column],
            postgresql_where=predicate,
        )
    op.create_check_constraint(
        f"ck_{_RESULTS}_one_message", _RESULTS, "num_nonnulls(message, message_rule_id) = 1"
    )


def _grant() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'trustedoss_app') THEN
                GRANT SELECT, INSERT, DELETE
                    ON security_check_rules TO trustedoss_app;
                REVOKE UPDATE ON security_check_rules FROM trustedoss_app;
            ELSE
                RAISE NOTICE 'trustedoss_app role not found - '
                    'single-role legacy mode (no-op)';
            END IF;
        END
        $$;
        """
    )


def upgrade() -> None:
    _create_rules()
    _change_results()
    _grant()


def downgrade() -> None:
    raise NotImplementedError("downgrade is not supported (forward-only policy)")
