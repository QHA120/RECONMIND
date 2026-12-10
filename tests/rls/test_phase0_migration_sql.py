from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MIGRATION = ROOT / "supabase/migrations/202612100001_phase0_orgs_memberships_projects.sql"
ROLLBACK = (
    ROOT / "supabase/migrations/rollbacks/202612100001_phase0_orgs_memberships_projects_down.sql"
)

PHASE0_TABLES = (
    "organizations",
    "memberships",
    "projects",
    "subscriptions",
    "usage_counters",
    "audit_log",
)


def test_phase0_migration_and_rollback_exist() -> None:
    assert MIGRATION.is_file()
    assert ROLLBACK.is_file()


def test_every_phase0_table_has_org_scope_and_forced_rls() -> None:
    sql = MIGRATION.read_text(encoding="utf-8")

    for table in PHASE0_TABLES:
        assert f"CREATE TABLE public.{table}" in sql
        assert f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;" in sql
        assert f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY;" in sql

        if table != "organizations":
            table_block = re.search(
                rf"CREATE TABLE public\.{table}\s*\((.*?)\);",
                sql,
                flags=re.DOTALL,
            )
            assert table_block is not None
            assert re.search(
                r"\borg_id\s+UUID\s+(?:PRIMARY KEY|NOT NULL)\b",
                table_block.group(1),
            )


def test_phase0_migration_has_no_service_role_bypasses_and_reversible_rollback() -> None:
    sql = MIGRATION.read_text(encoding="utf-8")
    rollback_sql = ROLLBACK.read_text(encoding="utf-8")

    assert "GRANT ALL" not in sql
    assert "TO service_role" not in sql
    assert "SECURITY DEFINER" in sql
    assert "SET search_path = pg_catalog, public" in sql

    for table in PHASE0_TABLES:
        assert f"DROP TABLE IF EXISTS public.{table} CASCADE;" in rollback_sql
