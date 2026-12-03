"""
Secure Local Staging Test Runner for Cyclops.

Prompts once for the Mumbai staging PostgreSQL password via getpass, constructs a
connection string with psycopg.conninfo.make_conninfo() (never URI-encoded),
verifies connectivity, and runs:
1. Migration 007 staging ingestion test
2. All 16 PostgreSQL staging integration tests
3. Local backend regression suite (excluding test_document_scanner.py)

Usage:
    python backend/scripts/run_staging_tests.py
    python backend/scripts/run_staging_tests.py --ingestion-only
"""
import argparse
import getpass
import os
import sys

import psycopg
from psycopg.conninfo import make_conninfo
import pytest

STAGING_PROJECT_REF = "ngybfxzrfdmbipsqkbwp"
STAGING_HOST = "aws-1-ap-south-1.pooler.supabase.com"
STAGING_PORT = 5432
STAGING_DBNAME = "postgres"
STAGING_USER = f"postgres.{STAGING_PROJECT_REF}"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Cyclops Mumbai staging PostgreSQL tests.")
    parser.add_argument(
        "--ingestion-only",
        action="store_true",
        help="Run only test_gmail_ingestion_migration_007_integrity_retention_and_rls.",
    )
    args = parser.parse_args()

    password = getpass.getpass(f"Staging password for {STAGING_USER}: ")
    if not password:
        print("Aborted: empty password.", file=sys.stderr)
        return 1

    conninfo = make_conninfo(
        host=STAGING_HOST,
        port=STAGING_PORT,
        dbname=STAGING_DBNAME,
        user=STAGING_USER,
        password=password,
        sslmode="require",
        connect_timeout=10,
    )
    del password

    try:
        with psycopg.connect(conninfo) as conn:
            conn.close()
    except Exception as exc:
        print(f"Database connection failed: {type(exc).__name__}", file=sys.stderr)
        return 1

    print(f"DATABASE CONNECTION SUCCESSFUL ({STAGING_HOST}:{STAGING_PORT}/{STAGING_DBNAME})", flush=True)
    os.environ["SENTINEL_STAGING_DATABASE_URL"] = conninfo
    os.environ["ENVIRONMENT"] = "staging"

    if args.ingestion_only:
        return pytest.main([
            "backend/tests/test_postgres_staging_integration.py",
            "-k",
            "test_gmail_ingestion_migration_007_integrity_retention_and_rls",
            "-v",
            "--tb=short",
        ])

    print("\n=== Step 1/3: Migration 007 Staging Ingestion Test ===", flush=True)
    rc = pytest.main([
        "backend/tests/test_postgres_staging_integration.py",
        "-k",
        "test_gmail_ingestion_migration_007_integrity_retention_and_rls",
        "-v",
        "--tb=short",
    ])
    if rc != 0:
        return rc

    print("\n=== Step 2/3: All 16 PostgreSQL Staging Integration Tests ===", flush=True)
    rc = pytest.main([
        "backend/tests/test_postgres_staging_integration.py",
        "-v",
        "--tb=short",
    ])
    if rc != 0:
        return rc

    print("\n=== Step 3/3: Local Backend Regression Suite ===", flush=True)
    return pytest.main([
        "backend/tests/",
        "--ignore=backend/tests/test_document_scanner.py",
        "--ignore=backend/tests/test_postgres_staging_integration.py",
        "-v",
        "--tb=short",
    ])


if __name__ == "__main__":
    raise SystemExit(main())
