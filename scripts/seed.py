#!/usr/bin/env python3
"""Idempotent seed script creating a demo tenant, ADMIN user, and SHA-256 API key."""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone

import psycopg2
from argon2 import PasswordHasher
from dotenv import load_dotenv

DEMO_TENANT_NAME = "GuardURL Demo SOC"
DEMO_TENANT_SLUG = "demo-soc"
DEMO_TENANT_TIER = "pro"
DEMO_SCOPES = ["scan:read", "scan:write", "feedback:write"]
DEMO_RATE_LIMIT_RPM = 600


def _require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def main() -> int:
    load_dotenv(override=False)

    conn = psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "127.0.0.1"),
        port=int(os.getenv("POSTGRES_PORT", "5434")),
        dbname=_require_env("POSTGRES_DB"),
        user=_require_env("POSTGRES_USER"),
        password=_require_env("POSTGRES_PASSWORD"),
    )

    admin_email = os.getenv("SEED_ADMIN_EMAIL", "admin@demo-soc.guardurl.local")
    raw_password = os.getenv("SEED_ADMIN_PASSWORD") or secrets.token_urlsafe(24)
    raw_api_key = os.getenv("SEED_API_KEY") or f"gurl_live_{secrets.token_urlsafe(32)}"

    ph = PasswordHasher()
    password_hash = ph.hash(raw_password)
    key_hash = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()
    key_prefix = raw_api_key[:14]

    created_user = False
    created_key = False

    try:
        with conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO tenants (name, slug, plan_tier, is_active)
                    VALUES (%s, %s, %s, true)
                    ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name
                    RETURNING id;
                    """,
                    (DEMO_TENANT_NAME, DEMO_TENANT_SLUG, DEMO_TENANT_TIER),
                )
                tenant_row = cur.fetchone()
                if tenant_row is None:
                    raise RuntimeError("Failed to upsert demo tenant")
                tenant_id = str(tenant_row[0])

                # Set session tenant context to align with PostgreSQL RLS policies
                cur.execute("SELECT set_config('app.tenant_id', %s, true);", (tenant_id,))

                cur.execute(
                    """
                    INSERT INTO users (tenant_id, email, password_hash, role)
                    VALUES (%s, %s, %s, 'ADMIN')
                    ON CONFLICT (tenant_id, email) DO NOTHING
                    RETURNING id;
                    """,
                    (tenant_id, admin_email, password_hash),
                )
                inserted_user = cur.fetchone()
                if inserted_user is not None:
                    user_id = str(inserted_user[0])
                    created_user = True
                else:
                    cur.execute(
                        "SELECT id FROM users WHERE tenant_id = %s AND email = %s;",
                        (tenant_id, admin_email),
                    )
                    existing_user = cur.fetchone()
                    if existing_user is None:
                        raise RuntimeError("Failed to load existing demo ADMIN user")
                    user_id = str(existing_user[0])

                cur.execute(
                    """
                    SELECT key_prefix
                    FROM api_keys
                    WHERE tenant_id = %s AND revoked_at IS NULL
                    LIMIT 1;
                    """,
                    (tenant_id,),
                )
                existing_key = cur.fetchone()
                if existing_key is None:
                    expires_at = datetime.now(timezone.utc) + timedelta(days=90)
                    cur.execute(
                        """
                        INSERT INTO api_keys (
                            tenant_id,
                            key_prefix,
                            key_hash,
                            scopes,
                            rate_limit_rpm,
                            expires_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s);
                        """,
                        (
                            tenant_id,
                            key_prefix,
                            key_hash,
                            DEMO_SCOPES,
                            DEMO_RATE_LIMIT_RPM,
                            expires_at,
                        ),
                    )
                    created_key = True
                else:
                    key_prefix = str(existing_key[0])
    finally:
        conn.close()

    print(f"[seed] Tenant ready: slug={DEMO_TENANT_SLUG} id={tenant_id}")
    if created_user:
        print(f"[seed] Created ADMIN user: email={admin_email} id={user_id}")
        if not os.getenv("SEED_ADMIN_PASSWORD"):
            print(f"[seed] Generated ADMIN password (save now, shown once): {raw_password}")
    else:
        print(f"[seed] ADMIN user already exists: email={admin_email} id={user_id}")

    if created_key:
        print(f"[seed] Created API key (prefix={key_prefix}; raw key shown ONCE, never stored):")
        print(f"       {raw_api_key}")
    else:
        print(f"[seed] Active API key already exists (prefix={key_prefix}); skipping creation.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
