"""Async CLI for idempotent Neon Postgres schema setup and admin account management."""

import argparse
import asyncio
import getpass
import sys

from app.config import get_settings
from app.db import db
from app.security import hash_password


async def cmd_init_db(_args) -> None:
    ok = await db.connect_with_retries(attempts=3, backoff_seconds=1.0)
    await db.close()
    if not ok:
        print(f"Error connecting to Postgres: {db.last_error}", file=sys.stderr)
        sys.exit(1)
    print("Neon Postgres schema initialized (idempotent).")


async def cmd_create_admin(args) -> None:
    ok = await db.connect_with_retries(attempts=3, backoff_seconds=1.0)
    if not ok or not db.pool:
        print(f"Error connecting to Postgres: {db.last_error}", file=sys.stderr)
        sys.exit(1)

    email = args.email.strip().lower()
    password = args.password or getpass.getpass("Admin password: ")
    if len(password) < 8:
        await db.close()
        print("Error: password must be at least 8 characters.", file=sys.stderr)
        sys.exit(1)

    try:
        async with db.pool.acquire() as conn:
            existing = await conn.fetchrow("SELECT id FROM users WHERE email = $1;", email)
            if existing:
                if args.update:
                    await conn.execute(
                        "UPDATE users SET password_hash = $2 WHERE email = $1;",
                        email,
                        hash_password(password),
                    )
                    print(f"Updated password for admin user '{email}'.")
                else:
                    print(f"Admin user '{email}' already exists (use --update to rotate password).")
                return
            await conn.execute(
                "INSERT INTO users (email, password_hash) VALUES ($1, $2);",
                email,
                hash_password(password),
            )
            print(f"Created admin user '{email}'.")
    finally:
        await db.close()


async def cmd_seed(_args) -> None:
    settings = get_settings()
    if not settings.admin_password:
        print("Error: set ADMIN_PASSWORD in environment before running seed.", file=sys.stderr)
        sys.exit(1)
    ok = await db.connect_with_retries(attempts=3, backoff_seconds=1.0)
    if not ok:
        print(f"Error connecting to Postgres: {db.last_error}", file=sys.stderr)
        sys.exit(1)
    try:
        created = await db.seed_admin_if_empty(settings.admin_email, settings.admin_password)
        print(f"Seed complete (admin_created={created}).")
    finally:
        await db.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="SpyHosting Render + Neon CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Create Postgres tables if missing")

    admin_p = sub.add_parser("create-admin", help="Create or update an admin account")
    admin_p.add_argument("--email", required=True, help="Admin email address")
    admin_p.add_argument("--password", default="", help="Admin password (prompts if omitted)")
    admin_p.add_argument("--update", action="store_true", help="Update password if account exists")

    sub.add_parser("seed", help="Idempotently seed admin account from environment variables")

    args = parser.parse_args()
    if args.command == "init-db":
        asyncio.run(cmd_init_db(args))
    elif args.command == "create-admin":
        asyncio.run(cmd_create_admin(args))
    elif args.command == "seed":
        asyncio.run(cmd_seed(args))


if __name__ == "__main__":
    main()
