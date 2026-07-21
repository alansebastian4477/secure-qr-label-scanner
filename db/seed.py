"""
seed.py — SecureLabel bootstrap script.

Creates the first organization, admin, and courier so the API is testable.
Prints the org's raw API key ONCE — it is stored only as a bcrypt hash.
Run once:  python -m db.seed
"""

import secrets

from api.auth import hash_secret
from db.models import Organization, SessionLocal, User, UserRole, init_db


def seed():
    init_db()
    session = SessionLocal()
    try:
        if session.query(Organization).first():
            print("[SecureLabel] Already seeded — aborting to avoid duplicates.")
            return

        raw_api_key = secrets.token_urlsafe(32)
        org = Organization(name="DemoWarehouse", api_key_hash=hash_secret(raw_api_key))
        session.add(org)
        session.flush()

        admin = User(org_id=org.id, role=UserRole.admin,
                     username="admin1", password_hash=hash_secret("admin_pass_change_me"))
        courier = User(org_id=org.id, role=UserRole.courier,
                       username="courier1", password_hash=hash_secret("courier_pass_change_me"))
        session.add_all([admin, courier])
        session.commit()

        print("=" * 60)
        print("[SecureLabel] Seed complete.")
        print(f"  Organization : DemoWarehouse")
        print(f"  ORG API KEY  : {raw_api_key}")
        print(f"  ^ SAVE THIS NOW — it is shown once and stored only hashed.")
        print(f"  Admin login  : admin1 / admin_pass_change_me")
        print(f"  Courier login: courier1 / courier_pass_change_me")
        print("=" * 60)
    finally:
        session.close()


if __name__ == "__main__":
    seed()
