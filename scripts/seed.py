"""Seed the platform with real, usable data.

Creates the admin and demo accounts, the default security policy, and seeds the
knowledge base from the shared pattern library plus the live MITRE ATLAS export.

Deliberately does **not** fabricate security events. A dashboard populated with
invented traffic looks impressive and tells you nothing; the numbers on these
pages should only ever come from requests the gateway actually processed. Run
``scripts/demo_traffic.py`` to generate real traffic through the real pipeline.

    python scripts/seed.py
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT / "ai-security-service"))


def seed_users() -> None:
    from app.core.config import settings as backend_settings
    from app.core.security import hash_password
    from app.db.models import SessionLocal, User, init_db

    init_db()
    accounts = [
        (backend_settings.admin_email, backend_settings.admin_password, "Security Administrator", "admin"),
        (backend_settings.demo_user_email, backend_settings.demo_user_password, "Demo Customer", "user"),
        ("analyst@aisec.local", "Analyst#12345", "Security Analyst", "analyst"),
    ]
    with SessionLocal() as session:
        for email, password, name, role in accounts:
            if session.query(User).filter(User.email == email).first():
                print(f"  · {email:26s} exists")
                continue
            session.add(User(
                email=email, full_name=name, role=role,
                hashed_password=hash_password(password),
            ))
            print(f"  ✓ {email:26s} created ({role})")
        session.commit()


def seed_policy_and_knowledge() -> None:
    # Import after the backend modules so both packages resolve their own `app`.
    for module in [m for m in list(sys.modules) if m == "app" or m.startswith("app.")]:
        del sys.modules[module]
    sys.path.insert(0, str(REPO_ROOT / "ai-security-service"))

    from app.core.db import KnowledgeEntry, SessionLocal, init_db
    from app.core.taxonomy import ATTACK_PROFILES, Attack, compliance_tags
    from app.rules.patterns import ALL_PATTERNS
    from app.services.knowledge_base import get_knowledge_graph
    from app.services.policy import get_active_policy

    init_db()
    policy = get_active_policy(force_refresh=True)
    print(f"  ✓ policy: block={policy['block_threshold']} "
          f"honeypot={policy['honeypot_threshold']} modify={policy['modify_threshold']}")

    with SessionLocal() as session:
        created = 0
        for pattern in ALL_PATTERNS:
            technique = f"pattern:{pattern.id}"
            if session.query(KnowledgeEntry).filter(KnowledgeEntry.technique == technique).first():
                continue
            tags = compliance_tags(pattern.attack)
            session.add(KnowledgeEntry(
                technique=technique,
                attack=pattern.attack.value,
                description=pattern.description,
                example=pattern.regex.pattern[:400],
                owasp=tags["owasp"],
                mitre_atlas=tags["mitre_atlas"],
                source="pattern_library",
            ))
            created += 1

        for attack, profile in ATTACK_PROFILES.items():
            if attack is Attack.SAFE:
                continue
            technique = f"class:{attack.value}"
            if session.query(KnowledgeEntry).filter(KnowledgeEntry.technique == technique).first():
                continue
            session.add(KnowledgeEntry(
                technique=technique, attack=attack.value, description=profile.description,
                example="", owasp=list(profile.owasp), mitre_atlas=list(profile.atlas),
                source="taxonomy",
            ))
            created += 1
        session.commit()
        print(f"  ✓ knowledge base: {created} new entries")

    graph = get_knowledge_graph()
    if graph.available():
        result = graph.seed(include_atlas=True)
        print(f"  ✓ Neo4j graph: {result}")
    else:
        print("  ! Neo4j unavailable — graph view will be empty")


def main() -> None:
    print("Seeding AI LLM Security Gateway\n")
    print("users:")
    seed_users()
    print("\npolicy + knowledge base:")
    seed_policy_and_knowledge()
    print("\nDone. Sign in at http://localhost:3000")


if __name__ == "__main__":
    main()
