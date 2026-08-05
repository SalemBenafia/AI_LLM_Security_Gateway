"""Seed the platform with real, usable data.

Creates the admin and demo accounts, the default security policy, and seeds the
knowledge base from the shared pattern library plus the live MITRE ATLAS export.

Deliberately does **not** fabricate security events. A dashboard populated with
invented traffic looks impressive and tells you nothing; the numbers on those
pages should only ever come from requests the gateway actually processed. Run
``scripts/demo_traffic.py`` to generate real traffic through the real pipeline.

The backend and the gateway both provide a top-level package called ``app``, so
each seeding phase runs in its own interpreter with only its own service on
``sys.path``. Manipulating ``sys.modules`` in-process to swap between two
same-named packages works until it silently doesn't.

    python scripts/seed.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

SEED_USERS = r"""
from app.core.config import settings
from app.core.security import hash_password
from app.db.models import SessionLocal, User, init_db

init_db()
accounts = [
    (settings.admin_email, settings.admin_password, "Security Administrator", "admin"),
    (settings.demo_user_email, settings.demo_user_password, "Demo Customer", "user"),
    ("analyst@aisec.dev", "Analyst#12345", "Security Analyst", "analyst"),
]
with SessionLocal() as session:
    for email, password, name, role in accounts:
        if session.query(User).filter(User.email == email).first():
            print(f"  . {email:26s} exists")
            continue
        session.add(User(email=email, full_name=name, role=role,
                         hashed_password=hash_password(password)))
        print(f"  + {email:26s} created ({role})")
    session.commit()
"""

SEED_SECURITY = r"""
from app.core.db import KnowledgeEntry, SessionLocal, init_db
from app.core.taxonomy import ATTACK_PROFILES, Attack, compliance_tags
from app.rules.patterns import ALL_PATTERNS
from app.services.knowledge_base import get_knowledge_graph
from app.services.policy import get_active_policy

init_db()
policy = get_active_policy(force_refresh=True)
print(f"  + policy: block={policy['block_threshold']} "
      f"honeypot={policy['honeypot_threshold']} modify={policy['modify_threshold']}")

with SessionLocal() as session:
    created = 0
    for pattern in ALL_PATTERNS:
        technique = f"pattern:{pattern.id}"
        if session.query(KnowledgeEntry).filter(KnowledgeEntry.technique == technique).first():
            continue
        tags = compliance_tags(pattern.attack)
        session.add(KnowledgeEntry(
            technique=technique, attack=pattern.attack.value,
            description=pattern.description, example=pattern.regex.pattern[:400],
            owasp=tags["owasp"], mitre_atlas=tags["mitre_atlas"], source="pattern_library",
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
    print(f"  + knowledge base: {created} new entries")

graph = get_knowledge_graph()
if graph.available():
    print(f"  + neo4j graph: {graph.seed(include_atlas=True)}")
else:
    print("  ! neo4j unavailable - graph view will be empty")
"""


def run_phase(name: str, service_dir: Path, code: str) -> bool:
    print(f"\n{name}:")
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(service_dir),
        env={"PYTHONPATH": str(service_dir), "PATH": "/usr/bin:/bin:/usr/local/bin",
             "HOME": "/root"},
        capture_output=True, text=True,
    )
    print(result.stdout.rstrip() or "  (no output)")
    if result.returncode != 0:
        print(f"  FAILED:\n{result.stderr[-1500:]}")
        return False
    return True


def main() -> None:
    print("Seeding AI LLM Security Gateway")
    ok = run_phase("users", REPO_ROOT / "backend", SEED_USERS)
    ok = run_phase("policy + knowledge base", REPO_ROOT / "ai-security-service", SEED_SECURITY) and ok
    print("\nDone." if ok else "\nCompleted with errors — see above.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
