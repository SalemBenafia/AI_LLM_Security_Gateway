"""Seed the platform with real, usable data.

Creates the admin, analyst and demo accounts, the default security policy, and
seeds the knowledge base from the shared pattern library plus the live MITRE
ATLAS export. Idempotent: every step checks before it writes, so re-running it
is always safe.

Deliberately does **not** fabricate security events. A dashboard populated with
invented traffic looks impressive and tells you nothing; the numbers on those
pages should only ever come from requests the gateway actually processed. Pass
``--traffic`` to fill them with real requests driven through the real pipeline
(that is ``scripts/demo_traffic.py``, which needs the stack to be up).

Two execution contexts, detected automatically:

* **From a checkout** — the backend and the gateway both provide a top-level
  package called ``app``, so each phase runs in its own interpreter with only
  its own service on ``sys.path``. Manipulating ``sys.modules`` in-process to
  swap between two same-named packages works until it silently doesn't.
* **Inside a container** — only one service exists there, so its phase runs
  in-process. This is what ``make seed`` uses, one container at a time:
  ``docker compose exec backend python /app/scripts/seed.py --phase users``.

    python scripts/seed.py                    # both phases, from a checkout
    python scripts/seed.py --traffic          # ... plus real traffic afterwards
    python scripts/seed.py --phase users      # a single phase (container-friendly)
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SERVICE_DIRS = {"users": REPO_ROOT / "backend", "security": REPO_ROOT / "ai-security-service"}

# Injected into both phases. Compose brings postgres up with a healthcheck, but
# `make seed` can still land while the database is finishing recovery, and a
# connection refused there looks exactly like a misconfiguration to a first-time
# user. Waiting turns that into a five-second pause.
WAIT_FOR_DB = r"""
import time


def wait_for_db(engine, attempts=30, delay=2.0):
    from sqlalchemy import text

    last = None
    for attempt in range(1, attempts + 1):
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            return
        except Exception as exc:  # noqa: BLE001
            last = exc
            if attempt == 1:
                print("  . waiting for postgres ...", flush=True)
            time.sleep(delay)
    raise SystemExit(f"  ! postgres unreachable after {attempts} attempts: {last}")
"""

SEED_USERS = WAIT_FOR_DB + r"""
from app.core.config import settings
from app.core.security import hash_password
from app.db.models import SessionLocal, User, engine, init_db

wait_for_db(engine)
init_db()
print("  + schema ready: app_users, app_conversations, app_messages")

# One account per role, so the reviewer can see what each role is allowed to do
# without creating anything by hand. The passwords come from .env.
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
    print(f"  = {session.query(User).count()} accounts total")
"""

SEED_SECURITY = WAIT_FOR_DB + r"""
from app.core.db import KnowledgeEntry, SessionLocal, engine, init_db
from app.core.taxonomy import ATTACK_PROFILES, Attack, compliance_tags
from app.rules.patterns import ALL_PATTERNS
from app.services.knowledge_base import get_knowledge_graph
from app.services.policy import get_active_policy

wait_for_db(engine)
init_db()
print("  + schema ready: sec_* tables")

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
    print(f"  = {session.query(KnowledgeEntry).count()} knowledge entries total")

graph = get_knowledge_graph()
if graph.available():
    print(f"  + neo4j graph: {graph.seed(include_atlas=True)}")
else:
    # Not fatal. Everything except the graph view works without Neo4j.
    print("  ! neo4j unavailable - the graph view will be empty")
"""

PHASES = {"users": ("users + accounts", SEED_USERS),
          "security": ("policy + knowledge base", SEED_SECURITY)}


def run_subprocess(label: str, service_dir: Path, code: str) -> bool:
    """Run a phase in a child interpreter that only sees one service."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(service_dir)  # exactly one `app` package on the path
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=str(service_dir), env=env,
        capture_output=True, text=True, check=False,
    )
    print(result.stdout.rstrip() or "  (no output)")
    if result.returncode != 0:
        print(f"  FAILED:\n{result.stderr[-1500:]}")
        return False
    return True


def run_in_process(label: str, code: str) -> bool:
    """Run a phase here — the container case, where only one service exists."""
    try:
        # exec of a constant defined in this file — the same code the subprocess
        # path runs, kept in one place rather than duplicated as a function.
        exec(compile(code, f"<seed:{label}>", "exec"), {"__name__": "__seed__"})  # noqa: S102
    except ModuleNotFoundError as exc:
        print(f"  FAILED: {exc}.\n"
              f"  This phase belongs to the other service — run it in that container.")
        return False
    except SystemExit as exc:
        print(f"  FAILED: {exc}")
        return False
    except Exception as exc:  # noqa: BLE001
        print(f"  FAILED: {type(exc).__name__}: {exc}")
        return False
    return True


def run_phase(phase: str) -> bool:
    label, code = PHASES[phase]
    print(f"\n{label}:")
    service_dir = SERVICE_DIRS[phase]
    if service_dir.is_dir():
        return run_subprocess(label, service_dir, code)
    return run_in_process(label, code)


def run_traffic(backend_url: str) -> bool:
    """Populate the dashboards the only honest way: real requests."""
    script = REPO_ROOT / "scripts" / "demo_traffic.py"
    if not script.is_file():
        print(f"  ! {script} not found")
        return False
    print("\nreal traffic through the live pipeline:")
    traffic = subprocess.run([sys.executable, str(script), "--backend", backend_url], check=False)
    return traffic.returncode == 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--phase", choices=["all", *PHASES], default="all",
                        help="which phase to run (default: all)")
    parser.add_argument("--traffic", action="store_true",
                        help="afterwards, drive real traffic so the dashboards have data")
    parser.add_argument("--backend-url", default=os.getenv("BACKEND_URL", "http://127.0.0.1:8000"),
                        help="backend base URL used by --traffic")
    args = parser.parse_args()

    print("Seeding AI LLM Security Gateway")
    ok = True
    for phase in (list(PHASES) if args.phase == "all" else [args.phase]):
        # `and ok` last: a failing phase must not stop the ones after it, since
        # they seed different databases and are independently useful.
        ok = run_phase(phase) and ok

    if args.traffic and ok:
        ok = run_traffic(args.backend_url) and ok

    if ok:
        print("\nDone. Sign in at http://localhost:3000 with admin@aisec.dev / Admin#12345")
    else:
        print("\nCompleted with errors — see above.")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
