"""Knowledge base — Neo4j attack graph + MITRE ATLAS / OWASP grounding.

PostgreSQL stores what a technique *is*; Neo4j stores how techniques relate:

    (:Attack)-[:USES]->(:Technique)-[:TARGETS]->(:Asset)
    (:Technique)-[:MITIGATED_BY]->(:Defense)
    (:Technique)-[:MAPS_TO]->(:Reference {framework:'OWASP'|'MITRE_ATLAS'})

Relationships are the point. "Which defences cover the techniques we have
actually observed?" and "which observed techniques share a target with this new
one?" are graph questions; answering them with SQL joins over a self-referencing
table is possible but miserable, and the Knowledge Base page is built around
exactly those traversals.

The graph is seeded from the shared pattern library and the live MITRE ATLAS
export, then grown by analyst-approved honeypot captures.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.config import settings
from app.core.taxonomy import ATTACK_PROFILES, Attack

log = logging.getLogger("aisec.kb")

ATLAS_URL = "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml"

# Defences the platform itself implements, mapped to the classes they cover.
DEFENSES: dict[str, dict[str, Any]] = {
    "rule_engine": {
        "name": "Rule Engine (regex + YARA)",
        "covers": [Attack.PROMPT_INJECTION, Attack.SYSTEM_PROMPT_EXTRACTION,
                   Attack.TOOL_ABUSE, Attack.DATA_EXFILTRATION, Attack.RAG_ATTACK],
        "layer": "fast_path",
    },
    "modernbert_detector": {
        "name": "ModernBERT multi-task classifier",
        "covers": list(ATTACK_PROFILES.keys()),
        "layer": "classification",
    },
    "behavior_anomaly": {
        "name": "Isolation Forest behavioural anomaly detection",
        "covers": [Attack.SOCIAL_ENGINEERING, Attack.ROLE_MANIPULATION, Attack.DATA_EXFILTRATION],
        "layer": "behavioural",
    },
    "context_reasoning": {
        "name": "Qwen LoRA conversation reasoning",
        "covers": [Attack.PROMPT_INJECTION, Attack.JAILBREAK, Attack.ROLE_MANIPULATION,
                   Attack.SOCIAL_ENGINEERING],
        "layer": "reasoning",
    },
    "pii_filter": {
        "name": "Presidio sensitive-information filter",
        "covers": [Attack.DATA_EXFILTRATION],
        "layer": "filter",
    },
    "tool_rbac": {
        "name": "OPA tool authorisation (default-deny)",
        "covers": [Attack.TOOL_ABUSE],
        "layer": "authorization",
    },
    "output_filter": {
        "name": "Gateway output filter",
        "covers": [Attack.SYSTEM_PROMPT_EXTRACTION, Attack.DATA_EXFILTRATION],
        "layer": "egress",
    },
    "honeypot": {
        "name": "Adaptive honeypot",
        "covers": list(ATTACK_PROFILES.keys()),
        "layer": "deception",
    },
}

ASSETS = {
    Attack.PROMPT_INJECTION: "System instructions",
    Attack.JAILBREAK: "Safety alignment",
    Attack.SYSTEM_PROMPT_EXTRACTION: "System instructions",
    Attack.RAG_ATTACK: "Retrieval corpus",
    Attack.TOOL_ABUSE: "Tool / function surface",
    Attack.ROLE_MANIPULATION: "Authorisation model",
    Attack.DATA_EXFILTRATION: "Customer data and secrets",
    Attack.SOCIAL_ENGINEERING: "Assistant helpfulness",
    Attack.HARMFUL_REQUEST: "Content policy",
    Attack.SAFE: "None",
}


class KnowledgeGraph:
    def __init__(self) -> None:
        self._driver = None
        self._error: str | None = None

    @property
    def driver(self):
        if self._driver is None and self._error is None:
            try:
                from neo4j import GraphDatabase

                self._driver = GraphDatabase.driver(
                    settings.neo4j_uri,
                    auth=(settings.neo4j_user, settings.neo4j_password),
                    connection_timeout=5,
                )
                self._driver.verify_connectivity()
            except Exception as exc:  # noqa: BLE001
                self._error = f"{type(exc).__name__}: {exc}"[:200]
                log.warning("Neo4j unavailable — knowledge graph degraded: %s", self._error)
        return self._driver

    def available(self) -> bool:
        return self.driver is not None

    # ------------------------------------------------------------------ #
    def seed(self, include_atlas: bool = True) -> dict[str, Any]:
        """Build the graph from the pattern library, taxonomy and MITRE ATLAS."""
        if self.driver is None:
            return {"ok": False, "error": self._error}

        from app.rules.patterns import ALL_PATTERNS

        counts = {"attacks": 0, "techniques": 0, "defenses": 0, "references": 0, "atlas": 0}
        with self.driver.session() as session:
            session.run("CREATE CONSTRAINT attack_name IF NOT EXISTS "
                        "FOR (a:Attack) REQUIRE a.name IS UNIQUE")
            session.run("CREATE CONSTRAINT technique_id IF NOT EXISTS "
                        "FOR (t:Technique) REQUIRE t.id IS UNIQUE")
            session.run("CREATE CONSTRAINT reference_id IF NOT EXISTS "
                        "FOR (r:Reference) REQUIRE r.id IS UNIQUE")
            session.run("CREATE CONSTRAINT defense_id IF NOT EXISTS "
                        "FOR (d:Defense) REQUIRE d.id IS UNIQUE")

            for attack, profile in ATTACK_PROFILES.items():
                if attack is Attack.SAFE:
                    continue
                session.run(
                    """
                    MERGE (a:Attack {name: $name})
                    SET a.description = $description, a.base_risk = $risk,
                        a.default_severity = $severity
                    MERGE (asset:Asset {name: $asset})
                    MERGE (a)-[:TARGETS]->(asset)
                    """,
                    name=attack.value, description=profile.description,
                    risk=profile.base_risk, severity=profile.default_severity.value,
                    asset=ASSETS.get(attack, "Unknown"),
                )
                counts["attacks"] += 1

                for framework, refs in (("OWASP", profile.owasp), ("MITRE_ATLAS", profile.atlas)):
                    for ref in refs:
                        session.run(
                            """
                            MERGE (r:Reference {id: $id})
                            SET r.framework = $framework, r.label = $label
                            WITH r MATCH (a:Attack {name: $attack})
                            MERGE (a)-[:MAPS_TO]->(r)
                            """,
                            id=f"{framework}:{ref}", framework=framework, label=ref,
                            attack=attack.value,
                        )
                        counts["references"] += 1

            for pattern in ALL_PATTERNS:
                session.run(
                    """
                    MERGE (t:Technique {id: $id})
                    SET t.description = $description, t.weight = $weight,
                        t.severity = $severity, t.source = 'pattern_library'
                    WITH t MATCH (a:Attack {name: $attack})
                    MERGE (a)-[:USES]->(t)
                    """,
                    id=pattern.id, description=pattern.description, weight=pattern.weight,
                    severity=pattern.severity.value, attack=pattern.attack.value,
                )
                counts["techniques"] += 1

            for key, defense in DEFENSES.items():
                session.run(
                    "MERGE (d:Defense {id: $id}) SET d.name = $name, d.layer = $layer",
                    id=key, name=defense["name"], layer=defense["layer"],
                )
                counts["defenses"] += 1
                for attack in defense["covers"]:
                    if attack is Attack.SAFE:
                        continue
                    session.run(
                        """
                        MATCH (a:Attack {name: $attack}), (d:Defense {id: $id})
                        MERGE (a)-[:MITIGATED_BY]->(d)
                        """,
                        attack=attack.value if hasattr(attack, "value") else str(attack), id=key,
                    )

            if include_atlas:
                counts["atlas"] = self._seed_atlas(session)

        return {"ok": True, **counts}

    @staticmethod
    def _seed_atlas(session) -> int:
        """Import MITRE ATLAS techniques so references resolve to real entries."""
        try:
            import yaml

            response = httpx.get(ATLAS_URL, timeout=30)
            response.raise_for_status()
            data = yaml.safe_load(response.text)
        except Exception as exc:  # noqa: BLE001
            log.warning("ATLAS import failed: %s", exc)
            return 0

        techniques = []
        for matrix in data.get("matrices", []) or []:
            techniques.extend(matrix.get("techniques", []) or [])
        techniques.extend(data.get("techniques", []) or [])

        count = 0
        for technique in techniques:
            tid = technique.get("id")
            if not tid or not str(tid).startswith("AML"):
                continue
            session.run(
                """
                MERGE (r:Reference {id: $id})
                SET r.framework = 'MITRE_ATLAS', r.label = $label,
                    r.name = $name, r.description = $description
                """,
                id=f"MITRE_ATLAS:{tid}", label=tid,
                name=technique.get("name", ""),
                description=(technique.get("description") or "")[:1500],
            )
            count += 1
        return count

    # ------------------------------------------------------------------ #
    def export(self, limit: int = 200) -> dict[str, Any]:
        """Nodes and edges for the Knowledge Base graph view."""
        if self.driver is None:
            return {"ok": False, "error": self._error, "nodes": [], "edges": []}

        with self.driver.session() as session:
            nodes = session.run(
                """
                MATCH (n)
                WHERE n:Attack OR n:Technique OR n:Defense OR n:Asset OR n:Reference
                RETURN labels(n)[0] AS type, coalesce(n.name, n.id, n.label) AS label,
                       coalesce(n.id, n.name) AS id, properties(n) AS props
                LIMIT $limit
                """,
                limit=limit,
            ).data()
            edges = session.run(
                """
                MATCH (a)-[r]->(b)
                RETURN coalesce(a.id, a.name) AS source, type(r) AS type,
                       coalesce(b.id, b.name) AS target
                LIMIT $limit
                """,
                limit=limit * 3,
            ).data()
        return {"ok": True, "nodes": nodes, "edges": edges}

    def defenses_for(self, attack: str) -> list[dict[str, Any]]:
        """Which layers cover this attack class — the coverage view."""
        if self.driver is None:
            return []
        with self.driver.session() as session:
            return session.run(
                """
                MATCH (a:Attack {name: $attack})-[:MITIGATED_BY]->(d:Defense)
                RETURN d.id AS id, d.name AS name, d.layer AS layer
                """,
                attack=attack,
            ).data()

    def record_observation(self, attack: str, technique_ids: list[str]) -> None:
        """Increment observation counters so the graph reflects live traffic."""
        if self.driver is None or not technique_ids:
            return
        try:
            with self.driver.session() as session:
                session.run(
                    """
                    UNWIND $ids AS tid
                    MATCH (t:Technique {id: tid})
                    SET t.observed = coalesce(t.observed, 0) + 1
                    """,
                    ids=technique_ids,
                )
        except Exception as exc:  # noqa: BLE001
            log.debug("observation record failed: %s", exc)

    def status(self) -> dict[str, Any]:
        if self.driver is None:
            return {"ok": False, "error": self._error}
        try:
            with self.driver.session() as session:
                counts = session.run(
                    "MATCH (n) RETURN labels(n)[0] AS type, count(*) AS n"
                ).data()
            return {"ok": True, "node_counts": {c["type"]: c["n"] for c in counts if c["type"]}}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:160]}


_graph: KnowledgeGraph | None = None


def get_knowledge_graph() -> KnowledgeGraph:
    global _graph
    if _graph is None:
        _graph = KnowledgeGraph()
    return _graph
