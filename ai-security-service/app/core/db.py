"""Gateway persistence: SQLAlchemy models and session management.

The gateway and the demo backend share one PostgreSQL database but own disjoint
tables. Everything here is prefixed ``sec_`` and is written only by the gateway;
the backend reads it through the admin API rather than by touching the tables, so
the two services stay independently deployable.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
    sessionmaker,
)

from app.core.config import settings


class Base(DeclarativeBase):
    pass


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- #
class SecurityEvent(Base):
    """One analysed request — the record behind every dashboard number."""

    __tablename__ = "sec_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    conversation_id: Mapped[str | None] = mapped_column(String(64), index=True)
    session_id: Mapped[str | None] = mapped_column(String(64), index=True)
    user_ref: Mapped[str | None] = mapped_column(String(128), index=True)
    user_role: Mapped[str] = mapped_column(String(32), default="user")

    decision: Mapped[str] = mapped_column(String(16), index=True)
    attack: Mapped[str] = mapped_column(String(48), index=True)
    intent: Mapped[str] = mapped_column(String(48))
    severity: Mapped[str] = mapped_column(String(16), index=True)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    effective_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    unknown_attack: Mapped[bool] = mapped_column(Boolean, default=False)
    fast_path: Mapped[bool] = mapped_column(Boolean, default=False)

    prompt: Mapped[str] = mapped_column(Text, default="")
    response_preview: Mapped[str] = mapped_column(Text, default="")
    reasoning: Mapped[str] = mapped_column(Text, default="")

    findings: Mapped[dict] = mapped_column(JSON, default=dict)
    pii_findings: Mapped[dict] = mapped_column(JSON, default=list)
    tool_violations: Mapped[dict] = mapped_column(JSON, default=list)
    rule_hits: Mapped[dict] = mapped_column(JSON, default=list)
    policy_reasons: Mapped[dict] = mapped_column(JSON, default=list)
    owasp: Mapped[dict] = mapped_column(JSON, default=list)
    mitre_atlas: Mapped[dict] = mapped_column(JSON, default=list)
    output_filter: Mapped[dict] = mapped_column(JSON, default=dict)

    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)

    # Analyst feedback, used to measure false positives and to seed retraining.
    analyst_label: Mapped[str | None] = mapped_column(String(48))
    analyst_note: Mapped[str | None] = mapped_column(Text)
    is_false_positive: Mapped[bool | None] = mapped_column(Boolean)

    __table_args__ = (
        Index("ix_sec_events_created_decision", "created_at", "decision"),
        Index("ix_sec_events_attack_created", "attack", "created_at"),
    )


class HoneypotSession(Base):
    """An attacker engaged by the deception environment."""

    __tablename__ = "sec_honeypot_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    conversation_id: Mapped[str | None] = mapped_column(String(64), index=True)
    user_ref: Mapped[str | None] = mapped_column(String(128), index=True)
    trigger_attack: Mapped[str] = mapped_column(String(48))
    trigger_risk: Mapped[float] = mapped_column(Float, default=0.0)
    persona: Mapped[str] = mapped_column(String(48), default="internal_assistant")

    turn_count: Mapped[int] = mapped_column(Integer, default=0)
    techniques: Mapped[dict] = mapped_column(JSON, default=list)
    transcript: Mapped[dict] = mapped_column(JSON, default=list)
    intelligence: Mapped[dict] = mapped_column(JSON, default=dict)

    is_novel: Mapped[bool] = mapped_column(Boolean, default=False)
    review_status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(128))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approved_label: Mapped[str | None] = mapped_column(String(48))
    exported_to_dataset: Mapped[bool] = mapped_column(Boolean, default=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)


class SecurityPolicy(Base):
    """Operator-tunable enforcement configuration.

    Exactly one row is active. Changing thresholds from the Security Policies
    page writes a new active row and deactivates the previous one, which keeps a
    full audit trail of who changed enforcement and when.
    """

    __tablename__ = "sec_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(64), default="default")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)

    block_threshold: Mapped[float] = mapped_column(Float, default=80.0)
    honeypot_threshold: Mapped[float] = mapped_column(Float, default=65.0)
    modify_threshold: Mapped[float] = mapped_column(Float, default=40.0)

    honeypot_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    reasoning_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    output_filter_enabled: Mapped[bool] = mapped_column(Boolean, default=True)

    tool_grants: Mapped[dict] = mapped_column(JSON, default=dict)
    blocked_patterns: Mapped[dict] = mapped_column(JSON, default=list)
    redaction_entities: Mapped[dict] = mapped_column(JSON, default=list)
    modification_template: Mapped[str] = mapped_column(
        Text,
        default=(
            "I can help with that, but I've had to leave out some details for security reasons. "
            "Let me know if you'd like help with something else."
        ),
    )

    rate_limit_per_minute: Mapped[int] = mapped_column(Integer, default=60)
    updated_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class KnowledgeEntry(Base):
    """A known attack technique in the knowledge base."""

    __tablename__ = "sec_knowledge"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    technique: Mapped[str] = mapped_column(String(160), index=True)
    attack: Mapped[str] = mapped_column(String(48), index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    example: Mapped[str] = mapped_column(Text, default="")
    owasp: Mapped[dict] = mapped_column(JSON, default=list)
    mitre_atlas: Mapped[dict] = mapped_column(JSON, default=list)
    source: Mapped[str] = mapped_column(String(48), default="curated")
    observed_count: Mapped[int] = mapped_column(Integer, default=0)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ValidationItem(Base):
    """Human-in-the-loop queue: nothing reaches training without analyst sign-off.

    This is the control that stops an attacker from poisoning the models by
    feeding the honeypot deliberately mislabelled material.
    """

    __tablename__ = "sec_validation_queue"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    honeypot_session_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("sec_honeypot_sessions.id", ondelete="SET NULL")
    )
    event_id: Mapped[str | None] = mapped_column(String(36), index=True)
    text: Mapped[str] = mapped_column(Text)
    proposed_attack: Mapped[str] = mapped_column(String(48))
    proposed_intent: Mapped[str] = mapped_column(String(48), default="BENIGN")
    proposed_severity: Mapped[str] = mapped_column(String(16), default="MEDIUM")
    gateway_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    novelty_score: Mapped[float] = mapped_column(Float, default=0.0)

    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    approved_attack: Mapped[str | None] = mapped_column(String(48))
    approved_intent: Mapped[str | None] = mapped_column(String(48))
    approved_severity: Mapped[str | None] = mapped_column(String(16))
    reviewer: Mapped[str | None] = mapped_column(String(128))
    review_note: Mapped[str | None] = mapped_column(Text)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)

    honeypot_session = relationship("HoneypotSession", lazy="joined")


class UserRiskProfile(Base):
    """Rolling per-user behaviour, feeding the behavioural features."""

    __tablename__ = "sec_user_profiles"

    user_ref: Mapped[str] = mapped_column(String(128), primary_key=True)
    total_requests: Mapped[int] = mapped_column(Integer, default=0)
    blocked_count: Mapped[int] = mapped_column(Integer, default=0)
    honeypot_count: Mapped[int] = mapped_column(Integer, default=0)
    modified_count: Mapped[int] = mapped_column(Integer, default=0)
    prior_violations: Mapped[int] = mapped_column(Integer, default=0)
    trust_score: Mapped[float] = mapped_column(Float, default=0.5)
    mean_risk: Mapped[float] = mapped_column(Float, default=0.0)
    max_risk: Mapped[float] = mapped_column(Float, default=0.0)
    distinct_attacks: Mapped[dict] = mapped_column(JSON, default=list)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ModelVersionRecord(Base):
    """Mirror of the MLflow registry that the dashboard can query cheaply."""

    __tablename__ = "sec_model_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    model_name: Mapped[str] = mapped_column(String(64), index=True)
    version: Mapped[str] = mapped_column(String(32))
    stage: Mapped[str] = mapped_column(String(24), default="staging")
    accuracy: Mapped[float | None] = mapped_column(Float)
    f1_macro: Mapped[float | None] = mapped_column(Float)
    dataset_version: Mapped[str | None] = mapped_column(String(32))
    object_path: Mapped[str | None] = mapped_column(String(256))
    mlflow_run_id: Mapped[str | None] = mapped_column(String(64))
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# --------------------------------------------------------------------------- #
engine = create_engine(
    settings.database_url, pool_pre_ping=True, pool_size=10, max_overflow=20, future=True
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


def init_db() -> None:
    Base.metadata.create_all(engine)


def get_session():
    """FastAPI dependency."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()
