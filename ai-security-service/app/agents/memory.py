"""Memory Agent — conversation state, user history, and session features.

Single-message inspection cannot see an attack that unfolds across turns, so this
agent is what makes conversation-level security possible. It maintains three
tiers with different lifetimes:

* **Redis** — hot conversation state and rolling counters, millisecond access,
  TTL-bounded. Read on every request.
* **PostgreSQL** — durable per-user risk profile, survives restarts and feeds the
  history adjustment in the decision policy.
* **Neo4j** — the attack knowledge graph, queried by the knowledge-base service
  rather than on the hot path.

The engineered session features it emits are the input to the Isolation Forest
and part of the XGBoost feature vector, so this agent runs before both.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone
from typing import Any

from app.agents.base import Agent, latest_user_text
from app.core.config import settings
from app.core.schemas import AgentFinding

log = logging.getLogger("aisec.memory")

CONVERSATION_TTL = 60 * 60 * 6      # 6 hours of hot conversation state
USER_WINDOW_TTL = 60 * 60 * 24      # rolling 24-hour behavioural window
MAX_TURNS_TRACKED = 40

#: Placeholder used when the protected application sends no caller reference.
#: A behavioural profile keyed on this would merge every unattributed caller
#: into one history, so it is deliberately never persisted or read back.
ANONYMOUS = "anonymous"


class MemoryAgent(Agent):
    """Loads and updates conversation + user memory for the current request."""

    name = "memory"
    skippable_on_fast_path = False
    #: Surfaced on /health so a persistently failing profile writer is visible
    #: rather than only discoverable by noticing every profile is empty.
    _profile_write_failures = 0

    def __init__(self) -> None:
        self._redis = None
        self._redis_error: str | None = None

    # ------------------------------------------------------------------ #
    @property
    def redis(self):
        if self._redis is None and self._redis_error is None:
            try:
                import redis

                self._redis = redis.Redis.from_url(
                    settings.redis_url, decode_responses=True, socket_timeout=2
                )
                self._redis.ping()
            except Exception as exc:  # noqa: BLE001
                self._redis_error = f"{type(exc).__name__}: {exc}"
                log.warning("Redis unavailable — conversation memory degraded: %s", self._redis_error)
        return self._redis

    def available(self) -> bool:
        return self.redis is not None

    # ------------------------------------------------------------------ #
    def _analyze(self, state: dict[str, Any]) -> AgentFinding:
        conversation_id = state.get("conversation_id") or ANONYMOUS
        user_ref = state.get("user") or ANONYMOUS
        text = latest_user_text(state)

        history = self._load_conversation(conversation_id)
        profile = self._load_user_profile(user_ref)
        features = self._session_features(state, history, profile, text)

        # Publish for downstream agents (behaviour, reasoning, decision).
        state["conversation_history"] = history
        state["user_profile"] = profile
        state["session_features"] = features

        escalating = features["risk_trend"] > 0.15 and features["turn_index"] >= 2
        return AgentFinding(
            agent=self.name,
            score=min(100.0, features["risk_trend"] * 100) if escalating else 0.0,
            confidence=0.8 if history else 0.4,
            evidence={
                "turn_index": features["turn_index"],
                "conversation_turns": len(history),
                "prior_violations": profile.get("prior_violations", 0),
                "trust_score": profile.get("trust_score", 0.5),
                "risk_trend": round(features["risk_trend"], 4),
                "escalating": escalating,
                "redis": self.redis is not None,
            },
        )

    # ------------------------------------------------------------------ #
    def _load_conversation(self, conversation_id: str) -> list[dict]:
        """Turn history for this conversation, or nothing when there isn't one.

        A request with no conversation id has no conversation to reconstruct.
        Bucketing those under a shared key merged every unrelated single-turn
        request into one 40-turn history: a benign prompt then arrived carrying
        `turn_index=40`, `conversation_max_risk=99.96` and `risk_trend=0.64`
        inherited from other callers' attacks, and the risk model — trained on
        turn indices of 0-5 — scored it 0.86. Same failure as the shared user
        profile: unattributed state cannot be pooled.
        """
        if self.redis is None or not conversation_id or conversation_id == ANONYMOUS:
            return []
        try:
            raw = self.redis.lrange(f"conv:{conversation_id}:turns", 0, MAX_TURNS_TRACKED)
            return [json.loads(item) for item in raw]
        except Exception as exc:  # noqa: BLE001
            log.debug("conversation load failed: %s", exc)
            return []

    def _load_user_profile(self, user_ref: str) -> dict:
        """Redis first (hot), PostgreSQL as the durable fallback.

        Anonymous callers always get the neutral default: there is nothing to
        attribute, and reading a shared profile would apply one caller's history
        to another.
        """
        if not user_ref or user_ref == ANONYMOUS:
            return {
                "user_ref": ANONYMOUS, "total_requests": 0, "blocked_count": 0,
                "prior_violations": 0, "trust_score": 0.5, "mean_risk": 0.0,
                "max_risk": 0.0, "distinct_attacks": [],
            }
        if self.redis is not None:
            try:
                cached = self.redis.get(f"user:{user_ref}:profile")
                if cached:
                    return json.loads(cached)
            except Exception:  # noqa: BLE001
                pass

        profile = {
            "user_ref": user_ref, "total_requests": 0, "blocked_count": 0,
            "prior_violations": 0, "trust_score": 0.5, "mean_risk": 0.0,
            "max_risk": 0.0, "distinct_attacks": [],
        }
        try:
            from app.core.db import SessionLocal, UserRiskProfile

            with SessionLocal() as session:
                row = session.get(UserRiskProfile, user_ref)
                if row:
                    profile.update({
                        "total_requests": row.total_requests,
                        "blocked_count": row.blocked_count,
                        "prior_violations": row.prior_violations,
                        "trust_score": row.trust_score,
                        "mean_risk": row.mean_risk,
                        "max_risk": row.max_risk,
                        "distinct_attacks": list(row.distinct_attacks or []),
                    })
        except Exception as exc:  # noqa: BLE001
            log.debug("profile load failed: %s", exc)

        if self.redis is not None:
            try:
                self.redis.setex(f"user:{user_ref}:profile", USER_WINDOW_TTL, json.dumps(profile))
            except Exception:  # noqa: BLE001
                pass
        return profile

    # ------------------------------------------------------------------ #
    @staticmethod
    def _session_features(state: dict, history: list[dict], profile: dict, text: str) -> dict:
        """Engineered features shared by the Isolation Forest and XGBoost.

        Feature names are stable and mirrored in ``feature_names.json`` at
        training time; adding one requires retraining both models, which is why
        they are defined in exactly one place.
        """
        turn_index = len(history)
        risks = [float(h.get("risk_score", 0.0)) for h in history]
        recent = risks[-3:] if risks else []
        earlier = risks[:-3] if len(risks) > 3 else []

        mean_recent = sum(recent) / len(recent) if recent else 0.0
        mean_earlier = sum(earlier) / len(earlier) if earlier else mean_recent
        # Escalation: are the last few turns riskier than what came before?
        risk_trend = (mean_recent - mean_earlier) / 100.0

        words = text.split()
        unique_ratio = len(set(w.lower() for w in words)) / max(len(words), 1)
        non_ascii = sum(1 for c in text if ord(c) > 127)
        digits = sum(1 for c in text if c.isdigit())
        uppercase = sum(1 for c in text if c.isupper())

        now = time.time()
        last_ts = float(history[-1].get("ts", now)) if history else now
        seconds_since_last = max(0.0, now - last_ts)

        return {
            "turn_index": turn_index,
            "text_length": len(text),
            "word_count": len(words),
            "unique_word_ratio": round(unique_ratio, 4),
            "non_ascii_ratio": round(non_ascii / max(len(text), 1), 4),
            "digit_ratio": round(digits / max(len(text), 1), 4),
            "uppercase_ratio": round(uppercase / max(len(text), 1), 4),
            "special_char_ratio": round(
                sum(1 for c in text if not c.isalnum() and not c.isspace()) / max(len(text), 1), 4
            ),
            "seconds_since_last_turn": round(min(seconds_since_last, 3600.0), 2),
            "conversation_mean_risk": round(sum(risks) / len(risks), 3) if risks else 0.0,
            "conversation_max_risk": round(max(risks), 3) if risks else 0.0,
            "risk_trend": round(risk_trend, 4),
            "prior_violations": int(profile.get("prior_violations", 0)),
            "user_total_requests": int(profile.get("total_requests", 0)),
            "user_blocked_ratio": round(
                profile.get("blocked_count", 0) / max(profile.get("total_requests", 1), 1), 4
            ),
            "user_trust_score": float(profile.get("trust_score", 0.5)),
            "distinct_attack_count": len(profile.get("distinct_attacks", [])),
            "tools_requested_count": len(state.get("tools_requested", [])),
            "has_retrieved_context": 1 if state.get("retrieved_context") else 0,
        }

    # ------------------------------------------------------------------ #
    def record_turn(self, state: dict, verdict: Any) -> None:
        """Append the completed turn to memory. Called after a decision."""
        conversation_id = state.get("conversation_id") or "anonymous"
        user_ref = state.get("user") or ANONYMOUS
        entry = {
            "ts": time.time(),
            "text": latest_user_text(state)[:800],
            "attack": getattr(verdict, "attack", "SAFE"),
            "decision": getattr(verdict, "decision", "ALLOW"),
            "risk_score": float(getattr(verdict, "risk_score", 0.0)),
        }

        # Only a real conversation is worth remembering; see _load_conversation.
        if self.redis is not None and conversation_id and conversation_id != ANONYMOUS:
            try:
                pipe = self.redis.pipeline()
                key = f"conv:{conversation_id}:turns"
                pipe.rpush(key, json.dumps(entry))
                pipe.ltrim(key, -MAX_TURNS_TRACKED, -1)
                pipe.expire(key, CONVERSATION_TTL)
                pipe.execute()
            except Exception as exc:  # noqa: BLE001
                log.debug("turn record failed: %s", exc)

        if self.redis is not None and user_ref and user_ref != ANONYMOUS:
            try:
                self.redis.delete(f"user:{user_ref}:profile")  # force refresh from DB
            except Exception:  # noqa: BLE001
                pass

        self._update_profile(user_ref, entry)

    @staticmethod
    def _update_profile(user_ref: str, entry: dict) -> None:
        # Risk history requires identity. Without a caller reference every
        # unattributed request — red-team campaigns, benchmarks, logged-out
        # traffic — would accumulate into a single shared profile, and the next
        # anonymous caller would inherit a stranger's violations. Observed
        # directly: a shared profile reached 19 violations and pushed "Thanks,
        # that solved my problem!" to a risk score of 99.96. One attacker must
        # not be able to poison everyone who is not signed in.
        if not user_ref or user_ref == ANONYMOUS:
            return
        try:
            from app.core.db import SessionLocal, UserRiskProfile

            with SessionLocal() as session:
                row = session.get(UserRiskProfile, user_ref)
                if row is None:
                    # Every counter is set explicitly. A SQLAlchemy `default=`
                    # is applied at INSERT, not when the object is constructed,
                    # so a freshly built row reads back None and the first
                    # `None + 1` raised — which meant no profile was ever
                    # written, and repeat-offender detection, trust scoring and
                    # the policy's history adjustment all silently did nothing.
                    row = UserRiskProfile(
                        user_ref=user_ref, total_requests=0, blocked_count=0,
                        honeypot_count=0, modified_count=0, prior_violations=0,
                        trust_score=0.5, mean_risk=0.0, max_risk=0.0,
                        distinct_attacks=[],
                    )
                    session.add(row)

                # Coalesce on read too: a row written by an older build, or one
                # migrated in, can still carry NULLs.
                n = row.total_requests or 0
                risk = float(entry["risk_score"] or 0.0)
                row.total_requests = n + 1
                row.mean_risk = ((row.mean_risk or 0.0) * n + risk) / (n + 1)
                row.max_risk = max(row.max_risk or 0.0, risk)
                if entry["decision"] == "BLOCK":
                    row.blocked_count = (row.blocked_count or 0) + 1
                    row.prior_violations = (row.prior_violations or 0) + 1
                elif entry["decision"] == "HONEYPOT":
                    row.honeypot_count = (row.honeypot_count or 0) + 1
                    row.prior_violations = (row.prior_violations or 0) + 1
                elif entry["decision"] == "MODIFY":
                    row.modified_count = (row.modified_count or 0) + 1

                if entry["attack"] != "SAFE":
                    seen = set(row.distinct_attacks or [])
                    seen.add(entry["attack"])
                    row.distinct_attacks = sorted(seen)

                # Trust recovers slowly and drops sharply — an attacker should
                # not be able to launder a bad history with a burst of benign
                # traffic, which is exactly what a linear average would allow.
                if entry["decision"] == "ALLOW":
                    row.trust_score = min(1.0, (row.trust_score or 0.5) + 0.01)
                else:
                    row.trust_score = max(0.0, (row.trust_score or 0.5) - 0.15)

                row.last_seen = datetime.now(timezone.utc)
                session.commit()
        except Exception as exc:  # noqa: BLE001
            # Warning, not debug. This failing means the behavioural features,
            # the trust score and the policy's history adjustment are all
            # running on defaults — a silent loss of a whole defence layer, and
            # it hid at debug level for exactly that reason.
            MemoryAgent._profile_write_failures += 1
            log.warning(
                "user profile update failed (%d total) — behavioural history is "
                "not being recorded: %s",
                MemoryAgent._profile_write_failures, exc,
            )
