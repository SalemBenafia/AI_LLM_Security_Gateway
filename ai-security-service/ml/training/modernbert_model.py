"""Multi-task ModernBERT: one encoder, four heads.

The brief calls for attack, intent, severity and confidence predictions. Training
four separate transformers would cost four times the VRAM and four forward passes
per request — unacceptable in a gateway that sits in the request path. A single
shared encoder with four lightweight heads gives all four outputs from one pass,
and the tasks are correlated enough that sharing acts as regularisation.

Head design:

* ``attack``     10-way — which attack class (SAFE included)
* ``intent``      9-way — what the user is trying to achieve
* ``severity``    5-way — operator-facing impact grade
* ``confidence``  scalar in (0,1) — how reliable the evidence is

The confidence head is trained against the *labeller's* confidence, not against
correctness. That makes it a genuine epistemic signal: rows the weak-supervision
pipeline was unsure about teach the model to be unsure too, which is what the
Risk Decision Engine needs when deciding whether to escalate to the reasoning
agent or straight to a decision.
"""

from __future__ import annotations

import torch
import torch.nn as nn
from transformers import AutoConfig, AutoModel
from transformers.modeling_outputs import ModelOutput
from dataclasses import dataclass


@dataclass
class MultiTaskOutput(ModelOutput):
    loss: torch.Tensor | None = None
    attack_logits: torch.Tensor | None = None
    intent_logits: torch.Tensor | None = None
    severity_logits: torch.Tensor | None = None
    confidence: torch.Tensor | None = None


class ClassifierHead(nn.Module):
    """Pooled representation → class logits."""

    def __init__(self, hidden: int, out: int, dropout: float = 0.1):
        super().__init__()
        self.dense = nn.Linear(hidden, hidden)
        self.act = nn.GELU()
        self.norm = nn.LayerNorm(hidden)
        self.dropout = nn.Dropout(dropout)
        self.out = nn.Linear(hidden, out)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        x = self.norm(self.act(self.dense(x)))
        return self.out(self.dropout(x))


class MultiTaskSecurityModel(nn.Module):
    """ModernBERT encoder with attack / intent / severity / confidence heads."""

    def __init__(
        self,
        model_name: str,
        num_attack: int,
        num_intent: int,
        num_severity: int,
        attack_class_weights: torch.Tensor | None = None,
        loss_weights: dict[str, float] | None = None,
        dropout: float = 0.1,
    ):
        super().__init__()
        self.config = AutoConfig.from_pretrained(model_name)
        self.encoder = AutoModel.from_pretrained(model_name)
        hidden = self.config.hidden_size

        self.attack_head = ClassifierHead(hidden, num_attack, dropout)
        self.intent_head = ClassifierHead(hidden, num_intent, dropout)
        self.severity_head = ClassifierHead(hidden, num_severity, dropout)
        self.confidence_head = ClassifierHead(hidden, 1, dropout)

        # Inverse-frequency weighting: TOOL_ABUSE has ~50x fewer rows than SAFE,
        # and without this the model reaches high accuracy by never predicting
        # the tail classes at all — precisely the classes a gateway exists for.
        self.register_buffer(
            "attack_class_weights",
            attack_class_weights if attack_class_weights is not None else torch.ones(num_attack),
        )
        self.loss_weights = loss_weights or {
            "attack": 1.0, "intent": 0.6, "severity": 0.4, "confidence": 0.2,
        }
        # Learned temperature for post-hoc calibration of the attack head.
        self.log_temperature = nn.Parameter(torch.zeros(1), requires_grad=False)

    # -- pooling ---------------------------------------------------------- #
    @staticmethod
    def _mean_pool(hidden_states: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
        """Masked mean pooling.

        ModernBERT has no pretrained [CLS] pooler, and mean pooling over real
        tokens is both stronger and immune to padding-length artefacts.
        """
        mask = attention_mask.unsqueeze(-1).to(hidden_states.dtype)
        summed = (hidden_states * mask).sum(dim=1)
        counts = mask.sum(dim=1).clamp(min=1e-9)
        return summed / counts

    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        attack_labels: torch.Tensor | None = None,
        intent_labels: torch.Tensor | None = None,
        severity_labels: torch.Tensor | None = None,
        confidence_targets: torch.Tensor | None = None,
        **_: object,
    ) -> MultiTaskOutput:
        encoded = self.encoder(input_ids=input_ids, attention_mask=attention_mask)
        pooled = self._mean_pool(encoded.last_hidden_state, attention_mask)

        attack_logits = self.attack_head(pooled)
        intent_logits = self.intent_head(pooled)
        severity_logits = self.severity_head(pooled)
        confidence = torch.sigmoid(self.confidence_head(pooled)).squeeze(-1)

        loss = None
        if attack_labels is not None:
            ce_attack = nn.functional.cross_entropy(
                attack_logits, attack_labels,
                weight=self.attack_class_weights.to(attack_logits.dtype),
                label_smoothing=0.05,
            )
            loss = self.loss_weights["attack"] * ce_attack
            if intent_labels is not None:
                loss = loss + self.loss_weights["intent"] * nn.functional.cross_entropy(
                    intent_logits, intent_labels, label_smoothing=0.05
                )
            if severity_labels is not None:
                loss = loss + self.loss_weights["severity"] * nn.functional.cross_entropy(
                    severity_logits, severity_labels, label_smoothing=0.05
                )
            if confidence_targets is not None:
                loss = loss + self.loss_weights["confidence"] * nn.functional.mse_loss(
                    confidence, confidence_targets.to(confidence.dtype)
                )

        return MultiTaskOutput(
            loss=loss,
            attack_logits=attack_logits,
            intent_logits=intent_logits,
            severity_logits=severity_logits,
            confidence=confidence,
        )

    # -- inference helpers ------------------------------------------------- #
    @property
    def temperature(self) -> torch.Tensor:
        return self.log_temperature.exp()

    def set_temperature(self, value: float) -> None:
        with torch.no_grad():
            self.log_temperature.fill_(float(torch.log(torch.tensor(value))))

    @torch.no_grad()
    def predict(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> dict:
        """Calibrated probabilities for every head."""
        out = self.forward(input_ids=input_ids, attention_mask=attention_mask)
        attack_probs = torch.softmax(out.attack_logits / self.temperature, dim=-1)
        return {
            "attack_probs": attack_probs,
            "intent_probs": torch.softmax(out.intent_logits, dim=-1),
            "severity_probs": torch.softmax(out.severity_logits, dim=-1),
            "confidence": out.confidence,
        }
