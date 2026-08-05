"""Single owner of every ML artifact the gateway loads.

Four agents consume ModernBERT and two consume Qwen. Loading a copy per agent
would multiply VRAM by six on a single-GPU deployment, so the manager owns one
instance of each and hands out references.

Everything is **lazy and optional**. A model that has not been trained yet, or
whose file is missing, leaves its capability disabled rather than preventing the
gateway from starting — the orchestrator degrades to the remaining agents and the
health endpoint reports exactly which models are live. A security gateway that
refuses to boot because one classifier is missing is worse than one that boots
degraded and says so.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path
from typing import Any

from app.core.config import settings

log = logging.getLogger("aisec.models")


class ModelManager:
    _instance: "ModelManager | None" = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        self._modernbert = None
        self._modernbert_tokenizer = None
        self._modernbert_config: dict = {}
        self._qwen = None
        self._qwen_tokenizer = None
        self._xgboost = None
        self._xgboost_meta: dict = {}
        self._isoforest = None
        self._isoforest_meta: dict = {}
        self._presidio = None
        self._load_errors: dict[str, str] = {}
        self._load_times: dict[str, float] = {}
        self._device = None

    # ---------------------------------------------------------------- #
    @classmethod
    def instance(cls) -> "ModelManager":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    @property
    def device(self):
        if self._device is None:
            import torch

            self._device = torch.device(
                settings.gateway_device if torch.cuda.is_available() else "cpu"
            )
        return self._device

    # ---------------------------------------------------------------- #
    # ModernBERT — detection + intent + severity + confidence
    # ---------------------------------------------------------------- #
    def modernbert(self):
        if self._modernbert is not None or "modernbert" in self._load_errors:
            return self._modernbert
        with self._lock:
            if self._modernbert is not None or "modernbert" in self._load_errors:
                return self._modernbert
            started = time.time()
            try:
                import torch
                from transformers import AutoTokenizer

                from ml.training.modernbert_model import MultiTaskSecurityModel

                path = Path(settings.modernbert_model_path)
                cfg = json.loads((path / "config.json").read_text())
                self._modernbert_config = cfg

                tokenizer = AutoTokenizer.from_pretrained(str(path))
                model = MultiTaskSecurityModel(
                    cfg["base_model"], cfg["num_attack"], cfg["num_intent"], cfg["num_severity"]
                )
                state = torch.load(path / "pytorch_model.bin", map_location="cpu", weights_only=True)
                model.load_state_dict(state)
                model.set_temperature(float(cfg.get("temperature", 1.0)))
                model.eval().to(self.device)
                if self.device.type == "cuda":
                    model.half()

                self._modernbert = model
                self._modernbert_tokenizer = tokenizer
                self._load_times["modernbert"] = time.time() - started
                log.info("ModernBERT loaded in %.1fs", self._load_times["modernbert"])
            except Exception as exc:  # noqa: BLE001
                self._load_errors["modernbert"] = f"{type(exc).__name__}: {exc}"
                log.warning("ModernBERT unavailable — %s", self._load_errors["modernbert"])
        return self._modernbert

    @property
    def modernbert_tokenizer(self):
        self.modernbert()
        return self._modernbert_tokenizer

    @property
    def modernbert_config(self) -> dict:
        self.modernbert()
        return self._modernbert_config

    # ---------------------------------------------------------------- #
    # Qwen 2.5 1.5B + security LoRA — context + threat reasoning
    # ---------------------------------------------------------------- #
    def qwen(self):
        if not settings.enable_reasoning_agent:
            return None
        if self._qwen is not None or "qwen" in self._load_errors:
            return self._qwen
        with self._lock:
            if self._qwen is not None or "qwen" in self._load_errors:
                return self._qwen
            started = time.time()
            try:
                import torch
                from transformers import AutoModelForCausalLM, AutoTokenizer

                base = settings.qwen_base_model
                tokenizer = AutoTokenizer.from_pretrained(base)
                model = AutoModelForCausalLM.from_pretrained(
                    base,
                    dtype=torch.bfloat16 if self.device.type == "cuda" else torch.float32,
                    device_map={"": self.device.index or 0} if self.device.type == "cuda" else None,
                )
                adapter = Path(settings.qwen_lora_path)
                if (adapter / "adapter_config.json").exists():
                    from peft import PeftModel

                    model = PeftModel.from_pretrained(model, str(adapter))
                    # Merging removes the adapter indirection from every forward
                    # pass; the gateway is latency-sensitive and never swaps
                    # adapters at runtime, so there is nothing to lose by it.
                    model = model.merge_and_unload()
                    log.info("Qwen security LoRA merged from %s", adapter)
                else:
                    log.warning("Qwen LoRA not found at %s — using base model", adapter)

                model.eval()
                self._qwen = model
                self._qwen_tokenizer = tokenizer
                self._load_times["qwen"] = time.time() - started
                log.info("Qwen loaded in %.1fs", self._load_times["qwen"])
            except Exception as exc:  # noqa: BLE001
                self._load_errors["qwen"] = f"{type(exc).__name__}: {exc}"
                log.warning("Qwen unavailable — %s", self._load_errors["qwen"])
        return self._qwen

    @property
    def qwen_tokenizer(self):
        self.qwen()
        return self._qwen_tokenizer

    # ---------------------------------------------------------------- #
    # XGBoost risk model
    # ---------------------------------------------------------------- #
    def xgboost(self):
        if self._xgboost is not None or "xgboost" in self._load_errors:
            return self._xgboost
        with self._lock:
            try:
                import joblib

                path = Path(settings.xgboost_model_path)
                self._xgboost = joblib.load(path / "model.joblib")
                self._xgboost_meta = {
                    "feature_names": json.loads((path / "feature_names.json").read_text()),
                    "training_config": json.loads((path / "training_config.json").read_text()),
                }
                log.info("XGBoost risk model loaded (%d features)",
                         len(self._xgboost_meta["feature_names"]))
            except Exception as exc:  # noqa: BLE001
                self._load_errors["xgboost"] = f"{type(exc).__name__}: {exc}"
                log.warning("XGBoost unavailable — %s", self._load_errors["xgboost"])
        return self._xgboost

    @property
    def xgboost_features(self) -> list[str]:
        self.xgboost()
        return self._xgboost_meta.get("feature_names", [])

    # ---------------------------------------------------------------- #
    # Isolation Forest behavioural model
    # ---------------------------------------------------------------- #
    def isolation_forest(self):
        if self._isoforest is not None or "isoforest" in self._load_errors:
            return self._isoforest
        with self._lock:
            try:
                import joblib

                path = Path(settings.isoforest_model_path)
                bundle = joblib.load(path / "model.joblib")
                # Persisted as {"model", "scaler"} so the scaler can never drift
                # from the estimator it was fitted alongside.
                self._isoforest = bundle
                self._isoforest_meta = {
                    "feature_names": json.loads((path / "feature_names.json").read_text()),
                    "training_config": json.loads((path / "training_config.json").read_text()),
                }
                log.info("Isolation Forest loaded (%d features)",
                         len(self._isoforest_meta["feature_names"]))
            except Exception as exc:  # noqa: BLE001
                self._load_errors["isoforest"] = f"{type(exc).__name__}: {exc}"
                log.warning("Isolation Forest unavailable — %s", self._load_errors["isoforest"])
        return self._isoforest

    @property
    def isoforest_features(self) -> list[str]:
        self.isolation_forest()
        return self._isoforest_meta.get("feature_names", [])

    # ---------------------------------------------------------------- #
    # Presidio PII analyzer
    # ---------------------------------------------------------------- #
    def presidio(self):
        if self._presidio is not None or "presidio" in self._load_errors:
            return self._presidio
        with self._lock:
            try:
                from presidio_analyzer import AnalyzerEngine
                from presidio_analyzer.nlp_engine import NlpEngineProvider

                # en_core_web_lg is installed at provision time; fall back to the
                # small model so a slim environment still gets PII detection.
                for spacy_model in ("en_core_web_lg", "en_core_web_sm"):
                    try:
                        provider = NlpEngineProvider(nlp_configuration={
                            "nlp_engine_name": "spacy",
                            "models": [{"lang_code": "en", "model_name": spacy_model}],
                        })
                        self._presidio = AnalyzerEngine(nlp_engine=provider.create_engine())
                        log.info("Presidio loaded with %s", spacy_model)
                        break
                    except Exception:
                        continue
                if self._presidio is None:
                    raise RuntimeError("no spaCy model available")
            except Exception as exc:  # noqa: BLE001
                self._load_errors["presidio"] = f"{type(exc).__name__}: {exc}"
                log.warning("Presidio unavailable — %s", self._load_errors["presidio"])
        return self._presidio

    # ---------------------------------------------------------------- #
    def warmup(self) -> dict[str, Any]:
        """Load everything up front so the first real request is not slow."""
        self.modernbert()
        self.xgboost()
        self.isolation_forest()
        self.presidio()
        if settings.enable_reasoning_agent:
            self.qwen()
        return self.status()

    def status(self) -> dict[str, Any]:
        return {
            "modernbert": {
                "loaded": self._modernbert is not None,
                "error": self._load_errors.get("modernbert"),
                "load_seconds": round(self._load_times.get("modernbert", 0), 2),
                "dataset_version": self._modernbert_config.get("dataset_version"),
                "temperature": self._modernbert_config.get("temperature"),
            },
            "qwen": {
                "loaded": self._qwen is not None,
                "enabled": settings.enable_reasoning_agent,
                "error": self._load_errors.get("qwen"),
                "load_seconds": round(self._load_times.get("qwen", 0), 2),
            },
            "xgboost": {"loaded": self._xgboost is not None, "error": self._load_errors.get("xgboost")},
            "isolation_forest": {"loaded": self._isoforest is not None, "error": self._load_errors.get("isoforest")},
            "presidio": {"loaded": self._presidio is not None, "error": self._load_errors.get("presidio")},
            "device": str(self.device),
        }

    def reload(self, which: str | None = None) -> dict[str, Any]:
        """Drop cached models so the next call picks up a promoted version."""
        with self._lock:
            targets = [which] if which else ["modernbert", "qwen", "xgboost", "isoforest", "presidio"]
            for name in targets:
                self._load_errors.pop(name, None)
                setattr(self, f"_{name}", None)
                if name == "modernbert":
                    self._modernbert_tokenizer = None
                if name == "qwen":
                    self._qwen_tokenizer = None
        return self.status()


def get_models() -> ModelManager:
    return ModelManager.instance()
