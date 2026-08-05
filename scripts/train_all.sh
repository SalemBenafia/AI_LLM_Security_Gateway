#!/usr/bin/env bash
# ==============================================================================
# Full training pipeline: dataset → ModernBERT → risk models → Qwen LoRA.
#
# Order is a dependency chain, not a preference:
#   1. the dataset feeds everything;
#   2. ModernBERT must exist before the risk models, because they are trained on
#      its *real* predictions (including its mistakes);
#   3. the Qwen LoRA is independent but goes last as it is the slowest.
#
# Every stage registers to MLflow and mirrors artifacts to MinIO.
# ==============================================================================
set -euo pipefail

PROJECT_ROOT="${PROJECT_ROOT:-/root/ai_security_gateway_coding}"
SERVICE="$PROJECT_ROOT/ai-security-service"
LOGS="$PROJECT_ROOT/logs"
VERSION="${DATASET_VERSION:-v1}"
mkdir -p "$LOGS"

. /venv/main/bin/activate
export PYTHONPATH="$SERVICE"
export HF_HUB_DISABLE_PROGRESS_BARS=1 TOKENIZERS_PARALLELISM=false

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
cd "$SERVICE"

say "1/5  Building the unified dataset ($VERSION)"
python -m ml.datasets.build --version "$VERSION" 2>&1 | tee "$LOGS/dataset_build.log" | tail -15

say "2/5  Training multi-task ModernBERT"
python -m ml.training.train_modernbert \
  --dataset-version "$VERSION" --epochs "${MODERNBERT_EPOCHS:-3}" \
  --batch-size "${MODERNBERT_BATCH:-64}" --max-length 256 \
  2>&1 | tee "$LOGS/train_modernbert.log" | grep -E "epoch|TEST|mlflow|minio" || true

say "3/5  Training XGBoost + Isolation Forest"
python -m ml.training.train_risk_models \
  --dataset-version "$VERSION" --sample "${RISK_SAMPLE:-20000}" \
  --optuna-trials "${OPTUNA_TRIALS:-15}" \
  2>&1 | tee "$LOGS/train_risk.log" | grep -E "^\[|accuracy|separation|mlflow|minio|top features" || true

say "4/5  Training Qwen2.5-1.5B security LoRA"
python -m ml.training.train_qwen_lora \
  --dataset-version "$VERSION" --epochs "${QWEN_EPOCHS:-2}" \
  --lora-r "${QWEN_LORA_R:-16}" --lora-alpha "${QWEN_LORA_ALPHA:-32}" \
  2>&1 | tee "$LOGS/train_qwen.log" | grep -vE "it/s\]|s/it\]" | tail -20

say "5/5  Out-of-distribution evaluation of the reasoning agent"
# Training loss for this adapter is uninformative (the targets are templated and
# it memorises them), so generalisation is measured on held-out conversations.
python -m ml.evaluation.evaluate_qwen --dataset-version "$VERSION" \
  2>&1 | tee "$LOGS/eval_qwen.log" | tail -20

say "Training complete"
echo "    models/     ModernBERT · Qwen LoRA · XGBoost · Isolation Forest"
echo "    MLflow      http://127.0.0.1:5000"
echo "    MinIO       http://127.0.0.1:9001  (bucket: models)"
