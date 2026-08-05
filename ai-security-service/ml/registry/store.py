"""MLflow tracking + MinIO artifact storage.

Division of responsibility, as designed in the brief:

* **MinIO** holds the bytes — weights, adapters, tokenizers, scalers, reports.
* **MLflow** holds the lifecycle — experiments, metrics, versions, stages.
* **PostgreSQL** holds the metadata the application queries (written by the
  gateway's model-registry service, not here).

Both helpers are failure-tolerant. A training run that produces a good model must
not be lost because the tracking server happened to be down; the artifact is
already on local disk, and the failure is reported rather than raised.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.core.config import settings


def log_to_mlflow(
    experiment: str,
    run_name: str,
    params: dict,
    metrics: dict,
    artifacts_dir: Path | None = None,
    registered_model_name: str | None = None,
    tags: dict | None = None,
) -> dict:
    """Record a training run; return run identifiers or the failure reason."""
    try:
        import os

        import mlflow

        # MLflow uploads artifacts to MinIO through boto3, which reads
        # credentials from the environment — not from our settings object. The
        # training process would otherwise log metrics fine and silently lose
        # every artifact with NoCredentialsError.
        os.environ.setdefault("AWS_ACCESS_KEY_ID", settings.minio_root_user)
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", settings.minio_root_password)
        os.environ.setdefault(
            "MLFLOW_S3_ENDPOINT_URL",
            f"{'https' if settings.minio_secure else 'http'}://{settings.minio_endpoint}",
        )
        os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

        mlflow.set_tracking_uri(settings.mlflow_tracking_uri)
        mlflow.set_experiment(experiment)

        with mlflow.start_run(run_name=run_name) as run:
            mlflow.log_params({k: str(v)[:250] for k, v in params.items()})
            mlflow.log_metrics({k: float(v) for k, v in metrics.items() if isinstance(v, (int, float))})
            if tags:
                mlflow.set_tags(tags)
            if artifacts_dir and Path(artifacts_dir).exists():
                mlflow.log_artifacts(str(artifacts_dir), artifact_path="model")

            info = {
                "run_id": run.info.run_id,
                "experiment_id": run.info.experiment_id,
                "tracking_uri": settings.mlflow_tracking_uri,
            }

            if registered_model_name:
                try:
                    client = mlflow.tracking.MlflowClient()
                    try:
                        client.create_registered_model(registered_model_name)
                    except Exception:
                        pass  # already registered
                    version = client.create_model_version(
                        name=registered_model_name,
                        source=f"{run.info.artifact_uri}/model",
                        run_id=run.info.run_id,
                    )
                    # Stage aliases replace the deprecated stage transitions.
                    client.set_registered_model_alias(
                        registered_model_name, "staging", version.version
                    )
                    info["registered_version"] = version.version
                    info["alias"] = "staging"
                except Exception as exc:  # noqa: BLE001
                    info["registry_error"] = f"{type(exc).__name__}: {exc}"[:200]

            return info
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}


def upload_dir_to_minio(local_dir: Path, bucket: str, prefix: str) -> dict:
    """Mirror a directory into MinIO under ``bucket/prefix/``."""
    try:
        from minio import Minio

        client = Minio(
            settings.minio_endpoint,
            access_key=settings.minio_root_user,
            secret_key=settings.minio_root_password,
            secure=settings.minio_secure,
        )
        if not client.bucket_exists(bucket):
            client.make_bucket(bucket)

        uploaded, total_bytes = [], 0
        base = Path(local_dir)
        for path in sorted(base.rglob("*")):
            if path.is_file():
                obj = f"{prefix}/{path.relative_to(base)}"
                client.fput_object(bucket, obj, str(path))
                uploaded.append(obj)
                total_bytes += path.stat().st_size
        return {"ok": True, "objects": len(uploaded), "bytes": total_bytes, "prefix": f"{bucket}/{prefix}"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}


def download_prefix_from_minio(bucket: str, prefix: str, dest: Path) -> dict:
    """Restore artifacts from MinIO — the deployment path for a fresh instance."""
    try:
        from minio import Minio

        client = Minio(
            settings.minio_endpoint,
            access_key=settings.minio_root_user,
            secret_key=settings.minio_root_password,
            secure=settings.minio_secure,
        )
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        count = 0
        for obj in client.list_objects(bucket, prefix=prefix, recursive=True):
            rel = obj.object_name[len(prefix):].lstrip("/")
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            client.fget_object(bucket, obj.object_name, str(target))
            count += 1
        return {"ok": True, "objects": count, "dest": str(dest)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}


def promote_model(name: str, version: str | int, alias: str = "production") -> dict:
    """Point an alias at a version — the Model Management page's promote action."""
    try:
        import mlflow

        mlflow.set_tracking_uri(settings.mlflow_tracking_uri)
        client = mlflow.tracking.MlflowClient()
        client.set_registered_model_alias(name, alias, str(version))
        return {"ok": True, "name": name, "version": str(version), "alias": alias}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}


def list_registered_models() -> list[dict]:
    """Everything in the registry, for the Model Management page."""
    try:
        import mlflow

        mlflow.set_tracking_uri(settings.mlflow_tracking_uri)
        client = mlflow.tracking.MlflowClient()
        out = []
        for rm in client.search_registered_models():
            versions = []
            for mv in client.search_model_versions(f"name='{rm.name}'"):
                run_metrics = {}
                try:
                    run = client.get_run(mv.run_id)
                    run_metrics = run.data.metrics
                except Exception:
                    pass
                versions.append({
                    "version": mv.version,
                    "run_id": mv.run_id,
                    "status": mv.status,
                    "created_at": mv.creation_timestamp,
                    "aliases": list(getattr(mv, "aliases", []) or []),
                    "metrics": run_metrics,
                })
            out.append({
                "name": rm.name,
                "aliases": dict(getattr(rm, "aliases", {}) or {}),
                "versions": sorted(versions, key=lambda v: int(v["version"]), reverse=True),
            })
        return out
    except Exception:  # noqa: BLE001
        return []
