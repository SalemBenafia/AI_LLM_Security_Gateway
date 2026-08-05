"use client";

import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Spinner,
  StatTile,
} from "@/components/ui/primitives";
import { admin, apiError } from "@/lib/api";
import { fmtDateTime, labelise } from "@/lib/utils";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, RefreshCw, Upload, XCircle } from "lucide-react";
import * as React from "react";

export default function ModelsPage() {
  const queryClient = useQueryClient();
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["models"],
    queryFn: admin.models,
  });

  const promote = useMutation({
    mutationFn: (body: Record<string, unknown>) => admin.promote(body),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["models"] }),
  });

  const reload = useMutation({
    mutationFn: () => admin.reload(),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["models"] }),
  });

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Spinner className="h-6 w-6" />
      </div>
    );
  }
  if (isError) return <ErrorState message={apiError(error)} onRetry={refetch} />;

  const runtime = data.runtime ?? {};
  const registry = data.registry ?? [];
  const runtimeModels = ["modernbert", "qwen", "xgboost", "isolation_forest", "presidio"];

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Model Management</h1>
          <p className="text-xs text-muted-foreground">
            MLflow registry with MinIO artifacts — promote a version, then reload the gateway
          </p>
        </div>
        <Button
          variant="outline"
          size="sm"
          disabled={reload.isPending}
          onClick={() => reload.mutate()}
        >
          {reload.isPending ? <Spinner /> : <RefreshCw className="h-3.5 w-3.5" />}
          Reload gateway models
        </Button>
      </header>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-5">
        {runtimeModels.map((key) => {
          const model = runtime[key] ?? {};
          return (
            <div key={key} className="stat-tile">
              <span className="stat-label">{labelise(key)}</span>
              <span className="flex items-center gap-1.5">
                {model.loaded ? (
                  <CheckCircle2 className="h-4 w-4" style={{ color: "hsl(var(--allow))" }} />
                ) : (
                  <XCircle className="h-4 w-4 text-destructive" />
                )}
                <span className="text-sm font-medium">
                  {model.loaded ? "Loaded" : model.enabled === false ? "Disabled" : "Missing"}
                </span>
              </span>
              {model.error ? (
                <span className="truncate text-[11px] text-muted-foreground" title={model.error}>
                  {model.error}
                </span>
              ) : model.load_seconds ? (
                <span className="text-[11px] text-muted-foreground">
                  {model.load_seconds}s load
                </span>
              ) : null}
            </div>
          );
        })}
      </section>

      <Card>
        <CardHeader>
          <CardTitle>MLflow registry</CardTitle>
          <p className="text-xs text-muted-foreground">
            Every trained version stays available — promotion is an alias change, so rollback is
            instant and no artifact is ever overwritten
          </p>
        </CardHeader>
        <CardContent className="space-y-4">
          {registry.length === 0 ? (
            <EmptyState
              title="No registered models"
              hint="Run scripts/train_all.sh to train and register the four models."
            />
          ) : (
            registry.map((model: any) => (
              <div key={model.name} className="space-y-2">
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-semibold">{model.name}</h3>
                  {Object.entries(model.aliases ?? {}).map(([alias, version]) => (
                    <span key={alias} className="badge decision-ALLOW">
                      {alias} → v{String(version)}
                    </span>
                  ))}
                </div>

                <div className="scroll-x">
                  <table className="data">
                    <thead>
                      <tr>
                        <th>Version</th>
                        <th>Aliases</th>
                        <th>Key metrics</th>
                        <th>Created</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {(model.versions ?? []).map((v: any) => (
                        <tr key={v.version}>
                          <td className="mono text-xs">v{v.version}</td>
                          <td>
                            {(v.aliases ?? []).map((a: string) => (
                              <span key={a} className="badge decision-ALLOW mr-1">
                                {a}
                              </span>
                            )) || "—"}
                          </td>
                          <td className="mono text-[11px] text-muted-foreground">
                            {Object.entries(v.metrics ?? {})
                              .filter(([k]) =>
                                [
                                  "attack_f1_macro",
                                  "f1",
                                  "roc_auc",
                                  "accuracy",
                                  "separation",
                                ].includes(k),
                              )
                              .map(([k, val]) => `${k}=${Number(val).toFixed(3)}`)
                              .join("  ") || "—"}
                          </td>
                          <td className="whitespace-nowrap text-xs text-muted-foreground">
                            {v.created_at ? fmtDateTime(new Date(v.created_at).toISOString()) : "—"}
                          </td>
                          <td>
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={
                                promote.isPending || (v.aliases ?? []).includes("production")
                              }
                              onClick={() =>
                                promote.mutate({
                                  name: model.name,
                                  version: v.version,
                                  alias: "production",
                                })
                              }
                            >
                              <Upload className="h-3 w-3" />
                              Promote
                            </Button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            ))
          )}

          {promote.isError ? (
            <p className="text-xs text-destructive">
              {apiError(promote.error, "Promotion failed")}
            </p>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
