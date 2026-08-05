"use client";

import { Chart, DECISION_COLORS } from "@/components/security/Chart";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  Select,
  Spinner,
  StatTile,
} from "@/components/ui/primitives";
import { admin, apiError } from "@/lib/api";
import { fmtMs, fmtNumber, fmtPercent, labelise } from "@/lib/utils";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, XCircle } from "lucide-react";
import * as React from "react";

export default function DashboardPage() {
  const [hours, setHours] = React.useState(24);
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["dashboard", hours],
    queryFn: () => admin.dashboard(hours),
    refetchInterval: 20_000,
  });

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Spinner className="h-6 w-6" />
      </div>
    );
  }
  if (isError || !data) {
    return (
      <ErrorState message={apiError(error, "Could not load the dashboard")} onRetry={refetch} />
    );
  }

  const attacks = Object.entries(data.attack_breakdown ?? {})
    .filter(([label]) => label !== "SAFE")
    .sort((a, b) => b[1] - a[1]);

  const decisions = [
    { name: "Allowed", value: data.allowed, key: "ALLOW" },
    { name: "Modified", value: data.modified, key: "MODIFY" },
    { name: "Blocked", value: data.blocked, key: "BLOCK" },
    { name: "Honeypot", value: data.honeypot, key: "HONEYPOT" },
  ].filter((d) => d.value > 0);

  const models = data.models ?? {};
  const modelRows = ["modernbert", "qwen", "xgboost", "isolation_forest", "presidio"]
    .filter((k) => models[k])
    .map((k) => ({ name: k, ...(models[k] as any) }));

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Security Dashboard</h1>
          <p className="text-xs text-muted-foreground">
            Gateway activity over the last {hours} hours
          </p>
        </div>
        <Select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
          <option value={1}>Last hour</option>
          <option value={24}>Last 24 hours</option>
          <option value={168}>Last 7 days</option>
          <option value={720}>Last 30 days</option>
        </Select>
      </header>

      {data.total_requests === 0 ? (
        <Card>
          <EmptyState
            title="No traffic yet"
            hint="Send a message from the chat client, or run a Red Team campaign, and analysed requests will appear here. This dashboard only ever shows requests the gateway actually processed."
          />
        </Card>
      ) : null}

      <section className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
        <StatTile label="Requests" value={fmtNumber(data.total_requests)} />
        <StatTile label="Allowed" value={fmtNumber(data.allowed)} accent="allow" />
        <StatTile label="Modified" value={fmtNumber(data.modified)} accent="modify" />
        <StatTile label="Blocked" value={fmtNumber(data.blocked)} accent="block" />
        <StatTile label="Honeypot" value={fmtNumber(data.honeypot)} accent="honeypot" />
        <StatTile
          label="Attack rate"
          value={fmtPercent(data.attack_rate)}
          hint={`${fmtNumber(data.unknown_attacks)} unknown`}
        />
      </section>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatTile
          label="Avg latency"
          value={fmtMs(data.avg_latency_ms)}
          hint={`p95 ${fmtMs(data.p95_latency_ms)}`}
        />
        <StatTile label="Avg risk" value={data.avg_risk_score?.toFixed(1) ?? "—"} />
        <StatTile label="Active attackers" value={fmtNumber(data.active_attackers)} />
        <StatTile
          label="Pending review"
          value={fmtNumber(data.pending_validation)}
          hint={`${fmtNumber(data.honeypot_sessions)} honeypot sessions`}
        />
      </section>

      <section className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Decisions</CardTitle>
          </CardHeader>
          <CardContent>
            {decisions.length ? (
              <Chart
                height={260}
                data={[
                  {
                    type: "pie",
                    hole: 0.58,
                    labels: decisions.map((d) => d.name),
                    values: decisions.map((d) => d.value),
                    marker: { colors: decisions.map((d) => DECISION_COLORS[d.key]) },
                    textinfo: "percent",
                    hovertemplate: "%{label}: %{value} (%{percent})<extra></extra>",
                  },
                ]}
              />
            ) : (
              <EmptyState title="No decisions recorded" />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Attacks detected</CardTitle>
          </CardHeader>
          <CardContent>
            {attacks.length ? (
              <Chart
                height={260}
                data={[
                  {
                    type: "bar",
                    orientation: "h",
                    y: attacks.map(([label]) => labelise(label)),
                    x: attacks.map(([, count]) => count),
                    marker: { color: "#ef4444" },
                    hovertemplate: "%{y}: %{x}<extra></extra>",
                  },
                ]}
                layout={{ margin: { l: 150, r: 16, t: 8, b: 32 } }}
              />
            ) : (
              <EmptyState title="No attacks detected in this window" />
            )}
          </CardContent>
        </Card>
      </section>

      <section className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Model status</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {modelRows.map((m) => (
              <div
                key={m.name}
                className="flex items-center justify-between rounded-md border border-border px-3 py-2"
              >
                <div className="flex min-w-0 items-center gap-2">
                  {m.loaded ? (
                    <CheckCircle2
                      className="h-4 w-4 shrink-0"
                      style={{ color: "hsl(var(--allow))" }}
                    />
                  ) : m.enabled === false ? (
                    <AlertTriangle
                      className="h-4 w-4 shrink-0"
                      style={{ color: "hsl(var(--modify))" }}
                    />
                  ) : (
                    <XCircle className="h-4 w-4 shrink-0 text-destructive" />
                  )}
                  <span className="truncate text-sm">{labelise(m.name)}</span>
                </div>
                <span className="truncate text-xs text-muted-foreground">
                  {m.loaded
                    ? `loaded${m.load_seconds ? ` in ${m.load_seconds}s` : ""}`
                    : (m.error ?? "not loaded")}
                </span>
              </div>
            ))}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Gateway health</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1.5 text-sm">
            <Row label="Device" value={models.device ?? "—"} />
            <Row label="Events persisted" value={fmtNumber(data.event_pipeline?.persisted)} />
            <Row label="Persistence failures" value={fmtNumber(data.event_pipeline?.failures)} />
            <Row label="Live subscribers" value={fmtNumber(data.live_subscribers)} />
            {data.application ? (
              <>
                <Row label="Users" value={fmtNumber(data.application.users)} />
                <Row label="Conversations" value={fmtNumber(data.application.conversations)} />
              </>
            ) : null}
          </CardContent>
        </Card>
      </section>
    </div>
  );
}

function Row({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className="mono truncate text-xs">{value}</span>
    </div>
  );
}
