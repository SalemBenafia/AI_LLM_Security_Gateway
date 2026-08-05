"use client";

import { Chart, DECISION_COLORS, SERIES_COLORS } from "@/components/security/Chart";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  RiskScore,
  Select,
  Spinner,
  StatTile,
} from "@/components/ui/primitives";
import { admin, apiError } from "@/lib/api";
import { fmtMs, fmtNumber, fmtPercent, labelise } from "@/lib/utils";
import { useQuery } from "@tanstack/react-query";
import * as React from "react";

export default function AnalyticsPage() {
  const [hours, setHours] = React.useState(168);
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["analytics", hours],
    queryFn: () => admin.analytics(hours),
  });

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Spinner className="h-6 w-6" />
      </div>
    );
  }
  if (isError || !data) return <ErrorState message={apiError(error)} onRetry={refetch} />;

  const trend = data.trend ?? [];
  const decisions = ["ALLOW", "MODIFY", "BLOCK", "HONEYPOT"];
  const byAttack = (data.by_attack ?? []).filter((a: any) => a.attack !== "SAFE");
  const bySeverity = Object.entries(data.by_severity ?? {}).filter(([s]) => s !== "NONE");

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Analytics</h1>
          <p className="text-xs text-muted-foreground">
            Attack trends, detection latency and analyst-confirmed accuracy
          </p>
        </div>
        <Select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
          <option value={24}>Last 24 hours</option>
          <option value={168}>Last 7 days</option>
          <option value={720}>Last 30 days</option>
        </Select>
      </header>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatTile label="p50 latency" value={fmtMs(data.latency_percentiles?.p50)} />
        <StatTile label="p95 latency" value={fmtMs(data.latency_percentiles?.p95)} />
        <StatTile label="p99 latency" value={fmtMs(data.latency_percentiles?.p99)} />
        <StatTile
          label="False positive rate"
          // Null rather than 0 when nothing has been reviewed — reporting 0%
          // from an empty sample would be a lie the dashboard tells itself.
          value={
            data.false_positive_rate === null ? "no data" : fmtPercent(data.false_positive_rate)
          }
          hint={`${fmtNumber(data.reviewed_events)} reviewed by analysts`}
        />
      </section>

      <Card>
        <CardHeader>
          <CardTitle>Decision trend</CardTitle>
        </CardHeader>
        <CardContent>
          {trend.length ? (
            <Chart
              height={280}
              data={decisions.map((d) => ({
                type: "scatter",
                mode: "lines",
                name: d,
                stackgroup: "one",
                x: trend.map((t: any) => t.bucket),
                y: trend.map((t: any) => t[d] ?? 0),
                line: { color: DECISION_COLORS[d], width: 1.5 },
                fillcolor: `${DECISION_COLORS[d]}33`,
                hovertemplate: `${d}: %{y}<extra></extra>`,
              }))}
              layout={{ xaxis: { type: "date" }, hovermode: "x unified" }}
            />
          ) : (
            <EmptyState title="No traffic in this window" />
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Attack categories</CardTitle>
          </CardHeader>
          <CardContent>
            {byAttack.length ? (
              <Chart
                height={280}
                data={[
                  {
                    type: "bar",
                    orientation: "h",
                    y: byAttack.map((a: any) => labelise(a.attack)),
                    x: byAttack.map((a: any) => a.count),
                    marker: { color: SERIES_COLORS[1] },
                    hovertemplate: "%{y}: %{x}<extra></extra>",
                  },
                ]}
                layout={{ margin: { l: 150, r: 16, t: 8, b: 32 } }}
              />
            ) : (
              <EmptyState title="No attacks recorded" />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Detection latency by attack class</CardTitle>
          </CardHeader>
          <CardContent>
            {byAttack.length ? (
              <Chart
                height={280}
                data={[
                  {
                    type: "bar",
                    x: byAttack.map((a: any) => labelise(a.attack)),
                    y: byAttack.map((a: any) => a.avg_latency_ms),
                    marker: { color: SERIES_COLORS[0] },
                    hovertemplate: "%{x}: %{y:.0f} ms<extra></extra>",
                  },
                ]}
                layout={{ margin: { l: 48, r: 16, t: 8, b: 90 }, xaxis: { tickangle: -35 } }}
              />
            ) : (
              <EmptyState title="No data" />
            )}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Severity distribution</CardTitle>
          </CardHeader>
          <CardContent>
            {bySeverity.length ? (
              <Chart
                height={240}
                data={[
                  {
                    type: "bar",
                    x: bySeverity.map(([s]) => s),
                    y: bySeverity.map(([, n]) => n as number),
                    marker: {
                      color: bySeverity.map(([s]) =>
                        s === "CRITICAL"
                          ? "#dc2626"
                          : s === "HIGH"
                            ? "#ef4444"
                            : s === "MEDIUM"
                              ? "#f59e0b"
                              : "#64748b",
                      ),
                    },
                    hovertemplate: "%{x}: %{y}<extra></extra>",
                  },
                ]}
              />
            ) : (
              <EmptyState title="No severity data" />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Highest-risk users</CardTitle>
          </CardHeader>
          <CardContent className="scroll-x">
            {(data.top_risk_users ?? []).length ? (
              <table className="data">
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Requests</th>
                    <th>Avg risk</th>
                    <th>Denied</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top_risk_users.map((u: any) => (
                    <tr key={u.user}>
                      <td className="mono max-w-[200px] truncate text-xs">{u.user}</td>
                      <td className="mono text-xs">{u.requests}</td>
                      <td>
                        <RiskScore score={u.avg_risk} />
                      </td>
                      <td className="mono text-xs">{u.denied}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <EmptyState title="No user activity" />
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
