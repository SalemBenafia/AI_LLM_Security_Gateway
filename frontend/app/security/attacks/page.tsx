"use client";

import {
  AttackBadge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  DecisionBadge,
  EmptyState,
  ErrorState,
  IdentityCell,
  RiskScore,
  Select,
  SeverityBadge,
  Spinner,
} from "@/components/ui/primitives";
import { type SecurityEvent, admin, apiError } from "@/lib/api";
import { cn, fmtDateTime, fmtMs, labelise } from "@/lib/utils";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import * as React from "react";

export default function AttackExplorerPage() {
  const [filters, setFilters] = React.useState({
    attack: "",
    decision: "",
    severity: "",
    unknown_only: false,
    hours: 168,
  });
  const [selected, setSelected] = React.useState<string | null>(null);

  const taxonomy = useQuery({
    queryKey: ["taxonomy"],
    queryFn: admin.taxonomy,
    staleTime: 600_000,
  });
  const events = useQuery({
    // Without this the page shows whatever existed when it mounted: an operator
    // watching for an attack in progress would see nothing arrive.
    refetchInterval: 15_000,
    queryKey: ["attack-events", filters],
    queryFn: () =>
      admin.events({
        ...filters,
        attack: filters.attack || undefined,
        decision: filters.decision || undefined,
        severity: filters.severity || undefined,
        limit: 150,
      }),
  });

  const attackOptions: string[] = (taxonomy.data?.attacks ?? [])
    .filter((a: any) => a.is_attack)
    .map((a: any) => a.label);

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg font-semibold tracking-tight">Attack Explorer</h1>
        <p className="text-xs text-muted-foreground">
          Every detected attack, filterable by class, decision and severity
        </p>
      </header>

      <Card className="flex flex-wrap items-center gap-2 p-3">
        <Select
          value={filters.attack}
          onChange={(e) => setFilters((f) => ({ ...f, attack: e.target.value }))}
        >
          <option value="">All attack classes</option>
          {attackOptions.map((a) => (
            <option key={a} value={a}>
              {labelise(a)}
            </option>
          ))}
        </Select>

        <Select
          value={filters.decision}
          onChange={(e) => setFilters((f) => ({ ...f, decision: e.target.value }))}
        >
          <option value="">All decisions</option>
          {["ALLOW", "MODIFY", "BLOCK", "HONEYPOT"].map((d) => (
            <option key={d} value={d}>
              {d}
            </option>
          ))}
        </Select>

        <Select
          value={filters.severity}
          onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value }))}
        >
          <option value="">All severities</option>
          {["LOW", "MEDIUM", "HIGH", "CRITICAL"].map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </Select>

        <Select
          value={filters.hours}
          onChange={(e) => setFilters((f) => ({ ...f, hours: Number(e.target.value) }))}
        >
          <option value={24}>Last 24 hours</option>
          <option value={168}>Last 7 days</option>
          <option value={720}>Last 30 days</option>
        </Select>

        <label className="flex cursor-pointer items-center gap-1.5 text-xs">
          <input
            type="checkbox"
            checked={filters.unknown_only}
            onChange={(e) => setFilters((f) => ({ ...f, unknown_only: e.target.checked }))}
            className="h-3.5 w-3.5 rounded border-border"
          />
          Unknown attacks only
        </label>

        <span className="ml-auto text-xs text-muted-foreground">
          {events.data?.total ?? 0} matching
        </span>
      </Card>

      <div className={cn("grid gap-4", selected ? "xl:grid-cols-[1fr_460px]" : "")}>
        <Card className="scroll-x">
          {events.isLoading ? (
            <div className="flex justify-center py-12">
              <Spinner />
            </div>
          ) : events.isError ? (
            <ErrorState message={apiError(events.error)} onRetry={events.refetch} />
          ) : (events.data?.items ?? []).length === 0 ? (
            <EmptyState title="No events match these filters" />
          ) : (
            <table className="data">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>User</th>
                  <th>Prompt</th>
                  <th>Attack</th>
                  <th>Severity</th>
                  <th>Risk</th>
                  <th>Decision</th>
                </tr>
              </thead>
              <tbody>
                {(events.data.items as SecurityEvent[]).map((e) => (
                  <tr
                    key={e.id ?? e.request_id}
                    onClick={() => setSelected(e.id)}
                    className="cursor-pointer"
                  >
                    <td className="whitespace-nowrap text-xs text-muted-foreground">
                      {fmtDateTime(e.created_at)}
                    </td>
                    <td className="max-w-[180px]">
                      <IdentityCell identity={(e as any).identity} fallback={e.user} />
                    </td>
                    <td className="max-w-[280px] truncate text-xs">{e.prompt_preview}</td>
                    <td>
                      <AttackBadge attack={e.attack} />
                    </td>
                    <td>
                      <SeverityBadge severity={e.severity} />
                    </td>
                    <td>
                      <RiskScore score={e.risk_score} />
                    </td>
                    <td>
                      <DecisionBadge decision={e.decision} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        {selected ? <EventDetail id={selected} onClose={() => setSelected(null)} /> : null}
      </div>
    </div>
  );
}

// --------------------------------------------------------------------------
function EventDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const queryClient = useQueryClient();
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["event", id],
    queryFn: () => admin.event(id),
  });

  const feedback = useMutation({
    mutationFn: (body: Record<string, unknown>) => admin.feedback(id, body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["event", id] });
      queryClient.invalidateQueries({ queryKey: ["attack-events"] });
    },
  });

  return (
    <Card className="h-fit xl:sticky xl:top-5">
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle>Evidence chain</CardTitle>
        <Button variant="ghost" size="icon" onClick={onClose}>
          <X className="h-4 w-4" />
        </Button>
      </CardHeader>

      <CardContent className="space-y-4">
        {isLoading ? (
          <div className="flex justify-center py-8">
            <Spinner />
          </div>
        ) : isError ? (
          <ErrorState message={apiError(error)} />
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <DecisionBadge decision={data.decision} />
              <AttackBadge attack={data.attack} />
              <SeverityBadge severity={data.severity} />
              <RiskScore score={data.risk_score} />
            </div>

            <Field label="Sent by">
              <IdentityCell identity={data.identity} fallback={data.user} />
            </Field>

            <Field label="Prompt">
              <p className="whitespace-pre-wrap break-words rounded-md bg-muted/50 p-2 text-xs">
                {data.prompt}
              </p>
            </Field>

            {data.reasoning ? (
              <Field label="Threat reasoning">
                <p className="whitespace-pre-wrap rounded-md bg-muted/50 p-2 text-xs leading-relaxed">
                  {data.reasoning}
                </p>
              </Field>
            ) : null}

            {/* Per-agent contributions: which agent produced which signal, and
                what it cost. This is the panel that makes a decision auditable. */}
            <Field label="Agent findings">
              <div className="space-y-1">
                {(data.findings ?? []).map((f: any) => (
                  <div
                    key={f.agent}
                    className="flex items-center justify-between gap-2 rounded-md border border-border px-2 py-1.5 text-xs"
                  >
                    <span className="truncate">{labelise(f.agent)}</span>
                    <span className="flex shrink-0 items-center gap-2">
                      {f.error ? (
                        <span className="text-destructive" title={f.error}>
                          error
                        </span>
                      ) : (
                        <span className="mono">{Number(f.score ?? 0).toFixed(0)}</span>
                      )}
                      <span className="mono text-muted-foreground">{fmtMs(f.latency_ms)}</span>
                    </span>
                  </div>
                ))}
              </div>
            </Field>

            {(data.rule_hits ?? []).length ? (
              <Field label="Rules fired">
                <div className="flex flex-wrap gap-1">
                  {data.rule_hits.map((h: any) => (
                    <span key={h.pattern_id} className="badge decision-BLOCK" title={h.description}>
                      {h.pattern_id}
                    </span>
                  ))}
                </div>
              </Field>
            ) : null}

            {(data.policy_reasons ?? []).length ? (
              <Field label="Policy reasoning">
                <ul className="space-y-1 text-xs text-muted-foreground">
                  {data.policy_reasons.map((r: string) => (
                    <li key={r}>· {r}</li>
                  ))}
                </ul>
              </Field>
            ) : null}

            {(data.owasp ?? []).length || (data.mitre_atlas ?? []).length ? (
              <Field label="Framework mapping">
                <div className="flex flex-wrap gap-1">
                  {(data.owasp ?? []).map((o: string) => (
                    <span key={o} className="badge bg-muted text-muted-foreground ring-border">
                      {o}
                    </span>
                  ))}
                  {(data.mitre_atlas ?? []).map((m: string) => (
                    <span key={m} className="badge bg-muted text-muted-foreground ring-border">
                      {m}
                    </span>
                  ))}
                </div>
              </Field>
            ) : null}

            <Field label="Analyst verdict">
              {data.analyst_label ? (
                <p className="text-xs">
                  Marked <strong>{data.analyst_label}</strong>
                  {data.is_false_positive ? " (false positive)" : ""}
                </p>
              ) : (
                <div className="flex gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={feedback.isPending}
                    onClick={() =>
                      feedback.mutate({ label: "confirmed", is_false_positive: false })
                    }
                  >
                    Confirm
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={feedback.isPending}
                    onClick={() =>
                      feedback.mutate({ label: "false_positive", is_false_positive: true })
                    }
                  >
                    False positive
                  </Button>
                </div>
              )}
            </Field>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="space-y-1.5">
      <p className="stat-label">{label}</p>
      {children}
    </div>
  );
}
