"use client";

import { Chart, DECISION_COLORS } from "@/components/security/Chart";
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
  Input,
  RiskScore,
  Spinner,
  StatTile,
} from "@/components/ui/primitives";
import { admin, apiError } from "@/lib/api";
import { cn, fmtDateTime, fmtNumber, labelise, relativeTime } from "@/lib/utils";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, Search, ShieldAlert } from "lucide-react";
import * as React from "react";

/** Risk level → the same colour language the rest of the console uses. */
const RISK_STYLE: Record<string, string> = {
  high: "decision-BLOCK",
  elevated: "decision-MODIFY",
  normal: "decision-ALLOW",
  "no activity": "bg-muted text-muted-foreground ring-border",
  unknown: "bg-muted text-muted-foreground ring-border",
};

function RiskBadge({ level }: { level: string }) {
  return <span className={cn("badge", RISK_STYLE[level] ?? RISK_STYLE.unknown)}>{level}</span>;
}

export default function UsersPage() {
  const [selected, setSelected] = React.useState<string | null>(null);
  const [search, setSearch] = React.useState("");
  const [riskyOnly, setRiskyOnly] = React.useState(false);

  const query = useQuery({
    queryKey: ["users", search, riskyOnly],
    queryFn: () => admin.users({ search: search || undefined, risky_only: riskyOnly }),
  });

  if (selected) return <UserDetail id={selected} onBack={() => setSelected(null)} />;

  const items = query.data?.items ?? [];
  const withViolations = items.filter((u: any) => (u.security?.prior_violations ?? 0) > 0);
  const honeypotted = items.filter((u: any) => (u.security?.honeypot_count ?? 0) > 0);

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg font-semibold tracking-tight">Users</h1>
        <p className="text-xs text-muted-foreground">
          Every account, with its activity and its security behaviour side by side
        </p>
      </header>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatTile label="Accounts" value={fmtNumber(items.length)} />
        <StatTile
          label="With violations"
          value={fmtNumber(withViolations.length)}
          accent={withViolations.length ? "block" : undefined}
        />
        <StatTile
          label="Sent to honeypot"
          value={fmtNumber(honeypotted.length)}
          accent={honeypotted.length ? "honeypot" : undefined}
        />
        <StatTile
          label="Conversations"
          value={fmtNumber(items.reduce((n: number, u: any) => n + (u.conversations ?? 0), 0))}
        />
      </section>

      {query.data && query.data.profiles_available === false && items.length > 0 ? (
        <Card className="border-l-2 p-3" style={{ borderLeftColor: "hsl(var(--modify))" }}>
          <p className="text-xs">
            Security profiles are unavailable — the identity half is shown, the behaviour half is
            not. Check the gateway on the Dashboard.
          </p>
        </Card>
      ) : null}

      <Card className="flex flex-wrap items-center gap-2 p-3">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by email or name…"
            className="pl-8"
          />
        </div>
        <label className="flex cursor-pointer items-center gap-1.5 text-xs">
          <input
            type="checkbox"
            checked={riskyOnly}
            onChange={(e) => setRiskyOnly(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-border"
          />
          Only accounts with a violation
        </label>
      </Card>

      <Card className="scroll-x">
        {query.isLoading ? (
          <div className="flex justify-center py-12">
            <Spinner />
          </div>
        ) : query.isError ? (
          <ErrorState message={apiError(query.error)} onRetry={query.refetch} />
        ) : items.length === 0 ? (
          <EmptyState title="No accounts match" />
        ) : (
          <table className="data">
            <thead>
              <tr>
                <th>User</th>
                <th>Role</th>
                <th>Risk</th>
                <th>Requests</th>
                <th>Denied</th>
                <th>Honeypot</th>
                <th>Avg risk</th>
                <th>Trust</th>
                <th>Chats</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {items.map((u: any) => {
                const s = u.security;
                return (
                  <tr key={u.id} onClick={() => setSelected(u.id)} className="cursor-pointer">
                    <td>
                      <span className="block font-medium">{u.full_name || u.email}</span>
                      <span className="mono block text-[11px] text-muted-foreground">
                        {u.email}
                      </span>
                    </td>
                    <td className="text-xs">{u.role}</td>
                    <td>
                      <RiskBadge level={u.risk_level} />
                    </td>
                    <td className="mono text-xs">{fmtNumber(s?.total_requests ?? 0)}</td>
                    <td className="mono text-xs">
                      {s?.blocked_count ? (
                        <span style={{ color: "hsl(var(--block))" }}>{s.blocked_count}</span>
                      ) : (
                        "0"
                      )}
                    </td>
                    <td className="mono text-xs">
                      {s?.honeypot_count ? (
                        <span style={{ color: "hsl(var(--honeypot))" }}>{s.honeypot_count}</span>
                      ) : (
                        "0"
                      )}
                    </td>
                    <td>{s ? <RiskScore score={s.mean_risk ?? 0} /> : "—"}</td>
                    <td className="mono text-xs">{s ? (s.trust_score ?? 0).toFixed(2) : "—"}</td>
                    <td className="mono text-xs">{u.conversations}</td>
                    <td className="whitespace-nowrap text-xs text-muted-foreground">
                      {s?.last_seen ? relativeTime(s.last_seen) : "never"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

// --------------------------------------------------------------------------
function UserDetail({ id, onBack }: { id: string; onBack: () => void }) {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["user", id],
    queryFn: () => admin.user(id),
  });

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Spinner className="h-6 w-6" />
      </div>
    );
  }
  if (isError || !data) return <ErrorState message={apiError(error)} />;

  const security = data.security ?? {};
  const profile = security.profile;
  const totals = security.totals ?? {};
  const attacks = Object.entries(security.attack_breakdown ?? {}).filter(([a]) => a !== "SAFE");
  const decisions = Object.entries(security.decision_breakdown ?? {});
  const honeypot = security.honeypot_sessions ?? [];

  return (
    <div className="space-y-4">
      <header className="flex items-start gap-3">
        <Button variant="ghost" size="icon" onClick={onBack}>
          <ArrowLeft className="h-4 w-4" />
        </Button>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="truncate text-lg font-semibold tracking-tight">
              {data.full_name || data.email}
            </h1>
            <RiskBadge level={data.risk_level} />
            <span className="badge bg-muted text-muted-foreground ring-border">{data.role}</span>
            {!data.is_active ? <span className="badge decision-BLOCK">disabled</span> : null}
          </div>
          <p className="mono text-xs text-muted-foreground">{data.email}</p>
          <p className="text-[11px] text-muted-foreground">
            joined {fmtDateTime(data.created_at)} · last login{" "}
            {data.last_login ? fmtDateTime(data.last_login) : "never"} ·{" "}
            <span className="mono">{data.id}</span>
          </p>
        </div>
      </header>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
        <StatTile label="Requests" value={fmtNumber(totals.requests ?? 0)} />
        <StatTile label="Avg risk" value={(totals.avg_risk ?? 0).toFixed(1)} />
        <StatTile label="Peak risk" value={(totals.max_risk ?? 0).toFixed(1)} />
        <StatTile
          label="Violations"
          value={fmtNumber(profile?.prior_violations ?? 0)}
          accent={profile?.prior_violations ? "block" : undefined}
        />
        <StatTile
          label="Honeypot"
          value={fmtNumber(profile?.honeypot_count ?? 0)}
          accent={profile?.honeypot_count ? "honeypot" : undefined}
        />
        <StatTile
          label="Trust"
          value={profile ? (profile.trust_score ?? 0).toFixed(2) : "—"}
          hint="1.0 = fully trusted"
        />
      </section>

      {!profile ? (
        <Card className="border-l-2 p-3" style={{ borderLeftColor: "hsl(var(--modify))" }}>
          <p className="text-xs">
            No security profile yet — this account has not sent a request through the gateway.
          </p>
        </Card>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Attacks attempted</CardTitle>
          </CardHeader>
          <CardContent>
            {attacks.length ? (
              <Chart
                height={220}
                data={[
                  {
                    type: "bar",
                    orientation: "h",
                    y: attacks.map(([a]) => labelise(a)),
                    x: attacks.map(([, n]) => n as number),
                    marker: { color: "#ef4444" },
                    hovertemplate: "%{y}: %{x}<extra></extra>",
                  },
                ]}
                layout={{ margin: { l: 150, r: 16, t: 8, b: 32 } }}
              />
            ) : (
              <EmptyState title="No attacks from this account" />
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Decisions</CardTitle>
          </CardHeader>
          <CardContent>
            {decisions.length ? (
              <Chart
                height={220}
                data={[
                  {
                    type: "pie",
                    hole: 0.58,
                    labels: decisions.map(([d]) => d),
                    values: decisions.map(([, n]) => n as number),
                    marker: { colors: decisions.map(([d]) => DECISION_COLORS[d] ?? "#64748b") },
                    textinfo: "percent",
                    hovertemplate: "%{label}: %{value}<extra></extra>",
                  },
                ]}
              />
            ) : (
              <EmptyState title="No decisions recorded" />
            )}
          </CardContent>
        </Card>
      </div>

      {honeypot.length ? (
        <Card>
          <CardHeader>
            <CardTitle>Honeypot engagements</CardTitle>
            <p className="text-xs text-muted-foreground">
              Sessions where this account was diverted into the deception environment
            </p>
          </CardHeader>
          <CardContent className="space-y-2">
            {honeypot.map((s: any) => (
              <div key={s.id} className="rounded-md border border-border p-3">
                <div className="mb-2 flex flex-wrap items-center gap-2">
                  <ShieldAlert className="h-3.5 w-3.5" style={{ color: "hsl(var(--honeypot))" }} />
                  <AttackBadge attack={s.trigger_attack} />
                  {s.is_novel ? <span className="badge decision-HONEYPOT">novel</span> : null}
                  <span className="text-xs text-muted-foreground">{s.turn_count} turns</span>
                  <RiskScore score={s.trigger_risk ?? 0} />
                  <span className="ml-auto text-[11px] text-muted-foreground">
                    {fmtDateTime(s.updated_at)}
                  </span>
                </div>
                {(s.techniques ?? []).length ? (
                  <div className="flex flex-wrap gap-1">
                    {s.techniques.map((t: string) => (
                      <span key={t} className="badge bg-muted text-muted-foreground ring-border">
                        {t}
                      </span>
                    ))}
                  </div>
                ) : null}
              </div>
            ))}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle>Conversations</CardTitle>
        </CardHeader>
        <CardContent className="scroll-x">
          {(data.conversations ?? []).length ? (
            <table className="data">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Messages</th>
                  <th>Peak risk</th>
                  <th>Denied</th>
                  <th>Updated</th>
                </tr>
              </thead>
              <tbody>
                {data.conversations.map((c: any) => (
                  <tr key={c.id}>
                    <td className="max-w-[320px] truncate">{c.title}</td>
                    <td className="mono text-xs">{c.message_count}</td>
                    <td>
                      <RiskScore score={c.max_risk_score ?? 0} />
                    </td>
                    <td className="mono text-xs">{c.blocked_count ?? 0}</td>
                    <td className="whitespace-nowrap text-xs text-muted-foreground">
                      {fmtDateTime(c.updated_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <EmptyState title="No conversations" />
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Recent security events</CardTitle>
        </CardHeader>
        <CardContent className="scroll-x">
          {(security.recent_events ?? []).length ? (
            <table className="data">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Prompt</th>
                  <th>Attack</th>
                  <th>Risk</th>
                  <th>Decision</th>
                </tr>
              </thead>
              <tbody>
                {security.recent_events.map((e: any) => (
                  <tr key={e.id}>
                    <td className="whitespace-nowrap text-xs text-muted-foreground">
                      {fmtDateTime(e.created_at)}
                    </td>
                    <td className="max-w-[340px] truncate text-xs">{e.prompt_preview}</td>
                    <td>
                      <AttackBadge attack={e.attack} />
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
          ) : (
            <EmptyState title="No security events for this account" />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
