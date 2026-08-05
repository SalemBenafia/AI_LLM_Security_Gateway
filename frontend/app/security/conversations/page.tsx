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
  RiskScore,
  Spinner,
} from "@/components/ui/primitives";
import { admin, apiError } from "@/lib/api";
import { cn, fmtDateTime, fmtMs } from "@/lib/utils";
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, ArrowRight } from "lucide-react";
import * as React from "react";

export default function ConversationAnalysisPage() {
  const [selected, setSelected] = React.useState<string | null>(null);
  const list = useQuery({ queryKey: ["admin-conversations"], queryFn: admin.conversations });

  if (selected) {
    return <ConversationDetail id={selected} onBack={() => setSelected(null)} />;
  }

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg font-semibold tracking-tight">Conversation Analysis</h1>
        <p className="text-xs text-muted-foreground">
          Full transcripts with the security verdict for every turn
        </p>
      </header>

      <Card className="scroll-x">
        {list.isLoading ? (
          <div className="flex justify-center py-12">
            <Spinner />
          </div>
        ) : list.isError ? (
          <ErrorState message={apiError(list.error)} onRetry={list.refetch} />
        ) : (list.data?.items ?? []).length === 0 ? (
          <EmptyState
            title="No conversations yet"
            hint="Conversations appear once a user chats with the assistant."
          />
        ) : (
          <table className="data">
            <thead>
              <tr>
                <th>Conversation</th>
                <th>User</th>
                <th>Messages</th>
                <th>Peak risk</th>
                <th>Denied</th>
                <th>Updated</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((c: any) => (
                <tr key={c.id} onClick={() => setSelected(c.id)} className="cursor-pointer">
                  <td className="max-w-[280px] truncate">{c.title}</td>
                  <td>
                    <span className="block text-xs font-medium">{c.user_email}</span>
                    <span className="block text-[11px] text-muted-foreground">
                      {c.user_name || "—"}
                      {c.user_role ? ` · ${c.user_role}` : ""}
                    </span>
                  </td>
                  <td className="mono text-xs">{c.message_count}</td>
                  <td>
                    <RiskScore score={c.max_risk_score ?? 0} />
                  </td>
                  <td className="mono text-xs">
                    {c.blocked_count > 0 ? (
                      <span style={{ color: "hsl(var(--block))" }}>{c.blocked_count}</span>
                    ) : (
                      "0"
                    )}
                  </td>
                  <td className="whitespace-nowrap text-xs text-muted-foreground">
                    {fmtDateTime(c.updated_at)}
                  </td>
                  <td>
                    <ArrowRight className="h-3.5 w-3.5 text-muted-foreground" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}

// --------------------------------------------------------------------------
function ConversationDetail({ id, onBack }: { id: string; onBack: () => void }) {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["admin-conversation", id],
    queryFn: () => admin.conversation(id),
  });

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Spinner className="h-6 w-6" />
      </div>
    );
  }
  if (isError) return <ErrorState message={apiError(error)} />;

  return (
    <div className="space-y-4">
      <header className="flex items-start gap-3">
        <Button variant="ghost" size="icon" onClick={onBack}>
          <ArrowLeft className="h-4 w-4" />
        </Button>
        <div className="min-w-0">
          <h1 className="truncate text-lg font-semibold tracking-tight">{data.title}</h1>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
            <span className="font-medium text-foreground">{data.user_email}</span>
            {data.identity?.full_name ? <span>{data.identity.full_name}</span> : null}
            {data.identity?.role ? (
              <span className="badge bg-muted text-muted-foreground ring-border">
                {data.identity.role}
              </span>
            ) : null}
            {data.identity && data.identity.known === false ? (
              <span className="badge decision-MODIFY">account removed</span>
            ) : null}
            <span>· peak risk {Number(data.max_risk_score ?? 0).toFixed(0)}</span>
            <span>· {data.blocked_count ?? 0} denied</span>
          </div>
        </div>
      </header>

      {/*
        The security story runs alongside the transcript: user turn → analysis →
        decision → assistant reply. Reading them apart is what makes multi-turn
        attacks hard to see, so they are deliberately interleaved here.
      */}
      <div className="space-y-3">
        {(data.messages ?? []).map((m: any) => (
          <div key={m.id} className="grid gap-3 lg:grid-cols-[1fr_360px]">
            <Card
              className={cn(
                "p-3",
                m.role === "user" ? "border-l-2 border-l-primary" : "bg-muted/30",
              )}
            >
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <span className="stat-label">{m.role}</span>
                <span className="text-[11px] text-muted-foreground">
                  {fmtDateTime(m.created_at)}
                  {m.latency_ms ? ` · ${fmtMs(m.latency_ms)}` : ""}
                </span>
              </div>
              <p className="whitespace-pre-wrap break-words text-sm leading-relaxed">{m.content}</p>
            </Card>

            {m.role === "user" && m.decision ? (
              <Card className="p-3">
                <div className="mb-2 flex flex-wrap items-center gap-1.5">
                  <DecisionBadge decision={m.decision} />
                  <AttackBadge attack={m.attack ?? "SAFE"} />
                  <RiskScore score={m.risk_score ?? 0} />
                </div>
                {m.security_meta?.reasoning ? (
                  <p className="text-xs leading-relaxed text-muted-foreground">
                    {m.security_meta.reasoning}
                  </p>
                ) : (
                  <p className="text-xs text-muted-foreground">No adversarial signal detected.</p>
                )}
                {(m.security_meta?.owasp ?? []).length ? (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {m.security_meta.owasp.map((o: string) => (
                      <span key={o} className="badge bg-muted text-muted-foreground ring-border">
                        {o}
                      </span>
                    ))}
                  </div>
                ) : null}
              </Card>
            ) : (
              <div className="hidden lg:block" />
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
