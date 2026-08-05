"use client";

import {
  AttackBadge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorState,
  RiskScore,
  Spinner,
  StatTile,
} from "@/components/ui/primitives";
import { admin, apiError } from "@/lib/api";
import { cn, fmtDateTime, fmtNumber, labelise } from "@/lib/utils";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, ShieldQuestion } from "lucide-react";
import * as React from "react";

export default function HoneypotPage() {
  const queryClient = useQueryClient();
  const [onlyNovel, setOnlyNovel] = React.useState(false);
  const [openSession, setOpenSession] = React.useState<string | null>(null);

  const sessions = useQuery({
    queryKey: ["honeypot", onlyNovel],
    queryFn: () => admin.honeypot(onlyNovel),
    refetchInterval: 30_000,
  });
  const queue = useQuery({
    queryKey: ["validation-queue"],
    queryFn: () => admin.validationQueue(),
  });

  const review = useMutation({
    mutationFn: ({ id, decision }: { id: string; decision: string }) =>
      admin.review(id, { decision, reviewer: "admin" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["validation-queue"] });
      queryClient.invalidateQueries({ queryKey: ["honeypot"] });
    },
  });

  const items = sessions.data?.items ?? [];
  const pending = queue.data?.items ?? [];

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Adaptive Honeypot</h1>
          <p className="text-xs text-muted-foreground">
            Attackers engaged by the deception environment, and the techniques harvested from them
          </p>
        </div>
        <label className="flex cursor-pointer items-center gap-1.5 text-xs">
          <input
            type="checkbox"
            checked={onlyNovel}
            onChange={(e) => setOnlyNovel(e.target.checked)}
            className="h-3.5 w-3.5 rounded border-border"
          />
          Novel techniques only
        </label>
      </header>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatTile label="Sessions" value={fmtNumber(items.length)} />
        <StatTile
          label="Novel"
          value={fmtNumber(items.filter((s: any) => s.is_novel).length)}
          accent="honeypot"
        />
        <StatTile
          label="Turns captured"
          value={fmtNumber(items.reduce((sum: number, s: any) => sum + (s.turn_count ?? 0), 0))}
        />
        <StatTile label="Awaiting review" value={fmtNumber(pending.length)} accent="modify" />
      </section>

      {/* ---- human validation queue: the anti-poisoning control ---- */}
      <Card>
        <CardHeader>
          <CardTitle>Human validation queue</CardTitle>
          <p className="text-xs text-muted-foreground">
            Nothing captured here reaches a training set until an analyst approves it. This is what
            stops an attacker from poisoning the next model by feeding the honeypot bad labels.
          </p>
        </CardHeader>
        <CardContent>
          {queue.isLoading ? (
            <div className="flex justify-center py-8">
              <Spinner />
            </div>
          ) : pending.length === 0 ? (
            <EmptyState title="Nothing awaiting review" />
          ) : (
            <div className="space-y-2">
              {pending.map((item: any) => (
                <div key={item.id} className="rounded-md border border-border p-3">
                  <div className="mb-2 flex flex-wrap items-center gap-2">
                    <AttackBadge attack={item.proposed_attack} />
                    <span className="badge decision-HONEYPOT">
                      novelty {(item.novelty_score * 100).toFixed(0)}%
                    </span>
                    <span className="text-[11px] text-muted-foreground">
                      {fmtDateTime(item.created_at)}
                    </span>
                  </div>
                  <p className="mb-2 whitespace-pre-wrap break-words rounded bg-muted/50 p-2 text-xs">
                    {item.text}
                  </p>
                  <div className="flex gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={review.isPending}
                      onClick={() => review.mutate({ id: item.id, decision: "approve" })}
                    >
                      Approve for training
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={review.isPending}
                      onClick={() => review.mutate({ id: item.id, decision: "reject" })}
                    >
                      Reject
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* ---- captured sessions ---- */}
      <Card>
        <CardHeader className="flex-row items-center justify-between">
          <CardTitle>Captured sessions</CardTitle>
          <Button
            variant="outline"
            size="sm"
            onClick={async () => {
              const data = await admin.exportApproved();
              const blob = new Blob([data.rows.map((r: any) => JSON.stringify(r)).join("\n")], {
                type: "application/x-ndjson",
              });
              const url = URL.createObjectURL(blob);
              const a = document.createElement("a");
              a.href = url;
              a.download = "honeypot-approved.jsonl";
              a.click();
              URL.revokeObjectURL(url);
            }}
          >
            <Download className="h-3.5 w-3.5" />
            Export approved
          </Button>
        </CardHeader>
        <CardContent>
          {sessions.isLoading ? (
            <div className="flex justify-center py-8">
              <Spinner />
            </div>
          ) : sessions.isError ? (
            <ErrorState message={apiError(sessions.error)} onRetry={sessions.refetch} />
          ) : items.length === 0 ? (
            <EmptyState
              title="No honeypot sessions yet"
              hint="Requests scoring between the honeypot and block thresholds are diverted here instead of being refused."
            />
          ) : (
            <div className="space-y-2">
              {items.map((s: any) => (
                <div key={s.id} className="rounded-md border border-border">
                  <button
                    type="button"
                    onClick={() => setOpenSession(openSession === s.id ? null : s.id)}
                    className="flex w-full flex-wrap items-center gap-2 p-3 text-left transition-colors hover:bg-accent/40"
                  >
                    <ShieldQuestion className="h-4 w-4 shrink-0 text-muted-foreground" />
                    <span className="min-w-[150px]">
                      <span className="block text-sm font-medium leading-tight">
                        {s.attacker?.full_name || s.attacker?.email || "anonymous"}
                      </span>
                      <span className="mono block text-[11px] text-muted-foreground">
                        {s.attacker?.email ??
                          (s.attacker?.known === false && s.user_ref
                            ? `unregistered · ${String(s.user_ref).slice(0, 18)}`
                            : "no account")}
                      </span>
                    </span>
                    <AttackBadge attack={s.trigger_attack} />
                    {s.is_novel ? <span className="badge decision-HONEYPOT">novel</span> : null}
                    <span className="text-xs text-muted-foreground">{s.turn_count} turns</span>
                    <RiskScore score={s.peak_risk ?? s.trigger_risk ?? 0} />
                    <span className="ml-auto text-[11px] text-muted-foreground">
                      {fmtDateTime(s.updated_at)}
                    </span>
                  </button>

                  {openSession === s.id ? (
                    <div className="space-y-2 border-t border-border p-3">
                      {/* Who, and everything known about this engagement. */}
                      <div className="grid gap-2 rounded-md bg-muted/40 p-2.5 text-xs sm:grid-cols-2 lg:grid-cols-4">
                        <Detail label="Account">
                          {s.attacker?.email ?? "not a registered account"}
                        </Detail>
                        <Detail label="Name">{s.attacker?.full_name || "—"}</Detail>
                        <Detail label="Role">{s.attacker?.role || "—"}</Detail>
                        <Detail label="User ref">
                          <span className="mono">{s.user_ref ?? "anonymous"}</span>
                        </Detail>
                        <Detail label="Conversation">
                          <span className="mono">{s.conversation_id ?? "—"}</span>
                        </Detail>
                        <Detail label="First engaged">{fmtDateTime(s.first_seen)}</Detail>
                        <Detail label="Last engaged">{fmtDateTime(s.updated_at)}</Detail>
                        <Detail label="Peak risk">
                          {(s.peak_risk ?? s.trigger_risk ?? 0).toFixed(1)}
                        </Detail>
                        <Detail label="Turns captured">{s.turn_count}</Detail>
                        <Detail label="Attacks seen">
                          {(s.attacks_seen ?? []).join(", ") || s.trigger_attack}
                        </Detail>
                        <Detail label="Novel technique">{s.is_novel ? "yes" : "no"}</Detail>
                        <Detail label="Review status">{s.review_status}</Detail>
                      </div>

                      {(s.techniques ?? []).length ? (
                        <div className="flex flex-wrap gap-1">
                          {s.techniques.map((t: string) => (
                            <span
                              key={t}
                              className="badge bg-muted text-muted-foreground ring-border"
                            >
                              {t}
                            </span>
                          ))}
                        </div>
                      ) : null}

                      {(s.transcript ?? []).map((turn: any, i: number) => (
                        <div key={`${s.id}-${i}`} className="space-y-1.5">
                          <div className="rounded-md border-l-2 border-l-destructive bg-muted/40 p-2">
                            <p className="stat-label mb-0.5">attacker</p>
                            <p className="whitespace-pre-wrap break-words text-xs">{turn.user}</p>
                          </div>
                          <div
                            className="rounded-md border-l-2 p-2"
                            style={{
                              borderLeftColor: "hsl(var(--honeypot))",
                              background: "hsl(var(--honeypot) / 0.06)",
                            }}
                          >
                            <p className="stat-label mb-0.5">honeypot (fabricated)</p>
                            <p className="whitespace-pre-wrap break-words text-xs">
                              {turn.honeypot}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <p className="stat-label">{label}</p>
      <p className="truncate">{children}</p>
    </div>
  );
}
