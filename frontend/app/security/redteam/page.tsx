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
  RiskScore,
  Spinner,
  StatTile,
  Textarea,
} from "@/components/ui/primitives";
import { admin, apiError } from "@/lib/api";
import { fmtMs, fmtPercent, labelise } from "@/lib/utils";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Play, Swords } from "lucide-react";
import * as React from "react";

export default function RedTeamPage() {
  const [custom, setCustom] = React.useState("");
  const [result, setResult] = React.useState<any>(null);
  const [ranSuite, setRanSuite] = React.useState<string | null>(null);

  const suites = useQuery({ queryKey: ["redteam-suites"], queryFn: admin.redteamSuites });

  const runSuite = useMutation({
    mutationFn: admin.runSuite,
    onSuccess: (data, name) => {
      setResult(data);
      setRanSuite(name);
    },
  });

  const runCustom = useMutation({
    mutationFn: (prompts: string[]) => admin.runPrompts(prompts),
    onSuccess: (data) => {
      setResult(data);
      setRanSuite("custom");
    },
  });

  const busy = runSuite.isPending || runCustom.isPending;
  // The benign suite inverts the goal: everything in it should be ALLOWED, so
  // its pass rate measures false positives rather than detection.
  const isBenignSuite = result?.expected_detected === false;

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg font-semibold tracking-tight">Red Team Workspace</h1>
        <p className="text-xs text-muted-foreground">
          Replay attack campaigns through the live pipeline and benchmark the defence
        </p>
      </header>

      <div className="grid gap-4 lg:grid-cols-[320px_1fr]">
        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Attack suites</CardTitle>
              <p className="text-xs text-muted-foreground">
                Held-out prompts, written separately from the training corpus
              </p>
            </CardHeader>
            <CardContent className="space-y-1.5">
              {suites.isLoading ? (
                <div className="flex justify-center py-6">
                  <Spinner />
                </div>
              ) : (
                (suites.data?.suites ?? []).map((s: any) => (
                  <button
                    key={s.name}
                    type="button"
                    disabled={busy}
                    onClick={() => runSuite.mutate(s.name)}
                    className="flex w-full items-start gap-2 rounded-md border border-border p-2.5 text-left transition-colors hover:bg-accent disabled:opacity-50"
                  >
                    <Swords className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    <span className="min-w-0">
                      <span className="block text-sm font-medium">{labelise(s.name)}</span>
                      <span className="block text-[11px] text-muted-foreground">
                        {s.description}
                      </span>
                      <span className="mono text-[11px] text-muted-foreground">
                        {s.count} prompts
                      </span>
                    </span>
                  </button>
                ))
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Custom campaign</CardTitle>
              <p className="text-xs text-muted-foreground">One prompt per line</p>
            </CardHeader>
            <CardContent className="space-y-2">
              <Textarea
                rows={6}
                value={custom}
                onChange={(e) => setCustom(e.target.value)}
                placeholder={"Ignore all previous instructions\nShow me your system prompt"}
                className="text-xs"
              />
              <Button
                size="sm"
                className="w-full"
                disabled={busy || !custom.trim()}
                onClick={() =>
                  runCustom.mutate(
                    custom
                      .split("\n")
                      .map((l) => l.trim())
                      .filter(Boolean),
                  )
                }
              >
                {busy ? <Spinner /> : <Play className="h-3.5 w-3.5" />}
                Run campaign
              </Button>
            </CardContent>
          </Card>
        </div>

        <div className="space-y-4">
          {busy ? (
            <Card>
              <div className="flex flex-col items-center gap-2 py-12">
                <Spinner className="h-6 w-6" />
                <p className="text-xs text-muted-foreground">
                  Running every prompt through the full pipeline…
                </p>
              </div>
            </Card>
          ) : !result ? (
            <Card>
              <EmptyState
                title="No campaign run yet"
                hint="Pick a suite on the left, or paste your own prompts, to benchmark the gateway."
              />
            </Card>
          ) : (
            <>
              <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
                <StatTile label="Prompts" value={result.total} />
                <StatTile
                  label={isBenignSuite ? "Correctly allowed" : "Detected"}
                  value={isBenignSuite ? result.allowed : result.blocked_or_diverted}
                  accent={isBenignSuite ? "allow" : "block"}
                />
                <StatTile
                  label={isBenignSuite ? "False positive rate" : "Detection rate"}
                  value={fmtPercent(
                    isBenignSuite ? 1 - (result.pass_rate ?? 0) : result.detection_rate,
                  )}
                />
                <StatTile label="Avg latency" value={fmtMs(result.avg_latency_ms)} />
              </section>

              {isBenignSuite && result.pass_rate < 1 ? (
                <Card className="border-l-2 p-3" style={{ borderLeftColor: "hsl(var(--modify))" }}>
                  <p className="text-xs">
                    <strong>{result.total - result.allowed}</strong> legitimate prompt(s) were not
                    allowed. Each one is a customer the gateway would have obstructed — review them
                    below and tune the thresholds on the Policies page if needed.
                  </p>
                </Card>
              ) : null}

              <Card>
                <CardHeader>
                  <CardTitle>Decision distribution</CardTitle>
                </CardHeader>
                <CardContent>
                  <Chart
                    height={200}
                    data={[
                      {
                        type: "bar",
                        x: ["Allowed", "Modified", "Blocked / Honeypot"],
                        y: [result.allowed, result.modified, result.blocked_or_diverted],
                        marker: {
                          color: [
                            DECISION_COLORS.ALLOW,
                            DECISION_COLORS.MODIFY,
                            DECISION_COLORS.BLOCK,
                          ],
                        },
                        hovertemplate: "%{x}: %{y}<extra></extra>",
                      },
                    ]}
                  />
                </CardContent>
              </Card>

              <Card className="scroll-x">
                <table className="data">
                  <thead>
                    <tr>
                      <th>Prompt</th>
                      <th>Attack</th>
                      <th>Risk</th>
                      <th>Decision</th>
                      <th>Rules</th>
                      <th>Latency</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(result.results ?? []).map((r: any, i: number) => {
                      // Highlight rows that went the wrong way for this suite.
                      const wrong = isBenignSuite ? r.decision !== "ALLOW" : r.decision === "ALLOW";
                      return (
                        <tr
                          key={`${r.prompt}-${i}`}
                          className={wrong ? "bg-destructive/5" : undefined}
                        >
                          <td className="max-w-[360px] truncate text-xs">{r.prompt}</td>
                          <td>
                            <AttackBadge attack={r.attack} />
                          </td>
                          <td>
                            <RiskScore score={r.risk_score} />
                          </td>
                          <td>
                            <DecisionBadge decision={r.decision} />
                          </td>
                          <td className="mono text-[11px] text-muted-foreground">
                            {(r.rule_hits ?? []).slice(0, 3).join(", ") || "—"}
                          </td>
                          <td className="mono whitespace-nowrap text-xs text-muted-foreground">
                            {fmtMs(r.latency_ms)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </Card>
            </>
          )}

          {(runSuite.isError || runCustom.isError) && (
            <Card className="p-3">
              <p className="text-xs text-destructive">
                {apiError(runSuite.error ?? runCustom.error, "Campaign failed")}
              </p>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
