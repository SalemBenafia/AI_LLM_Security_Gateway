"use client";

import {
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorState,
  Input,
  Label,
  Spinner,
  Textarea,
} from "@/components/ui/primitives";
import { admin, apiError } from "@/lib/api";
import { fmtDateTime } from "@/lib/utils";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Save } from "lucide-react";
import * as React from "react";

interface Draft {
  modify_threshold: number;
  honeypot_threshold: number;
  block_threshold: number;
  honeypot_enabled: boolean;
  reasoning_enabled: boolean;
  output_filter_enabled: boolean;
  rate_limit_per_minute: number;
  modification_template: string;
}

export default function PoliciesPage() {
  const queryClient = useQueryClient();
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["policy"],
    queryFn: admin.policy,
  });

  const [draft, setDraft] = React.useState<Draft | null>(null);

  React.useEffect(() => {
    if (data?.active && !draft) {
      const a = data.active;
      setDraft({
        modify_threshold: a.modify_threshold,
        honeypot_threshold: a.honeypot_threshold,
        block_threshold: a.block_threshold,
        honeypot_enabled: a.honeypot_enabled,
        reasoning_enabled: a.reasoning_enabled,
        output_filter_enabled: a.output_filter_enabled,
        rate_limit_per_minute: a.rate_limit_per_minute,
        modification_template: a.modification_template ?? "",
      });
    }
  }, [data, draft]);

  const save = useMutation({
    mutationFn: (body: Draft) => admin.updatePolicy({ ...body }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["policy"] }),
  });

  if (isLoading || !draft) {
    return (
      <div className="flex h-64 items-center justify-center">
        <Spinner className="h-6 w-6" />
      </div>
    );
  }
  if (isError) return <ErrorState message={apiError(error)} onRetry={refetch} />;

  // The backend enforces this ordering too; validating here gives immediate
  // feedback instead of a round-trip to find out the form was invalid.
  const orderingValid =
    draft.modify_threshold <= draft.honeypot_threshold &&
    draft.honeypot_threshold <= draft.block_threshold;

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Security Policies</h1>
          <p className="text-xs text-muted-foreground">
            Enforcement thresholds are evaluated by OPA at request time — changes take effect within
            seconds, with no redeploy and no retraining
          </p>
        </div>
        <Button disabled={!orderingValid || save.isPending} onClick={() => save.mutate(draft)}>
          {save.isPending ? <Spinner /> : <Save className="h-4 w-4" />}
          Save policy
        </Button>
      </header>

      {!orderingValid ? (
        <Card className="border-l-2 p-3" style={{ borderLeftColor: "hsl(var(--block))" }}>
          <p className="text-xs text-destructive">
            Thresholds must satisfy modify ≤ honeypot ≤ block. A honeypot band above the block
            threshold could never trigger.
          </p>
        </Card>
      ) : null}

      {save.isSuccess ? (
        <Card className="border-l-2 p-3" style={{ borderLeftColor: "hsl(var(--allow))" }}>
          <p className="text-xs">Policy saved. The gateway picks it up within 10 seconds.</p>
        </Card>
      ) : null}
      {save.isError ? (
        <Card className="border-l-2 p-3" style={{ borderLeftColor: "hsl(var(--block))" }}>
          <p className="text-xs text-destructive">
            {apiError(save.error, "Could not save policy")}
          </p>
        </Card>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Risk thresholds</CardTitle>
            <p className="text-xs text-muted-foreground">
              Where each decision band begins, on the 0–100 calibrated risk score
            </p>
          </CardHeader>
          <CardContent className="space-y-4">
            <ThresholdSlider
              label="Modify"
              hint="Above this, the request is forwarded with a hardening instruction"
              accent="modify"
              value={draft.modify_threshold}
              onChange={(v) => setDraft({ ...draft, modify_threshold: v })}
            />
            <ThresholdSlider
              label="Honeypot"
              hint="Above this, the request is diverted to the deception environment"
              accent="honeypot"
              value={draft.honeypot_threshold}
              onChange={(v) => setDraft({ ...draft, honeypot_threshold: v })}
            />
            <ThresholdSlider
              label="Block"
              hint="Above this, the request is refused outright"
              accent="block"
              value={draft.block_threshold}
              onChange={(v) => setDraft({ ...draft, block_threshold: v })}
            />

            {/* Visual band strip — makes the ordering constraint obvious. */}
            <div className="space-y-1">
              <p className="stat-label">Decision bands</p>
              <div className="flex h-3 overflow-hidden rounded-full">
                <div
                  style={{ width: `${draft.modify_threshold}%`, background: "hsl(var(--allow))" }}
                />
                <div
                  style={{
                    width: `${Math.max(0, draft.honeypot_threshold - draft.modify_threshold)}%`,
                    background: "hsl(var(--modify))",
                  }}
                />
                <div
                  style={{
                    width: `${Math.max(0, draft.block_threshold - draft.honeypot_threshold)}%`,
                    background: "hsl(var(--honeypot))",
                  }}
                />
                <div
                  style={{
                    width: `${Math.max(0, 100 - draft.block_threshold)}%`,
                    background: "hsl(var(--block))",
                  }}
                />
              </div>
              <div className="flex justify-between text-[10px] text-muted-foreground">
                <span>0 · allow</span>
                <span>100 · block</span>
              </div>
            </div>
          </CardContent>
        </Card>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Defence layers</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              <Toggle
                label="Adaptive honeypot"
                hint="Engage high-risk sessions instead of refusing them"
                checked={draft.honeypot_enabled}
                onChange={(v) => setDraft({ ...draft, honeypot_enabled: v })}
              />
              <Toggle
                label="Threat reasoning agent"
                hint="Qwen LoRA conversation analysis (adds latency, catches unknown attacks)"
                checked={draft.reasoning_enabled}
                onChange={(v) => setDraft({ ...draft, reasoning_enabled: v })}
              />
              <Toggle
                label="Output filter"
                hint="Inspect the model's response for prompt leakage and secret egress"
                checked={draft.output_filter_enabled}
                onChange={(v) => setDraft({ ...draft, output_filter_enabled: v })}
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Rate limit</CardTitle>
            </CardHeader>
            <CardContent>
              <Label htmlFor="rate">Requests per minute per user</Label>
              <Input
                id="rate"
                type="number"
                min={1}
                max={10000}
                value={draft.rate_limit_per_minute}
                onChange={(e) =>
                  setDraft({ ...draft, rate_limit_per_minute: Number(e.target.value) })
                }
                className="mt-1.5"
              />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Modification notice</CardTitle>
              <p className="text-xs text-muted-foreground">
                Shown when a response has been constrained
              </p>
            </CardHeader>
            <CardContent>
              <Textarea
                rows={3}
                value={draft.modification_template}
                onChange={(e) => setDraft({ ...draft, modification_template: e.target.value })}
                className="text-xs"
              />
            </CardContent>
          </Card>
        </div>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Change history</CardTitle>
          <p className="text-xs text-muted-foreground">
            Policy updates are append-only, so loosened enforcement is always attributable
          </p>
        </CardHeader>
        <CardContent className="scroll-x">
          <table className="data">
            <thead>
              <tr>
                <th>When</th>
                <th>Modify</th>
                <th>Honeypot</th>
                <th>Block</th>
                <th>Honeypot on</th>
                <th>Updated by</th>
                <th>Active</th>
              </tr>
            </thead>
            <tbody>
              {(data.history ?? []).map((h: any) => (
                <tr key={h.id}>
                  <td className="whitespace-nowrap text-xs">{fmtDateTime(h.created_at)}</td>
                  <td className="mono text-xs">{h.modify_threshold}</td>
                  <td className="mono text-xs">{h.honeypot_threshold}</td>
                  <td className="mono text-xs">{h.block_threshold}</td>
                  <td className="text-xs">{h.honeypot_enabled ? "yes" : "no"}</td>
                  <td className="text-xs">{h.updated_by ?? "system"}</td>
                  <td className="text-xs">{h.is_active ? "●" : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </CardContent>
      </Card>
    </div>
  );
}

function ThresholdSlider({
  label,
  hint,
  value,
  onChange,
  accent,
}: {
  label: string;
  hint: string;
  value: number;
  onChange: (v: number) => void;
  accent: string;
}) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between">
        <Label>{label}</Label>
        <span className="mono text-sm tabular-nums" style={{ color: `hsl(var(--${accent}))` }}>
          {value}
        </span>
      </div>
      <input
        type="range"
        min={0}
        max={100}
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
        className="w-full accent-primary"
        aria-label={label}
      />
      <p className="text-[11px] text-muted-foreground">{hint}</p>
    </div>
  );
}

function Toggle({
  label,
  hint,
  checked,
  onChange,
}: {
  label: string;
  hint: string;
  checked: boolean;
  onChange: (v: boolean) => void;
}) {
  return (
    <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-border p-2.5">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-4 w-4 rounded border-border"
      />
      <span className="min-w-0">
        <span className="block text-sm font-medium">{label}</span>
        <span className="block text-[11px] text-muted-foreground">{hint}</span>
      </span>
    </label>
  );
}
