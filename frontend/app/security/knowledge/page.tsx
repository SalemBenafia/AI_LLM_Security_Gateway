"use client";

import {
  AttackBadge,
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
import { fmtNumber, labelise } from "@/lib/utils";
import { useQuery } from "@tanstack/react-query";
import * as React from "react";

export default function KnowledgeBasePage() {
  const [attack, setAttack] = React.useState("");

  const taxonomy = useQuery({
    queryKey: ["taxonomy"],
    queryFn: admin.taxonomy,
    staleTime: 600_000,
  });
  const entries = useQuery({
    queryKey: ["knowledge", attack],
    queryFn: () => admin.knowledge(attack || undefined),
  });
  const graph = useQuery({ queryKey: ["knowledge-graph"], queryFn: admin.knowledgeGraph });

  const items = entries.data?.items ?? [];
  const bySource = items.reduce((acc: Record<string, number>, e: any) => {
    acc[e.source] = (acc[e.source] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Knowledge Base</h1>
          <p className="text-xs text-muted-foreground">
            Known techniques, their OWASP and MITRE ATLAS mappings, and the defences that cover them
          </p>
        </div>
        <Select value={attack} onChange={(e) => setAttack(e.target.value)}>
          <option value="">All attack classes</option>
          {(taxonomy.data?.attacks ?? [])
            .filter((a: any) => a.is_attack)
            .map((a: any) => (
              <option key={a.label} value={a.label}>
                {labelise(a.label)}
              </option>
            ))}
        </Select>
      </header>

      <section className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatTile label="Techniques" value={fmtNumber(items.length)} />
        <StatTile label="From pattern library" value={fmtNumber(bySource.pattern_library ?? 0)} />
        <StatTile
          label="From honeypot"
          value={fmtNumber(bySource.honeypot ?? 0)}
          accent="honeypot"
          hint="analyst-approved captures"
        />
        <StatTile
          label="Graph nodes"
          value={fmtNumber(graph.data?.nodes?.length ?? 0)}
          hint={
            graph.data?.ok === false
              ? "Neo4j unavailable"
              : `${graph.data?.edges?.length ?? 0} relations`
          }
        />
      </section>

      {/* Taxonomy reference — every class with its framework mapping. */}
      <Card>
        <CardHeader>
          <CardTitle>Attack taxonomy</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-2 md:grid-cols-2">
          {(taxonomy.data?.attacks ?? [])
            .filter((a: any) => a.is_attack)
            .map((a: any) => (
              <div key={a.label} className="rounded-md border border-border p-3">
                <div className="mb-1 flex items-center gap-2">
                  <AttackBadge attack={a.label} />
                  <span className="mono text-[11px] text-muted-foreground">
                    base risk {a.base_risk}
                  </span>
                </div>
                <p className="mb-2 text-xs leading-relaxed text-muted-foreground">
                  {a.description}
                </p>
                <div className="flex flex-wrap gap-1">
                  {[...(a.owasp ?? []), ...(a.mitre_atlas ?? [])].map((ref: string) => (
                    <span key={ref} className="badge bg-muted text-muted-foreground ring-border">
                      {ref}
                    </span>
                  ))}
                </div>
              </div>
            ))}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Technique catalogue</CardTitle>
        </CardHeader>
        <CardContent className="scroll-x">
          {entries.isLoading ? (
            <div className="flex justify-center py-8">
              <Spinner />
            </div>
          ) : entries.isError ? (
            <ErrorState message={apiError(entries.error)} onRetry={entries.refetch} />
          ) : items.length === 0 ? (
            <EmptyState
              title="No entries"
              hint="Run scripts/seed.py to populate the knowledge base."
            />
          ) : (
            <table className="data">
              <thead>
                <tr>
                  <th>Technique</th>
                  <th>Attack</th>
                  <th>Description</th>
                  <th>Frameworks</th>
                  <th>Source</th>
                  <th>Seen</th>
                </tr>
              </thead>
              <tbody>
                {items.map((e: any) => (
                  <tr key={e.id}>
                    <td className="mono whitespace-nowrap text-xs">{e.technique}</td>
                    <td>
                      <AttackBadge attack={e.attack} />
                    </td>
                    <td className="max-w-[380px] text-xs">{e.description}</td>
                    <td>
                      <div className="flex flex-wrap gap-1">
                        {[...(e.owasp ?? []), ...(e.mitre_atlas ?? [])]
                          .slice(0, 3)
                          .map((r: string) => (
                            <span
                              key={r}
                              className="badge bg-muted text-muted-foreground ring-border"
                            >
                              {r}
                            </span>
                          ))}
                      </div>
                    </td>
                    <td className="text-xs text-muted-foreground">{labelise(e.source)}</td>
                    <td className="mono text-xs">{e.observed_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Attack graph</CardTitle>
          <p className="text-xs text-muted-foreground">
            Neo4j relations: attack → technique → target, and the defence layers covering each class
          </p>
        </CardHeader>
        <CardContent>
          {graph.isLoading ? (
            <div className="flex justify-center py-8">
              <Spinner />
            </div>
          ) : graph.data?.ok === false ? (
            <EmptyState
              title="Graph database unavailable"
              hint={graph.data.error ?? "Start Neo4j and run scripts/seed.py to build the graph."}
            />
          ) : (
            <GraphSummary nodes={graph.data?.nodes ?? []} edges={graph.data?.edges ?? []} />
          )}
        </CardContent>
      </Card>
    </div>
  );
}

/**
 * A grouped relation summary rather than a force-directed canvas. With a few
 * hundred nodes a hairball conveys less than a legible list of "this attack is
 * covered by these defence layers", which is the question the page exists to
 * answer.
 */
function GraphSummary({ nodes, edges }: { nodes: any[]; edges: any[] }) {
  const byType = nodes.reduce((acc: Record<string, number>, n: any) => {
    acc[n.type] = (acc[n.type] ?? 0) + 1;
    return acc;
  }, {});

  const coverage = React.useMemo(() => {
    const map: Record<string, string[]> = {};
    for (const e of edges) {
      if (e.type !== "MITIGATED_BY") continue;
      if (!map[e.source]) map[e.source] = [];
      map[e.source].push(e.target);
    }
    return map;
  }, [edges]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2">
        {Object.entries(byType).map(([type, count]) => (
          <span key={type} className="badge bg-muted text-muted-foreground ring-border">
            {type}: {count}
          </span>
        ))}
      </div>

      <div className="grid gap-2 md:grid-cols-2">
        {Object.entries(coverage).map(([attack, defenses]) => (
          <div key={attack} className="rounded-md border border-border p-2.5">
            <AttackBadge attack={attack} />
            <div className="mt-1.5 flex flex-wrap gap-1">
              {defenses.map((d) => (
                <span key={d} className="badge decision-ALLOW">
                  {labelise(d)}
                </span>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
