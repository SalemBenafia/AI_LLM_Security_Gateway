"use client";

import {
  AttackBadge,
  Button,
  Card,
  DecisionBadge,
  EmptyState,
  IdentityCell,
  RiskScore,
  Spinner,
} from "@/components/ui/primitives";
import { type SecurityEvent, admin, eventsSocketUrl } from "@/lib/api";
import { fmtMs, fmtTime } from "@/lib/utils";
import { useQuery } from "@tanstack/react-query";
import { Pause, Play, Radio } from "lucide-react";
import * as React from "react";

const MAX_ROWS = 250;

export default function LiveMonitorPage() {
  const [events, setEvents] = React.useState<SecurityEvent[]>([]);
  const [connected, setConnected] = React.useState(false);
  const [paused, setPaused] = React.useState(false);
  const pausedRef = React.useRef(paused);
  pausedRef.current = paused;

  // Seed from history so the page is useful immediately rather than empty until
  // the next request happens to arrive.
  const seed = useQuery({
    queryKey: ["monitor-seed"],
    queryFn: () => admin.events({ limit: 60 }),
    staleTime: 0,
    // Polling backs up the WebSocket rather than replacing it. If the socket
    // drops — a backend restart, a proxy timeout — the page would otherwise sit
    // silently showing stale traffic, which is the worst failure mode for a
    // monitor. Paused while the operator has paused the feed.
    refetchInterval: paused ? false : 15_000,
  });

  React.useEffect(() => {
    if (seed.data?.items) setEvents(seed.data.items);
  }, [seed.data]);

  React.useEffect(() => {
    let socket: WebSocket | null = null;
    let retry: ReturnType<typeof setTimeout> | null = null;
    let closed = false;

    function connect() {
      socket = new WebSocket(eventsSocketUrl());

      socket.onopen = () => setConnected(true);
      socket.onmessage = (message) => {
        if (pausedRef.current) return;
        try {
          const event = JSON.parse(message.data);
          if (event?.type !== "security_event") return;
          setEvents((prev) => [event, ...prev].slice(0, MAX_ROWS));
        } catch {
          /* a malformed frame must not kill the feed */
        }
      };
      socket.onclose = () => {
        setConnected(false);
        // Reconnect with a fixed delay: the dashboard is long-lived and a
        // backend restart should not require a page refresh.
        if (!closed) retry = setTimeout(connect, 3000);
      };
      socket.onerror = () => socket?.close();
    }

    connect();
    return () => {
      closed = true;
      if (retry) clearTimeout(retry);
      socket?.close();
    };
  }, []);

  return (
    <div className="space-y-4">
      <header className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">Live Security Monitor</h1>
          <p className="text-xs text-muted-foreground">
            Every request the gateway analyses, as it happens
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1.5 text-xs">
            <Radio
              className="h-3.5 w-3.5"
              style={{ color: connected ? "hsl(var(--allow))" : "hsl(var(--block))" }}
            />
            <span className={connected ? "" : "text-muted-foreground"}>
              {connected ? "Connected" : "Reconnecting…"}
            </span>
          </span>
          <Button variant="outline" size="sm" onClick={() => setPaused((p) => !p)}>
            {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
            {paused ? "Resume" : "Pause"}
          </Button>
        </div>
      </header>

      <Card className="scroll-x">
        {seed.isLoading ? (
          <div className="flex justify-center py-12">
            <Spinner />
          </div>
        ) : events.length === 0 ? (
          <EmptyState
            title="Waiting for traffic"
            hint="Send a message from the chat client or run a Red Team campaign to see live analysis."
          />
        ) : (
          <table className="data">
            <thead>
              <tr>
                <th>Time</th>
                <th>User</th>
                <th>Prompt</th>
                <th>Attack</th>
                <th>Risk</th>
                <th>Decision</th>
                <th>Latency</th>
              </tr>
            </thead>
            <tbody>
              {events.map((e, i) => (
                <tr key={`${e.request_id}-${i}`} className="animate-fade-in">
                  <td className="mono whitespace-nowrap text-xs text-muted-foreground">
                    {fmtTime(e.created_at ?? (e as any).timestamp)}
                  </td>
                  <td className="max-w-[190px]">
                    <IdentityCell identity={(e as any).identity} fallback={e.user} />
                  </td>
                  <td className="max-w-[380px] truncate text-xs">{e.prompt_preview}</td>
                  <td>
                    <AttackBadge attack={e.attack} />
                    {e.unknown_attack ? (
                      <span className="badge ml-1 decision-HONEYPOT">unknown</span>
                    ) : null}
                  </td>
                  <td>
                    <RiskScore score={e.risk_score} />
                  </td>
                  <td>
                    <DecisionBadge decision={e.decision} />
                  </td>
                  <td className="mono whitespace-nowrap text-xs text-muted-foreground">
                    {fmtMs(e.latency_ms)}
                    {e.fast_path ? <span className="ml-1 text-[10px]">fast</span> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>

      <p className="text-center text-xs text-muted-foreground">
        Showing the most recent {Math.min(events.length, MAX_ROWS)} events
      </p>
    </div>
  );
}
