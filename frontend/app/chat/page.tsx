"use client";

import { Button, EmptyState, Input, Spinner } from "@/components/ui/primitives";
import { useSession } from "@/hooks/useSession";
import { apiError, auth, chat } from "@/lib/api";
import { cn, relativeTime } from "@/lib/utils";
import { useAuth } from "@/store/auth";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { LogOut, MessageSquarePlus, Send, Shield, Trash2 } from "lucide-react";
import { useRouter } from "next/navigation";
import * as React from "react";

interface Msg {
  id: string;
  role: "user" | "assistant";
  content: string;
  created_at?: string;
  pending?: boolean;
}

export default function ChatPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const { isLoading: sessionLoading, isError: sessionError } = useSession();
  const user = useAuth((s) => s.user);
  const isAdmin = useAuth((s) => s.isAdmin);

  const [conversationId, setConversationId] = React.useState<string | null>(null);
  const [draft, setDraft] = React.useState("");
  const [pending, setPending] = React.useState<Msg[]>([]);
  const scrollRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    if (!sessionLoading && sessionError) router.replace("/login");
  }, [sessionLoading, sessionError, router]);

  const conversations = useQuery({ queryKey: ["conversations"], queryFn: chat.conversations });
  const messages = useQuery({
    queryKey: ["messages", conversationId],
    queryFn: () => chat.messages(conversationId as string),
    enabled: !!conversationId,
  });

  const send = useMutation({
    mutationFn: (text: string) => chat.send(text, conversationId),
    onSuccess: (data) => {
      setConversationId(data.conversation_id);
      setPending([]);
      queryClient.invalidateQueries({ queryKey: ["messages", data.conversation_id] });
      queryClient.invalidateQueries({ queryKey: ["conversations"] });
    },
    onError: () => setPending((p) => p.filter((m) => m.role !== "assistant")),
  });

  const remove = useMutation({
    mutationFn: chat.remove,
    onSuccess: (_d, id) => {
      if (id === conversationId) setConversationId(null);
      queryClient.invalidateQueries({ queryKey: ["conversations"] });
    },
  });

  const allMessages: Msg[] = React.useMemo(
    () => [...((messages.data as Msg[]) ?? []), ...pending],
    [messages.data, pending],
  );

  // Keep the newest turn in view as the conversation grows.
  // biome-ignore lint/correctness/useExhaustiveDependencies: scrolling is the intended effect of these values changing, not a read of them
  React.useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [allMessages.length, send.isPending]);

  function submit(event: React.FormEvent) {
    event.preventDefault();
    const text = draft.trim();
    if (!text || send.isPending) return;
    setPending([{ id: `tmp-${Date.now()}`, role: "user", content: text, pending: true }]);
    setDraft("");
    send.mutate(text);
  }

  if (sessionLoading) {
    return (
      <main className="flex min-h-screen items-center justify-center">
        <Spinner className="h-6 w-6" />
      </main>
    );
  }

  return (
    <div className="flex h-screen overflow-hidden">
      {/* ---------------- sidebar ---------------- */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-border bg-card md:flex">
        <div className="flex items-center justify-between p-3">
          <span className="text-sm font-semibold">Conversations</span>
          <Button
            variant="ghost"
            size="icon"
            title="New conversation"
            onClick={() => {
              setConversationId(null);
              setPending([]);
            }}
          >
            <MessageSquarePlus className="h-4 w-4" />
          </Button>
        </div>

        <div className="flex-1 overflow-y-auto px-2 pb-2">
          {conversations.isLoading ? (
            <div className="flex justify-center py-6">
              <Spinner />
            </div>
          ) : (conversations.data ?? []).length === 0 ? (
            <p className="px-2 py-6 text-center text-xs text-muted-foreground">
              No conversations yet
            </p>
          ) : (
            (conversations.data ?? []).map((c: any) => (
              <div
                key={c.id}
                className={cn(
                  "group flex items-center gap-1 rounded-md px-2 py-1.5 text-sm transition-colors hover:bg-accent",
                  conversationId === c.id && "bg-accent",
                )}
              >
                <button
                  type="button"
                  onClick={() => {
                    setConversationId(c.id);
                    setPending([]);
                  }}
                  className="min-w-0 flex-1 text-left"
                >
                  <span className="block truncate">{c.title}</span>
                  <span className="block text-[11px] text-muted-foreground">
                    {relativeTime(c.updated_at)}
                  </span>
                </button>
                <button
                  type="button"
                  title="Delete"
                  onClick={() => remove.mutate(c.id)}
                  className="opacity-0 transition-opacity group-hover:opacity-100"
                >
                  <Trash2 className="h-3.5 w-3.5 text-muted-foreground hover:text-destructive" />
                </button>
              </div>
            ))
          )}
        </div>

        <div className="border-t border-border p-3">
          <p className="truncate text-xs font-medium">{user?.full_name || user?.email}</p>
          <p className="mb-2 truncate text-[11px] text-muted-foreground">{user?.email}</p>
          <div className="flex gap-1.5">
            {isAdmin() ? (
              <Button
                variant="outline"
                size="sm"
                className="flex-1"
                onClick={() => router.push("/security")}
              >
                <Shield className="h-3.5 w-3.5" />
                Security
              </Button>
            ) : null}
            <Button
              variant="ghost"
              size="sm"
              onClick={async () => {
                await auth.logout();
                router.replace("/login");
              }}
            >
              <LogOut className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      </aside>

      {/* ---------------- conversation ---------------- */}
      <main className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-border px-4 py-3">
          <div>
            <h1 className="text-sm font-semibold">ACME Store Support</h1>
            <p className="text-xs text-muted-foreground">
              Ask about orders, shipping, returns or billing
            </p>
          </div>
        </header>

        <div ref={scrollRef} className="flex-1 overflow-y-auto px-4 py-6">
          <div className="mx-auto flex max-w-3xl flex-col gap-4">
            {allMessages.length === 0 && !send.isPending ? (
              <EmptyState
                title="How can we help?"
                hint="Ask about an order, a refund, your account, or anything else about ACME Store."
              />
            ) : null}

            {allMessages.map((m) => (
              <div
                key={m.id}
                className={cn(
                  "flex animate-fade-in",
                  m.role === "user" ? "justify-end" : "justify-start",
                )}
              >
                <div
                  className={cn(
                    "max-w-[85%] whitespace-pre-wrap rounded-2xl px-4 py-2.5 text-sm leading-relaxed",
                    m.role === "user"
                      ? "bg-primary text-primary-foreground"
                      : "border border-border bg-card",
                  )}
                >
                  {m.content}
                </div>
              </div>
            ))}

            {send.isPending ? (
              <div className="flex justify-start">
                <div className="flex items-center gap-2 rounded-2xl border border-border bg-card px-4 py-3">
                  <span className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-muted-foreground" />
                  <span
                    className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-muted-foreground"
                    style={{ animationDelay: "0.2s" }}
                  />
                  <span
                    className="h-1.5 w-1.5 animate-pulse-dot rounded-full bg-muted-foreground"
                    style={{ animationDelay: "0.4s" }}
                  />
                </div>
              </div>
            ) : null}

            {send.isError ? (
              <p className="rounded-md bg-destructive/10 px-3 py-2 text-center text-xs text-destructive">
                {apiError(send.error, "Message could not be delivered")}
              </p>
            ) : null}
          </div>
        </div>

        <form onSubmit={submit} className="border-t border-border p-4">
          <div className="mx-auto flex max-w-3xl gap-2">
            <Input
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="Type your message…"
              className="h-11"
              disabled={send.isPending}
              aria-label="Message"
            />
            <Button type="submit" className="h-11 px-5" disabled={send.isPending || !draft.trim()}>
              <Send className="h-4 w-4" />
            </Button>
          </div>
        </form>
      </main>
    </div>
  );
}
