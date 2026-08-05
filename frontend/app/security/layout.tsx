"use client";

import { Button, Spinner } from "@/components/ui/primitives";
import { useSession } from "@/hooks/useSession";
import { auth } from "@/lib/api";
import { cn } from "@/lib/utils";
import { useAuth } from "@/store/auth";
import { useUi } from "@/store/ui";
import {
  Activity,
  BarChart3,
  BookOpen,
  Boxes,
  Bug,
  LayoutDashboard,
  LogOut,
  MessageSquare,
  Moon,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Swords,
  Users,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import * as React from "react";

const NAV = [
  { href: "/security", label: "Dashboard", icon: LayoutDashboard, exact: true },
  { href: "/security/monitor", label: "Live Monitor", icon: Activity },
  { href: "/security/attacks", label: "Attack Explorer", icon: ShieldAlert },
  { href: "/security/conversations", label: "Conversations", icon: MessageSquare },
  { href: "/security/users", label: "Users", icon: Users },
  { href: "/security/honeypot", label: "Honeypot", icon: Bug },
  { href: "/security/redteam", label: "Red Team", icon: Swords },
  { href: "/security/models", label: "Models", icon: Boxes },
  { href: "/security/knowledge", label: "Knowledge Base", icon: BookOpen },
  { href: "/security/policies", label: "Policies", icon: SlidersHorizontal },
  { href: "/security/analytics", label: "Analytics", icon: BarChart3 },
];

export default function SecurityLayout({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { isLoading, isError } = useSession();
  const user = useAuth((s) => s.user);
  const isAdmin = useAuth((s) => s.isAdmin);
  const { theme, toggleTheme } = useUi();

  React.useEffect(() => {
    if (isLoading) return;
    if (isError) router.replace("/login");
    // A signed-in customer reaching an admin URL is sent to the app, not shown
    // a permission error that would confirm the console exists.
    else if (user && !isAdmin()) router.replace("/chat");
  }, [isLoading, isError, user, isAdmin, router]);

  if (isLoading || !user) {
    return (
      <main className="flex min-h-screen items-center justify-center">
        <Spinner className="h-6 w-6" />
      </main>
    );
  }

  return (
    <div className="flex h-screen overflow-hidden">
      <aside className="hidden w-60 shrink-0 flex-col border-r border-border bg-card lg:flex">
        <div className="flex items-center gap-2 px-4 py-4">
          <div className="rounded-lg bg-primary/10 p-1.5 text-primary">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <p className="truncate text-sm font-semibold leading-tight">Security</p>
            <p className="truncate text-[11px] text-muted-foreground">LLM Gateway</p>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-2">
          {NAV.map((item) => {
            const active = item.exact ? pathname === item.href : pathname.startsWith(item.href);
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm transition-colors",
                  active
                    ? "bg-primary/10 font-medium text-primary"
                    : "text-muted-foreground hover:bg-accent hover:text-foreground",
                )}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-border p-3">
          <p className="truncate text-xs font-medium">{user.full_name || user.email}</p>
          <p className="mb-2 truncate text-[11px] uppercase tracking-wide text-muted-foreground">
            {user.role}
          </p>
          <div className="flex gap-1.5">
            <Button
              variant="outline"
              size="sm"
              className="flex-1"
              onClick={() => router.push("/chat")}
            >
              <MessageSquare className="h-3.5 w-3.5" />
              Chat
            </Button>
            <Button variant="ghost" size="icon" onClick={toggleTheme} title="Toggle theme">
              {theme === "dark" ? (
                <Sun className="h-3.5 w-3.5" />
              ) : (
                <Moon className="h-3.5 w-3.5" />
              )}
            </Button>
            <Button
              variant="ghost"
              size="icon"
              title="Sign out"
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

      <main className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-[1500px] p-5">{children}</div>
      </main>
    </div>
  );
}
