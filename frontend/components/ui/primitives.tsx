"use client";

import { cn, labelise } from "@/lib/utils";
import { type VariantProps, cva } from "class-variance-authority";
import * as React from "react";

// --------------------------------------------------------------------------
// Button
// --------------------------------------------------------------------------
const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:pointer-events-none disabled:opacity-50",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground hover:bg-primary/90",
        secondary: "bg-secondary text-secondary-foreground hover:bg-secondary/80",
        outline: "border border-border bg-transparent hover:bg-accent",
        ghost: "hover:bg-accent",
        destructive: "bg-destructive text-destructive-foreground hover:bg-destructive/90",
      },
      size: {
        default: "h-9 px-4 py-2",
        sm: "h-8 rounded px-3 text-xs",
        lg: "h-11 px-6",
        icon: "h-9 w-9",
      },
    },
    defaultVariants: { variant: "default", size: "default" },
  },
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, ...props }, ref) => (
    <button ref={ref} className={cn(buttonVariants({ variant, size }), className)} {...props} />
  ),
);
Button.displayName = "Button";

// --------------------------------------------------------------------------
// Input / Textarea / Label
// --------------------------------------------------------------------------
export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, ...props }, ref) => (
  <input
    ref={ref}
    className={cn(
      "flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm transition-colors placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50",
      className,
    )}
    {...props}
  />
));
Input.displayName = "Input";

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(({ className, ...props }, ref) => (
  <textarea
    ref={ref}
    className={cn(
      "flex min-h-[80px] w-full rounded-md border border-input bg-background px-3 py-2 text-sm shadow-sm placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50",
      className,
    )}
    {...props}
  />
));
Textarea.displayName = "Textarea";

export function Label({ className, ...props }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return <label className={cn("text-sm font-medium leading-none", className)} {...props} />;
}

export function Select({ className, ...props }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={cn(
        "h-9 rounded-md border border-input bg-background px-2 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        className,
      )}
      {...props}
    />
  );
}

// --------------------------------------------------------------------------
// Card
// --------------------------------------------------------------------------
export function Card({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("card", className)} {...props} />;
}

export function CardHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("flex flex-col gap-1 p-4 pb-3", className)} {...props} />;
}

export function CardTitle({ className, ...props }: React.HTMLAttributes<HTMLHeadingElement>) {
  return <h3 className={cn("text-sm font-semibold tracking-tight", className)} {...props} />;
}

export function CardDescription({
  className,
  ...props
}: React.HTMLAttributes<HTMLParagraphElement>) {
  return <p className={cn("text-xs text-muted-foreground", className)} {...props} />;
}

export function CardContent({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-4 pt-0", className)} {...props} />;
}

// --------------------------------------------------------------------------
// Badges — one component so decision/severity colours never drift between pages
// --------------------------------------------------------------------------
export function DecisionBadge({ decision }: { decision: string }) {
  return (
    <span className={cn("badge", `decision-${decision}`)}>
      <span
        className="inline-block h-1.5 w-1.5 rounded-full"
        style={{ background: "currentColor" }}
        aria-hidden
      />
      {decision}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <span className={cn("badge", `sev-${severity}`)}>{severity}</span>;
}

export function AttackBadge({ attack }: { attack: string }) {
  const isSafe = attack === "SAFE";
  return (
    <span
      className={cn(
        "badge",
        isSafe ? "bg-muted text-muted-foreground ring-border" : "decision-BLOCK",
      )}
    >
      {labelise(attack)}
    </span>
  );
}

/** Risk score with a proportional bar — a number and its magnitude at a glance. */
export function RiskScore({ score }: { score: number }) {
  const band = score >= 80 ? "block" : score >= 65 ? "honeypot" : score >= 40 ? "modify" : "allow";
  return (
    <div className="flex items-center gap-2 min-w-[92px]">
      <div className="h-1.5 w-12 overflow-hidden rounded-full bg-muted">
        <div
          className="h-full rounded-full transition-[width]"
          style={{
            width: `${Math.min(100, Math.max(2, score))}%`,
            background: `hsl(var(--${band}))`,
          }}
        />
      </div>
      <span className="mono text-xs tabular-nums">{score.toFixed(0)}</span>
    </div>
  );
}

// --------------------------------------------------------------------------
// Feedback states
// --------------------------------------------------------------------------
export function Spinner({ className }: { className?: string }) {
  return (
    <div
      className={cn(
        "h-4 w-4 animate-spin rounded-full border-2 border-muted-foreground/30 border-t-foreground",
        className,
      )}
      role="status"
      aria-label="Loading"
    />
  );
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="flex flex-col items-center justify-center gap-1 py-12 text-center">
      <p className="text-sm font-medium">{title}</p>
      {hint ? <p className="max-w-md text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-12 text-center">
      <p className="text-sm font-medium text-destructive">{message}</p>
      {onRetry ? (
        <Button variant="outline" size="sm" onClick={onRetry}>
          Try again
        </Button>
      ) : null}
    </div>
  );
}

export function StatTile({
  label,
  value,
  hint,
  accent,
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  accent?: "allow" | "modify" | "block" | "honeypot";
}) {
  return (
    <div className="stat-tile">
      <span className="stat-label">{label}</span>
      <span className="stat-value" style={accent ? { color: `hsl(var(--${accent}))` } : undefined}>
        {value}
      </span>
      {hint ? <span className="text-xs text-muted-foreground">{hint}</span> : null}
    </div>
  );
}

/**
 * Who made a request.
 *
 * Traffic that reaches the gateway without a caller reference — the /v1/analyze
 * API, red-team campaigns, integration tests — has no account behind it. Saying
 * "unattributed" states that plainly; the old "anon" read like a user named
 * anon, and a bare UUID told an operator nothing at all.
 */
export function IdentityCell({
  identity,
  fallback,
}: {
  identity?: {
    email?: string | null;
    full_name?: string | null;
    role?: string | null;
    known?: boolean;
  } | null;
  fallback?: string | null;
}) {
  if (identity?.known && identity.email) {
    return (
      <span className="block min-w-0">
        <span className="block truncate text-xs font-medium">{identity.email}</span>
        {identity.full_name ? (
          <span className="block truncate text-[11px] text-muted-foreground">
            {identity.full_name}
            {identity.role ? ` · ${identity.role}` : ""}
          </span>
        ) : null}
      </span>
    );
  }
  const ref = identity?.full_name ?? fallback;
  return (
    <span className="block min-w-0">
      <span className="block text-xs text-muted-foreground">unattributed</span>
      <span className="mono block truncate text-[11px] text-muted-foreground/70">
        {ref && ref !== "anonymous" ? ref : "no caller reference"}
      </span>
    </span>
  );
}
