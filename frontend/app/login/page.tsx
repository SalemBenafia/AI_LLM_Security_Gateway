"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useForm } from "react-hook-form";
import { Button, Card, Input, Label, Spinner } from "@/components/ui/primitives";
import { apiError, auth, type LoginInput, loginSchema } from "@/lib/api";
import { useAuth } from "@/store/auth";

export default function LoginPage() {
  const router = useRouter();
  const setUser = useAuth((s) => s.setUser);

  const {
    register,
    handleSubmit,
    setValue,
    formState: { errors },
  } = useForm<LoginInput>({ resolver: zodResolver(loginSchema) });

  const mutation = useMutation({
    mutationFn: auth.login,
    onSuccess: (user) => {
      setUser(user);
      router.push(user.role === "user" ? "/chat" : "/security");
    },
  });

  return (
    <main className="flex min-h-screen items-center justify-center p-6">
      <div className="w-full max-w-sm space-y-6">
        <div className="flex flex-col items-center gap-2 text-center">
          <div className="rounded-xl bg-primary/10 p-3 text-primary">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="text-xl font-semibold tracking-tight">ACME Support</h1>
          <p className="text-sm text-muted-foreground">
            Protected by the AI LLM Security Gateway
          </p>
        </div>

        <Card className="p-6">
          <form
            onSubmit={handleSubmit((data) => mutation.mutate(data))}
            className="space-y-4"
            noValidate
          >
            <div className="space-y-1.5">
              <Label htmlFor="email">Email</Label>
              <Input id="email" type="email" autoComplete="email" {...register("email")} />
              {errors.email ? (
                <p className="text-xs text-destructive">{errors.email.message}</p>
              ) : null}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="password">Password</Label>
              <Input
                id="password"
                type="password"
                autoComplete="current-password"
                {...register("password")}
              />
              {errors.password ? (
                <p className="text-xs text-destructive">{errors.password.message}</p>
              ) : null}
            </div>

            {mutation.isError ? (
              <p className="rounded-md bg-destructive/10 px-3 py-2 text-xs text-destructive">
                {apiError(mutation.error, "Sign in failed")}
              </p>
            ) : null}

            <Button type="submit" className="w-full" disabled={mutation.isPending}>
              {mutation.isPending ? <Spinner /> : null}
              Sign in
            </Button>
          </form>

          <div className="mt-4 border-t border-border pt-4">
            <p className="mb-2 text-xs font-medium text-muted-foreground">Demo accounts</p>
            <div className="grid gap-1.5">
              {[
                { email: "admin@aisec.local", password: "Admin#12345", label: "Administrator" },
                { email: "user@aisec.local", password: "User#12345", label: "Customer" },
              ].map((account) => (
                <button
                  key={account.email}
                  type="button"
                  onClick={() => {
                    setValue("email", account.email);
                    setValue("password", account.password);
                  }}
                  className="flex items-center justify-between rounded-md border border-border px-2.5 py-1.5 text-left text-xs transition-colors hover:bg-accent"
                >
                  <span className="mono">{account.email}</span>
                  <span className="text-muted-foreground">{account.label}</span>
                </button>
              ))}
            </div>
          </div>
        </Card>

        <p className="text-center text-xs text-muted-foreground">
          No account?{" "}
          <Link href="/register" className="text-primary underline-offset-4 hover:underline">
            Create one
          </Link>
        </p>
      </div>
    </main>
  );
}
