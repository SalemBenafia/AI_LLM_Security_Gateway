"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { Spinner } from "@/components/ui/primitives";
import { useSession } from "@/hooks/useSession";

export default function Home() {
  const router = useRouter();
  const { data, isLoading, isError } = useSession();

  useEffect(() => {
    if (isLoading) return;
    if (isError || !data) router.replace("/login");
    else router.replace(data.role === "user" ? "/chat" : "/security");
  }, [isLoading, isError, data, router]);

  return (
    <main className="flex min-h-screen items-center justify-center">
      <Spinner className="h-6 w-6" />
    </main>
  );
}
