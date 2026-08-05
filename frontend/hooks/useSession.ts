"use client";

import { auth } from "@/lib/api";
import { useAuth } from "@/store/auth";
import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";

/** Resolves the current session once and mirrors it into the Zustand store. */
export function useSession() {
  const { setUser, setReady } = useAuth();
  const query = useQuery({
    queryKey: ["session"],
    queryFn: auth.me,
    retry: false,
    staleTime: 60_000,
  });

  useEffect(() => {
    if (query.isSuccess) setUser(query.data);
    if (query.isError) setUser(null);
    if (!query.isLoading) setReady(true);
  }, [query.isSuccess, query.isError, query.isLoading, query.data, setUser, setReady]);

  return query;
}
