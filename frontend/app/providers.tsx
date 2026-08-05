"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import * as React from "react";

export function Providers({ children }: { children: React.ReactNode }) {
  const [client] = React.useState(
    () =>
      new QueryClient({
        defaultOptions: {
          queries: {
            // Security data goes stale fast; 15 s keeps the dashboard honest
            // without hammering the API from every mounted widget.
            staleTime: 15_000,
            refetchOnWindowFocus: true,
            retry: (failureCount, error: any) => {
              // Never retry an auth failure — it will not resolve itself and
              // retrying just delays the redirect to the login page.
              const status = error?.response?.status;
              if (status === 401 || status === 403) return false;
              return failureCount < 2;
            },
          },
        },
      }),
  );

  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}
