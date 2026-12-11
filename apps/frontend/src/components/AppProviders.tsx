// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { QueryClientProvider } from "@tanstack/react-query";
import { ReactQueryDevtools } from "@tanstack/react-query-devtools";
import { useEffect, useState, type ReactNode } from "react";
import { BrowserRouter, HashRouter } from "react-router-dom";

import PrimerRoot from "@/components/primer/PrimerRoot";
import { ToastProvider } from "@/components/primer/toast";
import { bindAuthBroadcast } from "@/lib/authBroadcast";
import { createQueryClient } from "@/lib/queryClient";
import { isStaticDemo } from "@/lib/staticDemo";
import { bindUserScopedState } from "@/lib/userScopedState";

interface AppProvidersProps {
  children: ReactNode;
  /**
   * Override the router for tests. Default uses BrowserRouter so the dev
   * server and production builds stay path-driven; the static demo build
   * uses HashRouter.
   */
  router?: "browser" | "none";
}

export function AppProviders({
  children,
  router = "browser",
}: AppProvidersProps) {
  const [queryClient] = useState(() => createQueryClient());

  // Sign-out and user switches clear the cache (see bindUserScopedState).
  useEffect(() => bindUserScopedState(queryClient), [queryClient]);
  // ...and reach the other tabs of this browser (see bindAuthBroadcast).
  useEffect(() => bindAuthBroadcast(), []);

  const tree = (
    <QueryClientProvider client={queryClient}>
      <PrimerRoot>
        <ToastProvider>{children}</ToastProvider>
      </PrimerRoot>
      {/* Devtools render in dev only; the unused branch is eliminated by Vite
          in production builds (`import.meta.env.DEV === false`). */}
      {import.meta.env.DEV ? (
        <ReactQueryDevtools
          initialIsOpen={false}
          buttonPosition="bottom-right"
        />
      ) : null}
    </QueryClientProvider>
  );

  if (router === "browser") {
    // The static demo is plain files on a host that cannot answer a deep
    // path with index.html, so its routes live in the URL fragment.
    if (isStaticDemo()) return <HashRouter>{tree}</HashRouter>;
    return <BrowserRouter>{tree}</BrowserRouter>;
  }
  return tree;
}
