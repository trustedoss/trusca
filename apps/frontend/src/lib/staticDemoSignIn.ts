// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Static demo sign-in, shared by the login screen's role buttons and the
 * banner's role switch. See `lib/staticDemo.ts`.
 */
import type { AxiosRequestConfig } from "axios";

import { api, fetchMe, type TokenResponse } from "@/lib/api";
import type { StaticDemoRole } from "@/lib/staticDemo";
import { useAuthStore } from "@/stores/authStore";

/**
 * Sign in as `role`. The demo adapter answers `/auth/login` with a token for
 * that role's captured user, and `/auth/me` with that user.
 */
export async function signInAsDemoRole(role: StaticDemoRole): Promise<void> {
  const { data } = await api.post<TokenResponse>(
    "/auth/login",
    { demo_role: role },
    { _skipAuthRefresh: true } as AxiosRequestConfig & {
      _skipAuthRefresh?: boolean;
    },
  );
  useAuthStore.getState().setAccessToken(data.access_token);
  const me = await fetchMe();
  const auth = useAuthStore.getState();
  // Through "no user" on the way, as a sign-out followed by a sign-in would
  // be. `bindUserScopedState` clears the query cache on any change away from
  // a signed-in user, so nothing the previous role fetched (the admin
  // screens in particular) is shown to the next one, even if the two
  // captured users were to share an id.
  if (auth.user !== null) auth.setUser(null);
  auth.setUser(me);
  auth.setStatus("authenticated");
}
