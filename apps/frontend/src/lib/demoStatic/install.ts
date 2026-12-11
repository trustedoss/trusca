// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Entry point of the static demo chunk. `main.tsx` imports this dynamically,
 * only in a build made with `VITE_DEMO_DATA_BASE`, and calls it before the
 * first render so `bootstrap()`'s `/auth/me` already goes to the bundle.
 */
import type { AxiosInstance } from "axios";

import { createStaticDemoAdapter } from "@/lib/demoStatic/adapter";

export function installStaticDemo(instance: AxiosInstance, dataBase: string): void {
  instance.defaults.adapter = createStaticDemoAdapter({ dataBase });
}
