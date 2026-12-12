// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";

import { App } from "@/App";
import { AppProviders } from "@/components/AppProviders";
import { initTheme } from "@/hooks/useTheme";
import { api } from "@/lib/api";
import { installChunkReloadHandler } from "@/lib/chunkReload";
import "@/lib/i18n";
// Korean text fell back to whatever the OS supplies (Apple SD Gothic on macOS,
// Malgun Gothic on Windows), so a ko screen rendered differently per platform
// and its weights did not line up with Inter's beside it. The dynamic subset
// splits the face across unicode ranges, so a screen fetches only the ranges
// it shows. Vite emits the files into dist/assets, so they come from this
// origin like Inter (see fonts.css for why that matters).
import "pretendard/dist/web/variable/pretendardvariable-dynamic-subset.css";
import "@/index.css";

// Primer design tokens: sizes, type, motion and the light and dark themes only
// (no high-contrast or colour-blind themes). src/primer.css follows them so its
// overrides come later in the cascade.
import "@primer/primitives/dist/css/base/size/size.css";
import "@primer/primitives/dist/css/base/typography/typography.css";
import "@primer/primitives/dist/css/base/motion/motion.css";
import "@primer/primitives/dist/css/functional/size/border.css";
import "@primer/primitives/dist/css/functional/size/radius.css";
import "@primer/primitives/dist/css/functional/size/size.css";
import "@primer/primitives/dist/css/functional/typography/typography.css";
import "@primer/primitives/dist/css/functional/themes/light.css";
import "@primer/primitives/dist/css/functional/themes/dark.css";
import "@/primer.css";

const container = document.getElementById("root");
if (!container) {
  throw new Error("Root container #root not found");
}

// The inline script in index.html has already put the class on <html>; this
// tells the React side what it decided and subscribes to OS changes (W18).
initTheme();

// A redeploy removes the chunk files this tab was built against; reload once
// so the next lazy route comes from the new build.
installChunkReloadHandler();

function render(root: HTMLElement): void {
  createRoot(root).render(
    <StrictMode>
      <AppProviders>
        <App />
      </AppProviders>
    </StrictMode>,
  );
}

// The static demo answers requests from a captured data bundle instead of a
// server. The variable is replaced at build time, so in a normal build this
// branch and the chunk it imports are not in the output at all. The adapter
// goes in before the first render: `bootstrap()` asks `/auth/me` straight away.
const staticDemoData = import.meta.env.VITE_DEMO_DATA_BASE;
if (staticDemoData) {
  void import("@/lib/demoStatic/install").then(({ installStaticDemo }) => {
    installStaticDemo(api, staticDemoData);
    render(container);
  });
} else {
  render(container);
}
