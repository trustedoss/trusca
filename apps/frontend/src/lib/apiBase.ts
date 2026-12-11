// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { STATIC_DEMO_API_EXAMPLE_BASE, isStaticDemo } from "@/lib/staticDemo";

/**
 * Resolve the backend API base URL.
 *
 * In dev the Vite container reads `VITE_API_BASE_URL`; in browser builds the
 * value is statically inlined. Trailing slashes are stripped so concatenated
 * paths never produce `//`.
 */
export function getApiBase(): string {
  const raw = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";
  return raw.replace(/\/+$/, "");
}

/**
 * The API origin to print in setup examples (webhook addresses, CI
 * variables). The static demo has no API of its own, and its build default
 * (`http://localhost:8000`) would read as a real instruction, so it prints a
 * placeholder instead.
 */
export function displayApiBase(): string {
  return isStaticDemo() ? STATIC_DEMO_API_EXAMPLE_BASE : getApiBase();
}
