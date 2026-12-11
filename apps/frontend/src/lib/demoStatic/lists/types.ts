// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { Query, Row } from "@/lib/demoStatic/lists/core";

/** What a list answer may depend on besides the query. */
export interface ListContext {
  /** The signed-in role's user id (`assignee=me`, own-row flags). */
  userId: string | null;
}

/**
 * One list endpoint answered in the browser. `answer` gets the body of the
 * list's full capture (every row, the envelope of the first page) and
 * returns the body the server would have sent for `query`. It throws
 * `Unsupported` for a query it cannot answer the server's way.
 */
export interface ListHandler {
  /** The `name` of this list in `lists.json`. */
  name: string;
  answer(full: Row, query: Query, ctx: ListContext): unknown;
}
