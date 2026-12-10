/**
 * The static demo request key against the shared vectors (FORMAT.md).
 *
 * The vectors' hashes were computed outside this implementation, and the
 * capture side tests against the same file, so the two sides cannot agree
 * with each other while both being wrong in the same way.
 */
import { describe, expect, it } from "vitest";

import vectorFile from "@/lib/demoStatic/key-vectors.json";
import { canonicalRequestKey, requestKeyHash } from "@/lib/demoStatic/key";

interface Vector {
  note: string;
  method: string;
  request: string;
  key: string;
  sha256: string;
}

const vectors = (vectorFile as { vectors: Vector[] }).vectors;

describe("static demo request key", () => {
  it("has vectors to check", () => {
    // An empty or renamed list would make every test below vacuous.
    expect(vectors.length).toBeGreaterThanOrEqual(15);
  });

  it.each(vectors.map((v) => [v.note, v] as const))(
    "builds the canonical key: %s",
    (_note, vector) => {
      expect(canonicalRequestKey(vector.method, vector.request)).toBe(vector.key);
    },
  );

  it.each(vectors.map((v) => [v.note, v] as const))(
    "hashes the key: %s",
    async (_note, vector) => {
      expect(await requestKeyHash(vector.key)).toBe(vector.sha256);
    },
  );
});
