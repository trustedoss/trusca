/**
 * The static demo's list engine (lib/demoStatic/lists).
 *
 * The main check runs the engine over list answers captured from a live
 * read-only demo backend (fixtures/list-samples.json, written from a run of
 * apps/backend/scripts/demo_capture against a database with the `C`
 * collation): every sample body must come out identical to the server's.
 * CI repeats this on a fresh capture with every sample
 * (tests/static-demo-verify). The rest pins the rules the samples in the
 * demo seed cannot reach, such as sub-millisecond ties and NULL placement.
 */
import { describe, expect, it } from "vitest";

import registry from "@/lib/demoStatic/lists.json";
import {
  Query,
  Unsupported,
  boolParam,
  byInstant,
  byNumber,
  byText,
  compareText,
  ilikeContains,
  instant,
  intParam,
  sortRows,
  type Row,
} from "@/lib/demoStatic/lists/core";
import {
  FULL_LIST_PARAMETER,
  LIST_ENTRIES,
  LIST_HANDLERS,
  answerList,
  fullListRequest,
  listFor,
} from "@/lib/demoStatic/lists/index";
import { unversionedPurl } from "@/lib/demoStatic/lists/components";
import {
  firstDifference,
  verifySamples,
  type SampleRecord,
} from "@/lib/demoStatic/lists/verify";

import captured from "./fixtures/list-samples.json";

interface Fixture {
  users: Record<string, string>;
  fulls: Record<string, Row>;
  records: SampleRecord[];
}

const FIXTURE = captured as unknown as Fixture;

function fixtureInput(records: SampleRecord[] = FIXTURE.records) {
  return {
    records,
    full: (role: string, path: string) =>
      FIXTURE.fulls[`${role} ${path}`] ?? null,
    userId: (role: string) => FIXTURE.users[role] ?? null,
  };
}

function entry(name: string) {
  const found = LIST_ENTRIES.find((e) => e.name === name);
  if (!found) throw new Error(name);
  return found;
}

function fullOf(list: string, role = "explore"): { path: string; full: Row } {
  const record = FIXTURE.records.find(
    (r) => r.list === list && r.role === role,
  );
  if (!record) throw new Error(`no ${list} record for ${role}`);
  return { path: record.path, full: FIXTURE.fulls[`${role} ${record.path}`] };
}

function answer(
  list: string,
  query: string,
  userId: string | null = null,
): Row {
  return answerList(entry(list), fullOf(list).full, query, { userId }) as Row;
}

describe("list engine against captured server answers", () => {
  it("reproduces every captured sample body exactly", () => {
    const result = verifySamples(fixtureInput());
    expect(result.failures).toEqual([]);
    expect(result.compared).toBe(FIXTURE.records.length);
  });

  it("covers every list with samples that return rows", () => {
    const withRows = new Set(
      FIXTURE.records
        .filter((r) => ((r.body as Row).items as unknown[]).length > 0)
        .map((r) => r.list),
    );
    expect([...withRows].sort()).toEqual(
      LIST_ENTRIES.map((e) => e.name).sort(),
    );
  });

  it("reports a reordered server answer", () => {
    const record = FIXTURE.records.find(
      (r) =>
        r.list === "project-components" &&
        ((r.body as Row).items as unknown[]).length > 2,
    )!;
    const items = [...((record.body as Row).items as Row[])];
    [items[0], items[1]] = [items[1], items[0]];
    const tampered = { ...record, body: { ...(record.body as Row), items } };
    const result = verifySamples(fixtureInput([tampered]));
    expect(result.failures.some((f) => f.includes("$.items[0]"))).toBe(true);
  });

  it("reports a summary field that differs", () => {
    const record = FIXTURE.records.find((r) => r.list === "notifications")!;
    const unread = (record.body as Row).unread_count;
    const tampered = {
      ...record,
      body: { ...(record.body as Row), unread_count: 99 },
    };
    const result = verifySamples(fixtureInput([tampered]));
    expect(result.failures.join("\n")).toContain(
      `$.unread_count: ${unread}, expected 99`,
    );
  });

  it("reports lists with no full list, unknown lists, unanswerable queries and uncompared lists", () => {
    const base = FIXTURE.records.find((r) => r.list === "scans")!;
    const result = verifySamples({
      ...fixtureInput([
        { ...base, path: "/v1/nowhere" },
        { ...base, list: "no-such-list" },
        { ...base, query: "page=0" },
      ]),
      full: (role, path) =>
        path === "/v1/nowhere" ? null : FIXTURE.fulls[`${role} ${path}`],
    });
    expect(result.failures).toEqual(
      expect.arrayContaining([
        expect.stringContaining("the bundle has no full list for /v1/nowhere"),
        expect.stringContaining("no list named no-such-list"),
        expect.stringContaining("unsupported (page=0)"),
        "admin-users: no sample was compared",
      ]),
    );
    expect(result.compared).toBe(0);
  });

  it("leaves the compliance clock field out of the comparison", () => {
    const record = FIXTURE.records.find(
      (r) => r.list === "project-compliance",
    )!;
    const tampered = {
      ...record,
      body: { ...(record.body as Row), generated_at: "2000-01-01T00:00:00Z" },
    };
    expect(verifySamples(fixtureInput([tampered])).failures).not.toEqual(
      expect.arrayContaining([expect.stringContaining("generated_at")]),
    );
  });
});

describe("list registry", () => {
  it("has a handler for every list and a list for every handler", () => {
    expect(LIST_HANDLERS.map((h) => h.name).sort()).toEqual(
      registry.lists.map((l) => l.name).sort(),
    );
  });

  it("matches list paths by template only", () => {
    expect(listFor("/v1/projects")?.name).toBe("projects");
    expect(listFor("/v1/projects/p1/vulnerabilities")?.name).toBe(
      "project-vulnerabilities",
    );
    expect(listFor("/v1/projects/p1")).toBeNull();
    expect(listFor("/v1/projects/p1/vulnerabilities/x")).toBeNull();
    expect(fullListRequest("/v1/scans")).toBe(
      `/v1/scans?${FULL_LIST_PARAMETER}=full`,
    );
  });

  it("refuses a list with no handler", () => {
    expect(() =>
      answerList({ ...entry("scans"), name: "nothing" }, {}, "", {
        userId: null,
      }),
    ).toThrow(Unsupported);
  });
});

describe("queries the engine refuses rather than answer wrongly", () => {
  it.each([
    ["project-vulnerabilities", "assignee=me", "assignee=me without a user"],
    ["project-vulnerabilities", "limit=501", "limit=501"],
    ["project-vulnerabilities", "min_epss=2", "min_epss"],
    ["project-vulnerabilities", "scan_id=x", "unsupported parameter scan_id"],
    ["project-vulnerabilities", "sort=nope", "sort=nope"],
    ["inventory-components", "eol=false", "eol/outdated=false"],
    ["inventory-components", "outdated=false", "eol/outdated=false"],
    ["admin-users", "role=developer", "role=developer"],
    [
      "projects",
      "team_id=00000000-0000-0000-0000-000000000000",
      "team_id with no projects",
    ],
    ["projects", "team_id=nope", "team_id"],
    ["approvals", "from_dt=2026-01-01T10:00", "from_dt"],
    ["approvals", "status=open", "status"],
    ["admin-audit", "action=a%25b", "action"],
    ["admin-audit", "q=x", "unsupported parameter q"],
    ["admin-audit", "from=yesterday", "from"],
    ["project-components", "direct=maybe", "direct=maybe"],
  ])("%s ?%s", (list, query, reason) => {
    expect(() => answer(list, query)).toThrow(new Unsupported(reason));
  });
});

describe("list answers beyond the seed's samples", () => {
  it("narrows vulnerabilities to the caller's own with assignee=me", () => {
    const body = answer("project-vulnerabilities", "assignee=me", "nobody");
    expect(body.total).toBe(0);
  });

  it("answers a severity filter with only unknown values as the server's early return", () => {
    const body = answer("project-compliance", "category=nope");
    expect(body).toMatchObject({ items: [], total: 0, conflict_summary: null });
    expect(answer("project-compliance", "kind=%20")).toMatchObject({
      total: 0,
    });
  });

  it("filters compliance by obligation kind and conflict verdict", () => {
    const { full } = fullOf("project-compliance");
    const items = full.items as Row[];
    const kind = (
      items.find((r) => (r.obligations as Row[]).length > 0)!
        .obligations as Row[]
    )[0].kind as string;
    const body = answer("project-compliance", `kind=${kind}`);
    expect(body.total).toBeGreaterThan(0);
    const withVerdict = {
      ...full,
      items: items.map((r, i) => ({
        ...r,
        conflict: i === 0 ? { verdict: "incompatible" } : null,
      })),
    };
    const one = answerList(
      entry("project-compliance"),
      withVerdict,
      "conflict=incompatible",
      {
        userId: null,
      },
    ) as Row;
    expect(one.total).toBe(1);
  });

  it("answers the audit filters on rows the seed does not write", () => {
    const rows: Row[] = [
      {
        id: "a1",
        action: "Project.Create",
        target_table: "projects",
        actor_user_id: "u1",
        created_at: "2026-01-01T10:00:00Z",
      },
      {
        id: "a2",
        action: "scan.start",
        target_table: "scans",
        actor_user_id: "u2",
        created_at: "2026-01-01T10:30:00.5Z",
      },
      {
        id: "a3",
        action: "project.update",
        target_table: "projects",
        actor_user_id: "u1",
        created_at: "2026-01-02T00:00:00Z",
      },
    ];
    const run = (q: string) =>
      answerList(entry("admin-audit"), { items: rows }, q, {
        userId: null,
      }) as Row;
    const ids = (q: string) => (run(q).items as Row[]).map((r) => r.id);
    expect(ids("")).toEqual(["a3", "a2", "a1"]);
    expect(ids("action=project.create&action_match=exact")).toEqual(["a1"]);
    expect(ids("action=PROJECT")).toEqual(["a3", "a1"]);
    expect(ids("target_table=scans")).toEqual(["a2"]);
    expect(ids("actor_user_id=U1")).toEqual(["a3", "a1"]);
    // `to` is inclusive and minute-precise: 10:30:00.5 is after 10:30.
    expect(ids("from=2026-01-01T10:00&to=2026-01-01T10:30")).toEqual(["a1"]);
    expect(run("page=1&page_size=2")).toMatchObject({
      total: 3,
      has_more: true,
    });
  });

  it("orders approvals by request time and bounds them by bare dates", () => {
    const rows: Row[] = [
      {
        id: "b",
        status: "pending",
        requested_at: "2026-03-02T00:00:00Z",
        team_id: "t",
        project_id: "p",
        requested_by_user_id: "u",
      },
      {
        id: "a",
        status: "approved",
        requested_at: "2026-03-01T12:00:00Z",
        team_id: "t",
        project_id: "q",
        requested_by_user_id: null,
      },
    ];
    const ids = (q: string) =>
      (
        (
          answerList(entry("approvals"), { items: rows }, q, {
            userId: null,
          }) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("to_dt=2026-03-02")).toEqual(["b", "a"]);
    expect(ids("from_dt=2026-03-01T12:00:00Z&to_dt=2026-03-01")).toEqual([]);
    expect(ids("status=approved,rejected")).toEqual(["a"]);
    expect(
      ids("requested_by_user_id=00000000-0000-0000-0000-000000000000"),
    ).toEqual([]);
    expect(ids("project_id=00000000-0000-0000-0000-000000000000")).toEqual([]);
    expect(ids("team_id=00000000-0000-0000-0000-000000000000")).toEqual([]);
  });

  it("keeps archived projects out unless asked and filters by distribution model", () => {
    const rows: Row[] = [
      {
        id: "1",
        name: "a",
        slug: "a",
        archived_at: null,
        distribution_model: null,
        business_unit: "x",
        team_id: "t",
        updated_at: "2026-01-01T00:00:00Z",
      },
      {
        id: "2",
        name: "b",
        slug: "b",
        archived_at: "2026-01-02T00:00:00Z",
        distribution_model: "saas",
        business_unit: null,
        team_id: "t",
        updated_at: "2026-01-02T00:00:00Z",
      },
    ];
    const ids = (q: string) =>
      (
        (
          answerList(entry("projects"), { items: rows }, q, {
            userId: null,
          }) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("")).toEqual(["1"]);
    expect(ids("include_archived=true")).toEqual(["2", "1"]);
    expect(ids("include_archived=true&distribution_model=saas")).toEqual(["2"]);
    expect(ids("distribution_model=unset")).toEqual(["1"]);
    expect(ids("business_unit=%20x%20")).toEqual(["1"]);
  });

  it("filters admin scans by kind and orders by start, falling back to creation", () => {
    const rows: Row[] = [
      {
        id: "1",
        kind: "sbom",
        status: "queued",
        project_name: "x",
        started_at: null,
        created_at: "2026-01-03T00:00:00Z",
      },
      {
        id: "2",
        kind: "source",
        status: "running",
        project_name: "y",
        started_at: "2026-01-02T00:00:00Z",
        created_at: "2026-01-01T00:00:00Z",
      },
    ];
    const ids = (q: string) =>
      (
        (
          answerList(entry("admin-scans"), { items: rows }, q, {
            userId: null,
          }) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("")).toEqual(["1", "2"]);
    expect(ids("kind=source")).toEqual(["2"]);
    expect(ids("status=queued&project=X")).toEqual(["1"]);
  });

  it("sorts vulnerabilities with the server's NULL placement per key", () => {
    const rows: Row[] = [
      {
        id: "1",
        cve_id: "C-1",
        severity: "high",
        cvss_score: null,
        epss_score: null,
        sla_due_date: null,
        kev: false,
        reachable: false,
      },
      {
        id: "2",
        cve_id: "C-2",
        severity: "low",
        cvss_score: 5,
        epss_score: 0.2,
        sla_due_date: "2026-01-01T00:00:00Z",
        kev: true,
        reachable: null,
      },
      {
        id: "3",
        cve_id: "C-3",
        severity: "critical",
        cvss_score: 9,
        epss_score: 0.1,
        sla_due_date: "2026-02-01T00:00:00Z",
        kev: false,
        reachable: true,
      },
    ];
    const ids = (q: string) =>
      (
        (
          answerList(
            entry("project-vulnerabilities"),
            { items: rows, severity_distribution: {} },
            q,
            {
              userId: null,
            },
          ) as Row
        ).items as Row[]
      ).map((r) => r.id);
    expect(ids("sort=cvss&order=desc")).toEqual(["3", "2", "1"]);
    expect(ids("sort=cvss&order=asc")).toEqual(["1", "2", "3"]);
    expect(ids("sort=epss&order=asc")).toEqual(["3", "2", "1"]);
    expect(ids("sort=sla_due&order=desc")).toEqual(["3", "2", "1"]);
    expect(ids("sort=priority&order=desc")).toEqual(["2", "3", "1"]);
    expect(ids("sort=reachable&order=desc")).toEqual(["3", "2", "1"]);
    expect(ids("reachable=false")).toEqual(["1"]);
    expect(ids("reachable=true")).toEqual(["3"]);
    expect(ids("min_epss=0.15")).toEqual(["2"]);
    expect(ids("assignee=inactive")).toEqual([]);
  });

  it("matches the unversioned purl in a component search", () => {
    expect(unversionedPurl("pkg:npm/%40scope/name@1.2.3?arch=x")).toBe(
      "pkg:npm/%40scope/name",
    );
    expect(unversionedPurl("pkg:golang/github.com/gin-gonic/gin@v1.9.0")).toBe(
      "pkg:golang/github.com/gin-gonic/gin",
    );
    expect(unversionedPurl("pkg:npm/x")).toBe("pkg:npm/x");
    expect(unversionedPurl(null)).toBeNull();
  });
});

describe("list engine building blocks", () => {
  it("orders text by code point, as the C collation does", () => {
    const words = [
      "axios",
      "Jinja2",
      "_z",
      "-y",
      "PyYAML",
      "1",
      "é",
      "\u{1F600}",
      "�",
    ];
    expect([...words].sort(compareText)).toEqual([
      "-y",
      "1",
      "Jinja2",
      "PyYAML",
      "_z",
      "axios",
      "é",
      "�",
      "\u{1F600}",
    ]);
    expect(compareText("ab", "a")).toBe(1);
    expect(compareText("a", "ab")).toBe(-1);
  });

  it("reads timestamps to the microsecond and in any offset", () => {
    expect(
      instant("2026-01-01T00:00:00.000002Z")! -
        instant("2026-01-01T00:00:00.000001Z")!,
    ).toBe(1);
    expect(instant("2026-01-01T09:00:00+09:00")).toBe(
      instant("2026-01-01T00:00:00Z"),
    );
    expect(instant("2026-01-01T00:00:00-0130")).toBe(
      instant("2026-01-01T01:30:00Z"),
    );
    expect(instant("2026-01-01")).toBe(instant("2026-01-01T00:00:00Z"));
    expect(instant("not a date")).toBeNull();
    expect(instant(3)).toBeNull();
  });

  it("breaks a tie below the millisecond on the time, not the id", () => {
    const rows = [
      { id: "b", t: "2026-01-01T00:00:00.000100Z" },
      { id: "a", t: "2026-01-01T00:00:00.000200Z" },
      { id: "c", t: "2026-01-01T00:00:00Z" },
    ];
    const sorted = sortRows(rows, [
      { value: (r) => r.t, compare: byInstant, desc: true },
      { value: (r) => r.id, compare: byText, desc: true },
    ]);
    expect(sorted.map((r) => r.id)).toEqual(["a", "b", "c"]);
  });

  it("puts NULL last ascending and first descending unless told otherwise", () => {
    const rows = [{ v: 2 }, { v: null }, { v: 1 }];
    const key = (desc: boolean, nulls?: "first" | "last") =>
      sortRows(rows, [
        { value: (r) => r.v, compare: byNumber, desc, nulls },
      ]).map((r) => r.v);
    expect(key(false)).toEqual([1, 2, null]);
    expect(key(true)).toEqual([null, 2, 1]);
    expect(key(true, "last")).toEqual([2, 1, null]);
    expect(key(false, "first")).toEqual([null, 1, 2]);
    expect(
      sortRows(
        [{ v: null }, { v: undefined }],
        [{ value: (r) => r.v, compare: byNumber }],
      ),
    ).toHaveLength(2);
  });

  it("reads query values the way FastAPI does", () => {
    const q = new Query("?a=1&a=2&b=x+y&c&d=%E2%9C%93&bad=%zz");
    expect(q.get("a")).toBe("2");
    expect(q.all("a")).toEqual(["1", "2"]);
    expect(q.get("b")).toBe("x y");
    expect(q.get("c")).toBe("");
    expect(q.get("d")).toBe("✓");
    expect(q.get("bad")).toBe("%zz");
    expect(boolParam(new Query("x=YES"), "x")).toBe(true);
    expect(boolParam(new Query("x=off"), "x")).toBe(false);
    expect(() => intParam(new Query("n=1.5"), "n", 0)).toThrow(Unsupported);
    expect(() => intParam(new Query("n=0"), "n", 1, { min: 1 })).toThrow(
      Unsupported,
    );
    expect(ilikeContains(null, "a")).toBe(false);
  });

  it("names the first difference between two bodies", () => {
    expect(firstDifference({ a: [1, 2] }, { a: [1, 2] })).toBeNull();
    expect(firstDifference({ a: [1] }, { a: [1, 2] })).toBe(
      "$.a: 1 entries, expected 2",
    );
    expect(firstDifference({ a: 1 }, { b: 1 })).toBe("$: keys a, expected b");
    expect(firstDifference({ a: { b: 1 } }, { a: { b: 2 } })).toBe(
      "$.a.b: 1, expected 2",
    );
  });
});
