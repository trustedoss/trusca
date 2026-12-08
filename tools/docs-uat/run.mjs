#!/usr/bin/env node
/**
 * docs-uat runner — executes the annotated steps of one doc at one tier.
 *
 *   node tools/docs-uat/run.mjs --tier=gate --doc=quickstart.md
 *
 * Reads the manifest (rebuilt fresh from the docs so the run can never drift
 * from the source markdown), filters to the requested doc + tier + lang (EN),
 * and dispatches each step in document order:
 *
 *   shell  → run the literal fenced command (ctx=host) and check exit code
 *   api    → fetch the URL (with optional retry) and check the status code
 *   sql    → run SQL in the postgres container and check the row count
 *   ui     → hand the ui steps to Playwright (playwright.docs-uat.config.ts),
 *            which dispatches each `harness=verb(args)` against the existing
 *            PortalPage / AuthHarness verbs
 *   waiver → skipped, logged with its reason (never silently dropped)
 *
 * ctx=host prelude convention (handoff §5 — "doc command ≠ CI exec context"):
 *   1. ctx=host shell steps run from the repo root.
 *   2. `docker-compose ... exec` gets `-T` injected so it works without a TTY
 *      on CI runners. The doc keeps the human-friendly `exec` form; the
 *      runner adapts it. This is the ONLY rewrite — everything else runs
 *      verbatim, so the test really is the documented command.
 *
 * Pure Node ESM (Node 18+ for global fetch); the only spawned tooling is the
 * frontend's already-installed Playwright for ui steps.
 */
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { buildManifest, MANIFEST_PATH, REPO_ROOT } from "./extract.mjs";

const FRONTEND_DIR = path.join(REPO_ROOT, "apps", "frontend");
const API_BASE = process.env.DOCS_UAT_API_BASE || "http://localhost:8000";

function parseArgs(argv) {
  const out = { tier: "gate", lang: "en", doc: null, dryRun: false };
  for (const a of argv) {
    if (a === "--dry-run") out.dryRun = true;
    else if (a.startsWith("--tier=")) out.tier = a.slice(7);
    else if (a.startsWith("--doc=")) out.doc = a.slice(6);
    else if (a.startsWith("--lang=")) out.lang = a.slice(7);
  }
  return out;
}

/**
 * Inject `-T` into docker-compose `exec`/`run` so they run without a TTY on CI
 * runners (the doc keeps the human-friendly form; the runner adapts it).
 */
function rewriteHostShell(cmd) {
  return cmd.replace(/(docker-compose[^\n]*?\b(?:exec|run))\s+(?!-T\b)/g, "$1 -T ");
}

/** "30x5s" → { attempts: 30, intervalMs: 5000 }; falsy → single attempt. */
function parseRetry(spec) {
  if (!spec) return { attempts: 1, intervalMs: 0 };
  const m = spec.match(/^(\d+)x(\d+)(ms|s)?$/);
  if (!m) return { attempts: 1, intervalMs: 0 };
  const unit = m[3] === "ms" ? 1 : 1000;
  return { attempts: Number(m[1]), intervalMs: Number(m[2]) * unit };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function expectedExit(step) {
  const m = (step.expect || "exit:0").match(/^exit:(\d+)$/);
  return m ? Number(m[1]) : 0;
}

async function runShell(step) {
  const cmd = step.ctx === "host" ? rewriteHostShell(step.code) : step.code;
  const want = expectedExit(step);
  // `retry=NxMs` tolerates warmup races for ctx=host steps that depend on a
  // service that may not be ready yet (e.g. `alembic upgrade head` right after
  // `up` before postgres finishes its healthcheck). The doc shows the plain
  // command; the retry lives only in the (invisible) annotation.
  const { attempts, intervalMs } = parseRetry(step.retry);
  let got = 1;
  for (let i = 1; i <= attempts; i++) {
    const tag = attempts > 1 ? ` (attempt ${i}/${attempts})` : "";
    console.log(`  $ ${cmd.replace(/\n/g, "\n    ")}${tag}`);
    const res = spawnSync("bash", ["-c", cmd], {
      cwd: REPO_ROOT,
      stdio: "inherit",
      env: process.env,
    });
    got = res.status ?? 1;
    if (got === want) return { ok: true };
    if (i < attempts) await sleep(intervalMs);
  }
  return { ok: false, detail: `exit ${got}, expected ${want}` };
}

// Cached bearer tokens for `auth=admin` / `auth=user` api steps — we log in
// once per principal (well under the 5/min/IP limiter) and reuse the token
// across every step with that auth.
const _tokens = {};
async function getToken(role) {
  if (_tokens[role]) return _tokens[role];
  const email =
    role === "admin"
      ? process.env.DOCS_UAT_ADMIN_EMAIL || "admin@demo.trustedoss.dev"
      : process.env.DOCS_UAT_USER_EMAIL || "dev@demo.trustedoss.dev";
  const password =
    role === "admin"
      ? process.env.DOCS_UAT_ADMIN_PASSWORD || "DemoTest2026!"
      : process.env.DOCS_UAT_USER_PASSWORD || "DemoTest2026!";
  // auth_router mounts at /auth (no /v1 — see apps/backend/main.py); only the
  // domain routers carry the /v1 prefix.
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) throw new Error(`${role} login failed (status ${res.status})`);
  const body = await res.json();
  _tokens[role] = body.access_token;
  if (!_tokens[role]) throw new Error(`${role} login returned no access_token`);
  return _tokens[role];
}
const getAdminToken = () => getToken("admin");

// ───── runtime value resolution ─────────────────────────────────────────
// Some doc commands embed placeholders that only exist after the demo seed
// runs — e.g. `/v1/projects/${PROJECT_ID}/...`. We resolve a small allow-list
// of these against the live API (admin-authed) once, cache them, and substitute
// them into api `url`s. Only the allow-list is touched, so shell-local braces
// like `${SECRET}` in the helm validate step are left for bash to expand.
const _RESOLVABLE = new Set(["PROJECT_ID", "TEAM_ID"]);
const _resolved = {};
async function resolvePortalWebProject() {
  // The seeded `portal-web` project is deterministic and carries the CVEs +
  // license findings the SCA read endpoints document. Its owning team is the
  // "frontend" team from seed_demo.py, which is what TEAM_ID resolves to, so
  // one lookup backs both placeholders.
  const token = await getAdminToken();
  const res = await fetch(`${API_BASE}/v1/projects?q=portal-web&page=1&size=1`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error(`resolve PROJECT_ID/TEAM_ID: GET /v1/projects → ${res.status}`);
  const body = await res.json();
  const item = body.items?.[0];
  if (!item) throw new Error("resolve PROJECT_ID/TEAM_ID: portal-web not found in /v1/projects");
  return item;
}
async function resolveValue(name) {
  if (name in _resolved) return _resolved[name];
  let value;
  if (name === "PROJECT_ID") {
    value = (await resolvePortalWebProject()).id;
  } else if (name === "TEAM_ID") {
    value = (await resolvePortalWebProject()).team_id;
    if (!value) throw new Error("resolve TEAM_ID: portal-web project has no team_id");
  } else {
    throw new Error(`resolve: no resolver for \${${name}}`);
  }
  _resolved[name] = value;
  return value;
}

const _PLACEHOLDER_RE = /\$\{([A-Z_][A-Z0-9_]*)\}/g;
/** Resolve every allow-listed `${VAR}` a step references, into process.env. */
async function ensurePlaceholders(step) {
  const text = `${step.url || ""}\n${step.code || ""}`;
  for (const m of text.matchAll(_PLACEHOLDER_RE)) {
    const name = m[1];
    if (!_RESOLVABLE.has(name) || process.env[name]) continue;
    process.env[name] = await resolveValue(name);
  }
}

/** Substitute allow-listed `${VAR}` in an api url from process.env. */
function substituteUrl(url) {
  return url.replace(_PLACEHOLDER_RE, (full, name) =>
    _RESOLVABLE.has(name) && process.env[name] ? process.env[name] : full,
  );
}

async function runApi(step) {
  const resolvedPath = substituteUrl(step.url);
  const url = /^https?:\/\//.test(resolvedPath)
    ? resolvedPath
    : `${API_BASE}${resolvedPath}`;
  const m = (step.expect || "status:200").match(/^status:(\d+)$/);
  const wantStatus = m ? Number(m[1]) : 200;
  // `auth=admin` injects a super-admin bearer, `auth=user` the seeded demo
  // developer's (DOCS_UAT_USER_EMAIL/_PASSWORD); the doc shows the curl with a
  // ${ACCESS_TOKEN} placeholder, the runner supplies a real one.
  const headers = {};
  if (step.auth === "admin" || step.auth === "user")
    headers.Authorization = `Bearer ${await getToken(step.auth)}`;
  const { attempts, intervalMs } = parseRetry(step.retry);
  // `method=POST` sends no body: for asserting what is judged before the body.
  const method = step.method || "GET";
  let last = "no attempt";
  for (let i = 1; i <= attempts; i++) {
    try {
      const res = await fetch(url, { method, headers });
      if (res.status === wantStatus) {
        console.log(`  ${method} ${url} → ${res.status} (attempt ${i}/${attempts})`);
        return { ok: true };
      }
      last = `status ${res.status}, expected ${wantStatus}`;
    } catch (e) {
      last = `fetch error: ${e.message}`;
    }
    if (i < attempts) {
      process.stdout.write(`  ${method} ${url} → ${last}; retry ${i}/${attempts}\r`);
      await sleep(intervalMs);
    }
  }
  return { ok: false, detail: last };
}

async function runSql(step) {
  // ctx=postgres → psql inside the postgres container. expect=rows:>N | rows:N
  // The SQL comes from a column-0 ```sql fence, or (prose-bound Verify steps)
  // from the indented ```sql fence directly under the bound line.
  if (!step.code) {
    return {
      ok: false,
      detail:
        "sql step has no code — bind the annotation to a ```sql fence, " +
        "or put an indented ```sql fence directly under the bound prose line",
    };
  }
  const sql = step.code.trim().replace(/"/g, '\\"');
  const cmd =
    `docker-compose -f docker-compose.dev.yml exec -T postgres ` +
    `psql -U trustedoss -d trustedoss -tAc "${sql}"`;
  // `retry=NxMs` tolerates an async write racing the assertion (e.g. a Celery
  // notification task fanning out right after a ui step's mutation).
  const { attempts, intervalMs } = parseRetry(step.retry);
  let detail = "no attempt";
  for (let i = 1; i <= attempts; i++) {
    const tag = attempts > 1 ? ` (attempt ${i}/${attempts})` : "";
    console.log(`  $ ${cmd.replace(/\n/g, "\n    ")}${tag}`);
    const res = spawnSync("bash", ["-c", cmd], { cwd: REPO_ROOT, encoding: "utf8" });
    if ((res.status ?? 1) !== 0) {
      detail = res.stderr || "psql failed";
    } else {
      const out = (res.stdout || "").trim();
      const m = (step.expect || "rows:>0").match(/^rows:(>=|>|=)?(\d+)$/);
      if (!m) return { ok: true };
      const op = m[1] || "=";
      const n = Number(m[2]);
      const value = Number(out.split("\n")[0]);
      const ok = op === ">" ? value > n : op === ">=" ? value >= n : value === n;
      if (ok) return { ok: true };
      detail = `rows=${out} not ${op}${n}`;
    }
    if (i < attempts) await sleep(intervalMs);
  }
  return { ok: false, detail };
}

/**
 * Warm the Vite dev server before the first browser hit. The stack poll only
 * covers backend /health/ready; Vite transforms modules on demand, so on a
 * runner where the frontend sources changed (cold transform cache) the FIRST
 * page load can exceed the harness's 10s waitFor and fail qs-login — observed
 * twice on FE-touching PRs while backend-only PRs stayed green. Fetching the
 * shell plus the entry module pre-compiles the login-path graph.
 */
async function warmFrontend(baseUrl) {
  const deadline = Date.now() + 120_000;
  let lastErr = "unreachable";
  while (Date.now() < deadline) {
    try {
      const res = await fetch(baseUrl, { redirect: "manual" });
      if (res.status >= 200 && res.status < 400) {
        // Pull the entry module too — it triggers the dependency transform
        // that dominates the cold first paint.
        await fetch(new URL("/src/main.tsx", baseUrl)).catch(() => {});
        console.log(`  → frontend warm (${baseUrl})`);
        return { ok: true };
      }
      lastErr = `status ${res.status}`;
    } catch (err) {
      lastErr = String(err?.cause ?? err);
    }
    await sleep(3000);
  }
  return { ok: false, detail: `frontend never warm: ${lastErr}` };
}

/** Hand the ui steps to Playwright in one batch (one login, ordered verbs). */
function runUiBatch(args) {
  console.log(`  → Playwright (playwright.docs-uat.config.ts)`);
  const res = spawnSync(
    "npx",
    ["playwright", "test", "--config=playwright.docs-uat.config.ts"],
    {
      cwd: FRONTEND_DIR,
      stdio: "inherit",
      env: {
        ...process.env,
        DOCS_UAT_MANIFEST: MANIFEST_PATH,
        DOCS_UAT_DOC: args.doc,
        DOCS_UAT_TIER: args.tier,
        DOCS_UAT_LANG: args.lang,
        PLAYWRIGHT_BASE_URL:
          process.env.PLAYWRIGHT_BASE_URL || "http://localhost:5173",
      },
    },
  );
  return (res.status ?? 1) === 0 ? { ok: true } : { ok: false, detail: "playwright failed" };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.doc) {
    console.error("usage: run.mjs --doc=<file.md> [--tier=gate] [--lang=en]");
    process.exit(2);
  }

  const manifest = buildManifest();
  // Persist the manifest to disk: the ui-step Playwright spec reads it via
  // DOCS_UAT_MANIFEST (fs.readFileSync). Without this write the spec hits
  // ENOENT and reports "No tests found" — building it only in memory was a
  // bug masked locally by a prior `extract.mjs` run having left the file.
  fs.mkdirSync(path.dirname(MANIFEST_PATH), { recursive: true });
  fs.writeFileSync(MANIFEST_PATH, JSON.stringify(manifest, null, 2) + "\n");

  const steps = manifest.steps
    .filter((s) => s.doc === args.doc && s.lang === args.lang && s.tier === args.tier)
    .sort((a, b) => a.line - b.line);

  if (steps.length === 0) {
    console.error(`docs-uat run: no ${args.tier}-tier steps for ${args.doc}`);
    process.exit(2);
  }

  console.log(
    `docs-uat run: ${steps.length} step(s) — doc=${args.doc} tier=${args.tier} lang=${args.lang}` +
      (args.dryRun ? " [DRY RUN]" : ""),
  );

  const results = [];
  let uiBatchDone = false;
  for (const step of steps) {
    const label = `[${step.id}] kind=${step.kind}${step.ctx ? ` ctx=${step.ctx}` : ""}`;
    if (step.waiver) {
      console.log(`SKIP ${label} — waiver=${step.waiver}`);
      results.push({ id: step.id, status: "waived" });
      continue;
    }
    console.log(`RUN  ${label}`);
    if (args.dryRun) {
      results.push({ id: step.id, status: "dry-run" });
      continue;
    }

    // Resolve any allow-listed ${VAR} the step references (e.g. ${PROJECT_ID})
    // into process.env so runApi can substitute the url and shell steps inherit
    // it. ui steps run through Playwright (own process) so they are exempt.
    if (step.kind !== "ui") await ensurePlaceholders(step);

    let r;
    if (step.kind === "shell") r = await runShell(step);
    else if (step.kind === "api") r = await runApi(step);
    else if (step.kind === "sql") r = await runSql(step);
    else if (step.kind === "ui") {
      if (uiBatchDone) {
        results.push({ id: step.id, status: "ok (ui batch)" });
        continue;
      }
      const warm = await warmFrontend(
        process.env.PLAYWRIGHT_BASE_URL || "http://localhost:5173",
      );
      r = warm.ok
        ? runUiBatch(args) // covers ALL ui steps for this doc/tier at once
        : warm;
      uiBatchDone = true;
    } else if (step.kind === "manual") {
      console.log(`     manual step — transcribed only, not executed`);
      results.push({ id: step.id, status: "manual" });
      continue;
    } else {
      r = { ok: false, detail: `unsupported kind '${step.kind}'` };
    }

    if (r.ok) {
      console.log(`PASS ${label}`);
      results.push({ id: step.id, status: "pass" });
    } else {
      console.error(`::error::docs-uat ${step.id} FAILED — ${r.detail}`);
      results.push({ id: step.id, status: "fail", detail: r.detail });
    }
  }

  const failed = results.filter((r) => r.status === "fail");
  console.log(
    `\ndocs-uat run summary: ${results.length} step(s) — ` +
      `${results.filter((r) => r.status === "pass" || r.status.startsWith("ok")).length} pass, ` +
      `${failed.length} fail, ` +
      `${results.filter((r) => ["waived", "manual", "dry-run"].includes(r.status)).length} skipped.`,
  );
  if (failed.length) process.exit(1);
}

main().catch((e) => {
  console.error(`::error::docs-uat run crashed: ${e.stack || e}`);
  process.exit(1);
});
