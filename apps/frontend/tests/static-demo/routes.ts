/**
 * The screens the static demo walk visits, read from the app's own route
 * table (src/router.tsx) and project tab list (ProjectDetailPage.tsx) rather
 * than copied here. A route added to the app is walked from the day it is
 * added, or fails the walk until somebody says why it is left out.
 *
 * The route table is JSX, so it is read with the TypeScript parser: nested
 * `<Route>` elements give their paths to their children, `index` routes take
 * the parent's path, and a path is never matched out of a comment or a
 * string by accident.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import ts from "typescript";

const SRC = join(dirname(fileURLToPath(import.meta.url)), "../../src");
export const ROUTER_FILE = join(SRC, "router.tsx");
export const PROJECT_DETAIL_FILE = join(SRC, "features/projects/ProjectDetailPage.tsx");

/** Route templates the walk does not visit, each with the reason. */
export const NOT_WALKED: Readonly<Record<string, string>> = {
  "/*": "the not-found page; any unknown path reaches it",
  "/admin/*": "the admin section's not-found page",
  "/dev/design-preview": "routed only in development builds",
};

function attribute(
  element: ts.JsxOpeningLikeElement,
  name: string,
): ts.JsxAttribute | undefined {
  for (const prop of element.attributes.properties) {
    if (ts.isJsxAttribute(prop) && prop.name.getText() === name) return prop;
  }
  return undefined;
}

function joinPath(parent: string, path: string): string {
  if (path.startsWith("/")) return path;
  const base = parent.endsWith("/") ? parent : `${parent}/`;
  return `${base}${path}`;
}

/**
 * Every route template in `source` (a router module), as full paths.
 * Layout routes without a path pass their parent's path down.
 */
export function routeTemplates(source: string): string[] {
  const file = ts.createSourceFile("router.tsx", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const found: string[] = [];

  function visitRoute(node: ts.JsxElement | ts.JsxSelfClosingElement, parent: string) {
    const opening = ts.isJsxElement(node) ? node.openingElement : node;
    const pathAttr = attribute(opening, "path");
    let own = parent;
    if (pathAttr) {
      const init = pathAttr.initializer;
      if (!init || !ts.isStringLiteral(init)) {
        throw new Error(`a <Route> path in the router is not a string literal: ${pathAttr.getText()}`);
      }
      own = joinPath(parent, init.text);
      found.push(own);
    } else if (attribute(opening, "index")) {
      found.push(parent);
    }
    if (ts.isJsxElement(node)) {
      for (const child of node.children) walk(child, own);
    }
  }

  function walk(node: ts.Node, parent: string) {
    if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node)) {
      const opening = ts.isJsxElement(node) ? node.openingElement : node;
      if (opening.tagName.getText() === "Route") {
        visitRoute(node, parent);
        return;
      }
    }
    ts.forEachChild(node, (child) => walk(child, parent));
  }

  walk(file, "/");
  return [...new Set(found)];
}

/** The project detail tabs, from the page's `ALLOWED_TABS` set. */
export function projectTabs(source: string): string[] {
  const match = source.match(/const ALLOWED_TABS = new Set\(\[([^\]]*)\]\)/);
  if (!match) throw new Error("ALLOWED_TABS not found in ProjectDetailPage.tsx");
  const tabs = [...match[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  if (tabs.length === 0) throw new Error("ALLOWED_TABS in ProjectDetailPage.tsx is empty");
  return tabs;
}

/** Ids from the bundle for the parameters in route templates. */
export interface RouteIds {
  projects: string[];
  group?: string;
  scan?: string;
  finding?: { project: string; id: string };
  component?: { project: string; id: string };
}

/**
 * Concrete paths for the templates. A parameter nobody knows how to fill
 * throws, so a new kind of route cannot be skipped by accident; a parameter
 * the bundle has no id for (no groups captured) drops that route and says
 * so in `missing`.
 */
export function routesToWalk(
  templates: string[],
  tabs: string[],
  ids: RouteIds,
): { paths: string[]; missing: string[] } {
  const paths: string[] = [];
  const missing: string[] = [];
  for (const template of templates) {
    if (template in NOT_WALKED) continue;
    const params = template.match(/:[A-Za-z]+/g) ?? [];
    if (params.length === 0) {
      paths.push(template);
      continue;
    }
    switch (template) {
      case "/projects/:id":
        for (const project of ids.projects) {
          for (const tab of tabs) paths.push(`/projects/${project}?tab=${tab}`);
        }
        break;
      case "/projects/:id/compare":
        if (ids.projects[0]) paths.push(`/projects/${ids.projects[0]}/compare`);
        else missing.push(template);
        break;
      case "/groups/:groupId":
        if (ids.group) paths.push(`/groups/${ids.group}`);
        else missing.push(template);
        break;
      case "/scans/:scanId":
        if (ids.scan) paths.push(`/scans/${ids.scan}`);
        else missing.push(template);
        break;
      case "/projects/:projectId/vulnerabilities/:findingId":
        if (ids.finding) paths.push(`/projects/${ids.finding.project}/vulnerabilities/${ids.finding.id}`);
        else missing.push(template);
        break;
      case "/projects/:projectId/components/:componentId":
        if (ids.component) paths.push(`/projects/${ids.component.project}/components/${ids.component.id}`);
        else missing.push(template);
        break;
      default:
        throw new Error(
          `the static demo walk does not know how to fill ${template}; add it to routesToWalk ` +
            "or to NOT_WALKED with the reason",
        );
    }
  }
  return { paths, missing };
}

/** The app's route templates and project tabs, read from the source files. */
export function appRoutes(): { templates: string[]; tabs: string[] } {
  const templates = routeTemplates(readFileSync(ROUTER_FILE, "utf8"));
  // An exclusion for a route that no longer exists (or never matched, as
  // "*" did for the nested "/*") excludes nothing and says it does.
  const stale = Object.keys(NOT_WALKED).filter((template) => !templates.includes(template));
  if (stale.length > 0) {
    throw new Error(`NOT_WALKED names routes the router does not have: ${stale.join(", ")}`);
  }
  return { templates, tabs: projectTabs(readFileSync(PROJECT_DETAIL_FILE, "utf8")) };
}
